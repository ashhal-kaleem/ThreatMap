"""
FastAPI Router for Report Ingestion, Status, and IOC APIs.
Adheres strictly to architecture.md Section 6 and phases.md contracts.

SECURITY BOUNDARY NOTICE (Local Single-Analyst Prototype):
---------------------------------------------------------
This API is scoped exclusively for local analyst workstation environments (bound to localhost).
Before any multi-tenant, cloud, or public-facing deployment:
  1. Authentication & Tenant Authorization: Bearer token or mTLS authentication must be enforced.
     Endpoints currently allow unauthenticated report enumeration and cascaded deletion.
  2. Asynchronous Execution: Replace the synchronous `process_report_pipeline` call with
     FastAPI `BackgroundTasks` or a worker queue (Celery/RQ) to prevent worker pool starvation.
  3. Upload Retention Policy: Implement an automated TTL retention policy (e.g., purging
     stored PDF artifacts after 7-14 days) to prevent disk space exhaustion in `backend/uploads/`.
"""

from pathlib import Path
from typing import List, Optional
import logging

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, UploadFile, status
from sqlalchemy.orm import Session, sessionmaker

from backend.app.database import get_db
from backend.app.services.retention import purge_expired_uploads
from backend.app.models.db_models import Report, ReportPage, IOC
from backend.app.schemas.schemas import (
    IOCResponse,
    ReportListItem,
    ReportResultsResponse,
    ReportStatusResponse,
    ReportUploadResponse,
)
from backend.app.services.pdf_service import (
    extract_pages,
    save_upload_file,
    validate_pdf_bytes,
    MAX_FILE_SIZE_BYTES,
)
from backend.app.config import MAX_UPLOAD_SIZE_MB
from backend.app.services.ioc_service import extract_iocs

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/reports", tags=["reports"])


def process_report_pipeline(report_id: str, saved_path: Path, db: Session):
    """
    Executes the deterministic PDF and IOC extraction pipeline.
    Populates report_pages and iocs tables and finalizes report status.
    """
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        return

    try:
        # Step 1: Text extraction page-by-page
        pages = extract_pages(saved_path)
        report.page_count = len(pages)

        for page in pages:
            db_page = ReportPage(
                report_id=report.id,
                page_number=page["page_number"],
                page_text=page["page_text"],
            )
            db.add(db_page)

        db.flush()

        # Step 2: Deterministic IOC extraction & defanging
        extracted_iocs = extract_iocs(pages)

        for item in extracted_iocs:
            db_ioc = IOC(
                report_id=report.id,
                ioc_type=item["type"],
                ioc_value=item["value"],
                raw_value=item.get("raw_value"),
                refanged=bool(item.get("refanged")),
                source_page=item["source_page"],
                evidence=item["evidence"],
            )
            db.add(db_ioc)

        # Step 3: Complete processing
        report.status = "complete"
        report.error_msg = None
        db.commit()

    except Exception as e:
        logger.exception(f"Pipeline failure for report {report_id}: {e}")
        db.rollback()
        # Reload report instance
        report = db.query(Report).filter(Report.id == report_id).first()
        if report:
            report.status = "failed"
            # PDF/validation errors are written for users; anything else stays in the server log
            report.error_msg = str(e) if isinstance(e, (ValueError, TimeoutError)) else "Internal error while processing the report."
            db.commit()


def run_pipeline_in_background(report_id: str, saved_path: Path, session_factory):
    """Background-task entrypoint: own DB session (same engine as the
    request, so test overrides apply), retention sweep after."""
    db = session_factory()
    try:
        process_report_pipeline(report_id, saved_path, db)
    finally:
        db.close()
    purge_expired_uploads()


@router.post("/upload", response_model=ReportUploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_report(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """
    Accepts multipart/form-data PDF file.
    Validates magic bytes (%PDF-) and file size (<= 50MB).
    Saves file, stores report record, and schedules the extraction
    pipeline as a background task. Poll GET /reports/{id}/status.
    """
    # Read in 1 MB chunks and stop as soon as the 50MB limit is exceeded,
    # so oversized uploads are never fully loaded into memory.
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_SIZE_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"File exceeds the maximum allowed limit of {MAX_UPLOAD_SIZE_MB}MB.",
                )
            chunks.append(chunk)
        content = b"".join(chunks)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to read uploaded file")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to read uploaded file.",
        )

    # Validate PDF content (%PDF- header and 50MB size limit)
    try:
        validate_pdf_bytes(content)
    except ValueError as val_err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(val_err),
        )

    # Save to uploads directory with sanitized name
    original_filename = file.filename or "uploaded_report.pdf"
    try:
        saved_path = save_upload_file(content, original_filename)
    except Exception:
        logger.exception("Could not save uploaded file to disk")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not save the uploaded file.",
        )

    # Initialize report record
    report = Report(
        file_name=saved_path.name,
        status="processing",
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    # Run extraction off the request path so a slow PDF cannot starve
    # the worker pool; the client polls /reports/{id}/status.
    background_tasks.add_task(run_pipeline_in_background, report.id, saved_path, sessionmaker(bind=db.get_bind()))

    return ReportUploadResponse(
        report_id=report.id,
        status="processing",
    )


@router.get("/{report_id}/status", response_model=ReportStatusResponse)
def get_report_status(report_id: str, db: Session = Depends(get_db)):
    """
    Returns pipeline execution status for polling UI.
    """
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    step = "complete" if report.status == "complete" else ("failed" if report.status == "failed" else "processing")
    return ReportStatusResponse(
        status=report.status,
        current_step=step,
        error_msg=report.error_msg,
    )


@router.get("/{report_id}/iocs", response_model=List[IOCResponse])
def get_report_iocs(report_id: str, db: Session = Depends(get_db)):
    """
    Returns deterministic IOC extractions for a given report.
    Adheres strictly to architecture.md contract:
    list[{ "type": str, "value": str, "source_page": int, "evidence": str }]
    """
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    iocs = (
        db.query(IOC)
        .filter(IOC.report_id == report_id)
        .order_by(IOC.source_page.asc(), IOC.ioc_type.asc())
        .all()
    )

    return [
        IOCResponse(
            type=ioc.ioc_type,
            value=ioc.ioc_value,
            raw_value=ioc.raw_value,
            refanged=bool(ioc.refanged),
            source_page=ioc.source_page,
            evidence=ioc.evidence,
        )
        for ioc in iocs
    ]


@router.get("/{report_id}/results", response_model=ReportResultsResponse)
def get_report_results(report_id: str, db: Session = Depends(get_db)):
    """
    Returns complete report payload: metadata, IOCs, summary statistics, and AI cache.
    """
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    iocs = (
        db.query(IOC)
        .filter(IOC.report_id == report_id)
        .order_by(IOC.source_page.asc(), IOC.ioc_type.asc())
        .all()
    )

    ioc_list = [
        IOCResponse(
            type=ioc.ioc_type,
            value=ioc.ioc_value,
            raw_value=ioc.raw_value,
            refanged=bool(ioc.refanged),
            source_page=ioc.source_page,
            evidence=ioc.evidence,
        )
        for ioc in iocs
    ]

    # Summary counts unique indicators, not per-page occurrences.
    ioc_summary: dict[str, int] = {}
    for ioc_type, _value in {(ioc.type, ioc.value) for ioc in ioc_list}:
        ioc_summary[ioc_type] = ioc_summary.get(ioc_type, 0) + 1

    return ReportResultsResponse(
        report_id=report.id,
        file_name=report.file_name,
        page_count=report.page_count,
        status=report.status,
        created_at=report.created_at,
        iocs=ioc_list,
        ioc_summary=ioc_summary,
    )


@router.get("", response_model=List[ReportListItem])
def list_reports(db: Session = Depends(get_db)):
    """
    Lists all processed threat reports with summary counts.
    """
    reports = db.query(Report).order_by(Report.created_at.desc()).all()
    items = []
    for r in reports:
        occurrences = db.query(IOC).filter(IOC.report_id == r.id).all()
        unique_iocs = {(ioc.ioc_type, ioc.ioc_value) for ioc in occurrences}
        refanged_iocs = {
            (ioc.ioc_type, ioc.ioc_value) for ioc in occurrences if ioc.refanged
        }
        items.append(
            ReportListItem(
                id=r.id,
                file_name=r.file_name,
                page_count=r.page_count,
                status=r.status,
                created_at=r.created_at,
                ioc_count=len(unique_iocs),
                refanged_count=len(refanged_iocs),
            )
        )
    return items


@router.delete("/{report_id}", status_code=status.HTTP_200_OK)
def delete_report(report_id: str, db: Session = Depends(get_db)):
    """
    Cascades deletion of report record, pages, IOCs, and stored PDF file.
    """
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    stored_name = Path(report.file_name).name if report.file_name else ""
    db.delete(report)
    db.commit()
    if stored_name:
        from backend.app.services import pdf_service
        (pdf_service.DEFAULT_UPLOADS_DIR / stored_name).unlink(missing_ok=True)
    return {"deleted": True, "report_id": report_id}
