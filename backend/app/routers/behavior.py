import tempfile
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool

from backend.app.config import MAX_UPLOAD_SIZE_MB
from backend.app.services.analysis_service import analyze_pages
from backend.app.services.mapping_service import DEFAULT_THRESHOLD
from backend.app.services.pdf_service import (
    MAX_FILE_SIZE_BYTES,
    extract_pages,
    validate_pdf_bytes,
)

router = APIRouter(prefix="/reports", tags=["behavior"])


@router.post("/behavior-analysis")
async def analyze_behavior(file: UploadFile = File(...)):
    # Match the report-upload limit without loading an oversized file fully
    # into memory before rejecting it.
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_FILE_SIZE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=(
                    "File exceeds the maximum allowed limit of "
                    f"{MAX_UPLOAD_SIZE_MB}MB."
                ),
            )
        chunks.append(chunk)
    content = b"".join(chunks)

    try:
        validate_pdf_bytes(content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as handle:
        handle.write(content)
        temp_path = Path(handle.name)

    try:
        pages = await run_in_threadpool(extract_pages, temp_path)
        results = await run_in_threadpool(analyze_pages, pages)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc
    finally:
        temp_path.unlink(missing_ok=True)

    mapped = sum(1 for item in results if not item["abstained"])
    return {
        "file_name": file.filename,
        "page_count": len(pages),
        "behavior_count": len(results),
        "mapped_count": mapped,
        "abstained_count": len(results) - mapped,
        "threshold": DEFAULT_THRESHOLD,
        "mappings": results,
    }