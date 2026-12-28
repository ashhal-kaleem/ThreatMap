"""
Unit Tests for the Behavior Analysis Endpoint.
Module: Behavior Detection & ATT&CK Mapping
"""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.routers import behavior

app = FastAPI()
app.include_router(behavior.router)
client = TestClient(app)

PDF_BYTES = b"%PDF-1.4 minimal test document"
PAGES = [{"page_number": 1, "page_text": "text", "text": "text"}]
RESULTS = [
    {
        "sentence": "a",
        "source_page": 1,
        "technique_id": "T1566.001",
        "technique_name": "Spearphishing Attachment",
        "similarity": 0.7,
        "confidence_ok": True,
        "abstained": False,
        "recommendations": [],
    },
    {
        "sentence": "b",
        "source_page": 1,
        "technique_id": None,
        "technique_name": None,
        "similarity": 0.2,
        "confidence_ok": False,
        "abstained": True,
        "recommendations": [],
    },
]


def _post(content=PDF_BYTES, name="report.pdf", kind="application/pdf"):
    return client.post("/reports/behavior-analysis", files={"file": (name, content, kind)})


def test_non_pdf_upload_is_rejected():
    assert _post(b"not a pdf", "notes.txt", "text/plain").status_code == 400


def test_oversized_upload_is_rejected(monkeypatch):
    monkeypatch.setattr(behavior, "MAX_FILE_SIZE_BYTES", 4)

    assert _post().status_code == 413


def test_successful_analysis_returns_summary(monkeypatch):
    monkeypatch.setattr(behavior, "extract_pages", lambda path: PAGES)
    monkeypatch.setattr(behavior, "analyze_pages", lambda pages: RESULTS)

    response = _post()

    assert response.status_code == 200
    body = response.json()
    assert body["file_name"] == "report.pdf"
    assert body["page_count"] == 1
    assert body["behavior_count"] == 2
    assert body["mapped_count"] == 1
    assert body["abstained_count"] == 1
    assert len(body["mappings"]) == 2


def test_extraction_error_returns_400(monkeypatch):
    def failing(path):
        raise ValueError("no extractable text")

    monkeypatch.setattr(behavior, "extract_pages", failing)

    response = _post()

    assert response.status_code == 400
    assert "no extractable text" in response.json()["detail"]