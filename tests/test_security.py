"""Rate-limit and retention tests (production hardening)."""

import os
import time

import pytest
from fastapi.testclient import TestClient

from backend.app import config
from backend.app.main import app
from backend.app.services.retention import purge_expired_uploads


@pytest.fixture()
def client():
    return TestClient(app)


def test_rate_limit_returns_429(client, monkeypatch):
    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", 3)
    codes = [client.get("/reports").status_code for _ in range(6)]
    assert 429 in codes


def test_retention_purges_only_expired_pdfs(tmp_path):
    old = tmp_path / "old.pdf"
    new = tmp_path / "new.pdf"
    keep = tmp_path / "notes.txt"
    for f in (old, new, keep):
        f.write_bytes(b"%PDF-1.4")
    past = time.time() - 20 * 86400
    os.utime(old, (past, past))
    os.utime(keep, (past, past))
    assert purge_expired_uploads(tmp_path, retention_days=14) == 1
    assert not old.exists() and new.exists() and keep.exists()
    assert purge_expired_uploads(tmp_path, retention_days=0) == 0
