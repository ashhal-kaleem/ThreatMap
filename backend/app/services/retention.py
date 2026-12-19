"""
Upload retention: purge stored PDF artifacts older than the configured
TTL so backend/uploads/ cannot grow without bound. Report rows and IOCs
in the database are kept; only the raw PDF file is removed.
"""

import logging
import time
from pathlib import Path

from backend.app import config
from backend.app.services.pdf_service import DEFAULT_UPLOADS_DIR

logger = logging.getLogger(__name__)


def purge_expired_uploads(uploads_dir: Path | None = None, retention_days: int | None = None) -> int:
    """Delete PDFs older than the TTL. Returns the number removed."""
    days = config.UPLOAD_RETENTION_DAYS if retention_days is None else retention_days
    if days <= 0:
        return 0
    directory = Path(uploads_dir) if uploads_dir is not None else Path(DEFAULT_UPLOADS_DIR)
    if not directory.is_dir():
        return 0
    cutoff = time.time() - days * 86400
    removed = 0
    for path in directory.iterdir():
        try:
            if path.is_file() and path.suffix.lower() == ".pdf" and path.stat().st_mtime < cutoff:
                path.unlink()
                removed += 1
        except OSError:
            logger.exception("Could not purge expired upload %s", path)
    if removed:
        logger.info("Purged %d expired upload(s) older than %d days", removed, days)
    return removed
