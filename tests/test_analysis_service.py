"""
Unit Tests for the Behavior Mapping Pipeline Entry Point.
Module: Behavior Detection & ATT&CK Mapping
"""

from backend.app.services import analysis_service
from backend.app.services.analysis_service import analyze_pages


def _fake_sentences(pages):
    return [
        {"sentence": "first", "source_page": 1},
        {"sentence": "second", "source_page": 2},
    ]


def _fake_mappings(sentences, threshold=None):
    return [
        {"sentence": "first", "technique_id": "T1566.001", "similarity": 0.7, "confidence_ok": True},
        {"sentence": "second", "technique_id": None, "similarity": 0.2, "confidence_ok": False},
    ]


def test_mapped_and_abstained_results(monkeypatch):
    monkeypatch.setattr(analysis_service, "extract_sentences", _fake_sentences)
    monkeypatch.setattr(analysis_service, "map_sentences", _fake_mappings)

    mapped, abstained = analyze_pages([])

    assert mapped["technique_id"] == "T1566.001"
    assert mapped["technique_name"] == "Spearphishing Attachment"
    assert mapped["abstained"] is False
    assert mapped["recommendations"]
    assert abstained["technique_id"] is None
    assert abstained["technique_name"] is None
    assert abstained["abstained"] is True
    assert abstained["recommendations"] == []
    assert abstained["similarity"] == 0.2


def test_no_behavior_sentences_returns_empty_list(monkeypatch):
    monkeypatch.setattr(analysis_service, "extract_sentences", lambda pages: [])
    assert analyze_pages([]) == []