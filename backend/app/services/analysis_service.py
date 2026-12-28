from functools import lru_cache
from typing import Optional, TypedDict

from backend.app.services.behavior_service import extract_sentences
from backend.app.services.mapping_service import map_sentences
from backend.app.services.pdf_service import PageText
from backend.app.services.recommendation_service import get_recommendations
from backend.attck.loader import load_techniques


class AnalysisResult(TypedDict):
    sentence: str
    source_page: int
    technique_id: Optional[str]
    technique_name: Optional[str]
    similarity: float
    confidence_ok: bool
    abstained: bool
    recommendations: list[dict]


@lru_cache(maxsize=1)
def _technique_names() -> dict[str, str]:
    return {item["technique_id"]: item["technique_name"] for item in load_techniques()}


def analyze_pages(
    pages: list[PageText], threshold: Optional[float] = None
) -> list[AnalysisResult]:
    sentences = extract_sentences(pages)
    mappings = map_sentences(sentences, threshold)
    names = _technique_names()

    results: list[AnalysisResult] = []
    for sentence, mapping in zip(sentences, mappings):
        technique_id = mapping["technique_id"]
        results.append(
            {
                "sentence": sentence["sentence"],
                "source_page": sentence["source_page"],
                "technique_id": technique_id,
                "technique_name": names.get(technique_id),
                "similarity": mapping["similarity"],
                "confidence_ok": mapping["confidence_ok"],
                "abstained": technique_id is None,
                "recommendations": get_recommendations(technique_id),
            }
        )
    return results