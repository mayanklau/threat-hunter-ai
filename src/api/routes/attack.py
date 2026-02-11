"""
MITRE ATT&CK API routes.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from src.core.exceptions import TechniqueNotFoundError
from src.services.mitre_attack import get_mitre_service

router = APIRouter(prefix="/attack", tags=["MITRE ATT&CK"])


@router.get("/techniques")
async def list_techniques(
    tactic: str = Query(default=None, description="Filter by tactic"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """List all MITRE ATT&CK techniques."""
    service = get_mitre_service()

    if tactic:
        techniques = service.get_techniques_by_tactic(tactic)
    else:
        techniques = service.get_all_techniques()

    total = len(techniques)
    techniques = techniques[offset : offset + limit]

    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "techniques": [
            {
                "technique_id": t.technique_id,
                "name": t.name,
                "tactics": t.tactics,
                "platforms": t.platforms,
                "is_subtechnique": t.is_subtechnique,
            }
            for t in techniques
        ],
    }


@router.get("/techniques/{technique_id}")
async def get_technique(technique_id: str):
    """Get full details for a specific technique."""
    service = get_mitre_service()
    try:
        technique = service.get_technique(technique_id)
        return technique.model_dump()
    except TechniqueNotFoundError as e:
        raise HTTPException(status_code=404, detail=e.message)


@router.get("/search")
async def search_techniques(
    q: str = Query(..., min_length=2, description="Search query"),
    n: int = Query(default=10, ge=1, le=50),
):
    """Search techniques using natural language."""
    service = get_mitre_service()
    results = service.search_techniques(q, n_results=n)
    return {
        "query": q,
        "results": [
            {
                "technique_id": r.technique.technique_id,
                "name": r.technique.name,
                "relevance_score": round(r.relevance_score, 4),
                "tactics": r.technique.tactics,
            }
            for r in results
        ],
    }
