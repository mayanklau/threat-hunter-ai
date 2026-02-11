"""
Threat hunting API routes - primary endpoint for generating hunting plans.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from src.core.exceptions import TechniqueNotFoundError
from src.services.hunting_engine import get_hunting_engine

router = APIRouter(prefix="/hunt", tags=["Threat Hunting"])


class NaturalLanguageQuery(BaseModel):
    """Request body for natural language hunting."""
    query: str
    use_llm: bool = True


class HuntingPlanResponse(BaseModel):
    """Simplified response model for API."""
    plan_id: str
    technique_id: str
    technique_name: str
    summary: str
    risk_level: str
    priority: str
    hypothesis: str
    sigma_rules_count: int
    es_queries_count: int
    iocs_count: int
    playbooks_count: int
    hunting_steps: list[dict]
    es_queries: list[dict]
    immediate_actions: list[str]
    ai_analysis: str
    ai_recommendations: list[str]
    report: str


@router.get("/{technique_id}", response_model=HuntingPlanResponse)
async def hunt_by_technique(
    technique_id: str,
    use_llm: bool = Query(default=True, description="Use LLM for AI analysis"),
    time_range: str = Query(default="now-24h", description="ES time range"),
):
    """
    Generate a complete hunting plan for a MITRE ATT&CK technique.
    
    Example: GET /api/v1/hunt/T1486
    """
    engine = get_hunting_engine()
    try:
        plan = await engine.hunt_by_technique(technique_id, use_llm=use_llm, time_range=time_range)
    except TechniqueNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e.message))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate hunting plan: {e}")

    return HuntingPlanResponse(
        plan_id=plan.plan_id,
        technique_id=plan.technique_id,
        technique_name=plan.technique_name,
        summary=plan.summary,
        risk_level=plan.risk_level,
        priority=plan.priority,
        hypothesis=plan.hypothesis,
        sigma_rules_count=len(plan.sigma_rules),
        es_queries_count=len(plan.es_queries),
        iocs_count=len(plan.related_iocs),
        playbooks_count=len(plan.related_playbooks),
        hunting_steps=[
            {
                "step": s.step_number,
                "title": s.title,
                "description": s.description,
                "action": s.action,
                "tools": s.tools,
            }
            for s in plan.hunting_steps
        ],
        es_queries=[
            {
                "name": q.name,
                "description": q.description,
                "query_string": q.query_string,
                "index_pattern": q.index_pattern,
            }
            for q in plan.es_queries
        ],
        immediate_actions=plan.immediate_actions,
        ai_analysis=plan.ai_analysis,
        ai_recommendations=plan.ai_recommendations,
        report=plan.to_report(),
    )


@router.post("/query", response_model=HuntingPlanResponse)
async def hunt_by_natural_language(body: NaturalLanguageQuery):
    """
    Generate a hunting plan from a natural language query.
    
    Example: POST /api/v1/hunt/query
    Body: {"query": "ransomware encrypting files"}
    """
    engine = get_hunting_engine()
    try:
        plan = await engine.hunt_by_query(body.query, use_llm=body.use_llm)
    except TechniqueNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e.message))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate hunting plan: {e}")

    return HuntingPlanResponse(
        plan_id=plan.plan_id,
        technique_id=plan.technique_id,
        technique_name=plan.technique_name,
        summary=plan.summary,
        risk_level=plan.risk_level,
        priority=plan.priority,
        hypothesis=plan.hypothesis,
        sigma_rules_count=len(plan.sigma_rules),
        es_queries_count=len(plan.es_queries),
        iocs_count=len(plan.related_iocs),
        playbooks_count=len(plan.related_playbooks),
        hunting_steps=[
            {
                "step": s.step_number,
                "title": s.title,
                "description": s.description,
                "action": s.action,
                "tools": s.tools,
            }
            for s in plan.hunting_steps
        ],
        es_queries=[
            {
                "name": q.name,
                "description": q.description,
                "query_string": q.query_string,
                "index_pattern": q.index_pattern,
            }
            for q in plan.es_queries
        ],
        immediate_actions=plan.immediate_actions,
        ai_analysis=plan.ai_analysis,
        ai_recommendations=plan.ai_recommendations,
        report=plan.to_report(),
    )
