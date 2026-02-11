"""
Pydantic models for Threat Hunting Plans - the primary output of the system.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field

from src.models.attack import AttackTechnique
from src.models.sigma import SigmaRule
from src.models.playbook import IRPlaybook
from src.models.ioc import IOC


class ESQuery(BaseModel):
    """Elasticsearch query for threat hunting."""
    name: str
    description: str = ""
    query_dsl: dict[str, Any] = Field(default_factory=dict)
    query_string: str = ""
    index_pattern: str = "logs-*"
    time_range: str = "now-24h"
    fields: list[str] = Field(default_factory=list)
    expected_results: str = ""
    false_positive_guidance: str = ""


class SplunkQuery(BaseModel):
    """Splunk SPL query for threat hunting."""
    name: str
    description: str = ""
    spl: str = ""
    index: str = "*"
    sourcetype: str = ""
    time_range: str = "-24h"


class HuntingStep(BaseModel):
    """Individual step in the hunting plan."""
    step_number: int
    title: str
    description: str = ""
    action: str = ""
    expected_output: str = ""
    tools: list[str] = Field(default_factory=list)
    queries: list[ESQuery] = Field(default_factory=list)
    triage_guidance: str = ""


class HuntingPlan(BaseModel):
    """
    Complete threat hunting plan - the primary output artifact.
    Combines ATT&CK technique analysis, Sigma rules, ES queries,
    and IR playbook references into an actionable plan.
    """
    plan_id: str = ""
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    
    # Core technique information
    technique: Optional[AttackTechnique] = None
    technique_id: str = ""
    technique_name: str = ""
    
    # Executive summary
    summary: str = ""
    risk_level: str = "medium"
    priority: str = "medium"
    
    # Hunting steps
    hypothesis: str = ""
    hunting_steps: list[HuntingStep] = Field(default_factory=list)
    
    # Detection
    sigma_rules: list[SigmaRule] = Field(default_factory=list)
    es_queries: list[ESQuery] = Field(default_factory=list)
    splunk_queries: list[SplunkQuery] = Field(default_factory=list)
    
    # Threat Intel
    related_iocs: list[IOC] = Field(default_factory=list)
    threat_context: str = ""
    
    # IR Procedures
    related_playbooks: list[IRPlaybook] = Field(default_factory=list)
    immediate_actions: list[str] = Field(default_factory=list)
    
    # Metadata
    data_sources_required: list[str] = Field(default_factory=list)
    tools_required: list[str] = Field(default_factory=list)
    estimated_time_minutes: int = 30
    analyst_notes: str = ""
    
    # AI Analysis
    ai_analysis: str = ""
    ai_recommendations: list[str] = Field(default_factory=list)

    def to_report(self) -> str:
        """Generate a human-readable hunting plan report."""
        lines = [
            "=" * 80,
            f"  THREAT HUNTING PLAN: {self.technique_id} - {self.technique_name}",
            "=" * 80,
            f"  Generated: {self.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"  Risk Level: {self.risk_level.upper()} | Priority: {self.priority.upper()}",
            "=" * 80,
            "",
            "EXECUTIVE SUMMARY",
            "-" * 40,
            self.summary or "No summary available.",
            "",
        ]

        # Technique Details
        if self.technique:
            lines.extend([
                "TECHNIQUE DETAILS",
                "-" * 40,
                f"ID: {self.technique.technique_id}",
                f"Name: {self.technique.name}",
                f"Tactics: {', '.join(self.technique.tactics)}",
                f"Platforms: {', '.join(self.technique.platforms)}",
                "",
                "Description:",
                self.technique.description[:500] + ("..." if len(self.technique.description) > 500 else ""),
                "",
            ])

        # Hunting Hypothesis
        if self.hypothesis:
            lines.extend([
                "HUNTING HYPOTHESIS",
                "-" * 40,
                self.hypothesis,
                "",
            ])

        # Hunting Steps
        if self.hunting_steps:
            lines.extend([
                "HUNTING STEPS",
                "-" * 40,
            ])
            for step in self.hunting_steps:
                lines.extend([
                    f"\n  Step {step.step_number}: {step.title}",
                    f"  {step.description}",
                    f"  Action: {step.action}",
                    f"  Expected Output: {step.expected_output}",
                ])
                if step.tools:
                    lines.append(f"  Tools: {', '.join(step.tools)}")
            lines.append("")

        # Sigma Rules
        if self.sigma_rules:
            lines.extend([
                f"SIGMA DETECTION RULES ({len(self.sigma_rules)} matched)",
                "-" * 40,
            ])
            for rule in self.sigma_rules:
                lines.extend([
                    f"\n  [{rule.level.upper()}] {rule.title}",
                    f"  ID: {rule.rule_id}",
                    f"  Description: {rule.description[:200]}",
                    f"  Tags: {', '.join(rule.tags[:5])}",
                ])
            lines.append("")

        # Elasticsearch Queries
        if self.es_queries:
            lines.extend([
                f"ELASTICSEARCH QUERIES ({len(self.es_queries)})",
                "-" * 40,
            ])
            for eq in self.es_queries:
                lines.extend([
                    f"\n  Query: {eq.name}",
                    f"  Description: {eq.description}",
                    f"  Index: {eq.index_pattern}",
                    f"  Query String: {eq.query_string}",
                ])
                if eq.false_positive_guidance:
                    lines.append(f"  FP Guidance: {eq.false_positive_guidance}")
            lines.append("")

        # Related IOCs
        if self.related_iocs:
            lines.extend([
                f"RELATED INDICATORS OF COMPROMISE ({len(self.related_iocs)})",
                "-" * 40,
            ])
            for ioc in self.related_iocs[:20]:
                lines.append(f"  [{ioc.type.value}] {ioc.value} (confidence: {ioc.confidence}%)")
            lines.append("")

        # IR Playbooks
        if self.related_playbooks:
            lines.extend([
                f"INCIDENT RESPONSE PLAYBOOKS ({len(self.related_playbooks)})",
                "-" * 40,
            ])
            for pb in self.related_playbooks:
                lines.extend([
                    f"\n  Playbook: {pb.name}",
                    f"  Category: {pb.category}",
                    f"  Phases: {len(pb.phases)}",
                ])
                for phase in pb.phases:
                    lines.append(f"    Phase {phase.phase_number}: {phase.name}")
            lines.append("")

        # Immediate Actions
        if self.immediate_actions:
            lines.extend([
                "IMMEDIATE ACTIONS",
                "-" * 40,
            ])
            for i, action in enumerate(self.immediate_actions, 1):
                lines.append(f"  {i}. {action}")
            lines.append("")

        # AI Analysis
        if self.ai_analysis:
            lines.extend([
                "AI ANALYSIS",
                "-" * 40,
                self.ai_analysis,
                "",
            ])

        if self.ai_recommendations:
            lines.extend([
                "AI RECOMMENDATIONS",
                "-" * 40,
            ])
            for i, rec in enumerate(self.ai_recommendations, 1):
                lines.append(f"  {i}. {rec}")
            lines.append("")

        # Required Resources
        lines.extend([
            "REQUIRED RESOURCES",
            "-" * 40,
            f"  Data Sources: {', '.join(self.data_sources_required) or 'N/A'}",
            f"  Tools: {', '.join(self.tools_required) or 'N/A'}",
            f"  Estimated Time: {self.estimated_time_minutes} minutes",
            "",
            "=" * 80,
        ])

        return "\n".join(lines)
