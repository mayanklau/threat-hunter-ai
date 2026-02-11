"""
Pydantic models for IR Playbooks and Hunting Plans.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class PlaybookSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class PlaybookPhase(BaseModel):
    """Individual phase/step within a playbook."""
    phase_number: int
    name: str
    description: str = ""
    actions: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    artifacts_to_collect: list[str] = Field(default_factory=list)
    escalation_criteria: list[str] = Field(default_factory=list)
    time_limit_minutes: Optional[int] = None


class IRPlaybook(BaseModel):
    """Incident Response Playbook."""
    playbook_id: str = ""
    name: str
    description: str = ""
    category: str = ""
    severity: str = "high"
    attack_techniques: list[str] = Field(default_factory=list)
    triggers: list[str] = Field(default_factory=list)
    phases: list[PlaybookPhase] = Field(default_factory=list)
    containment_actions: list[str] = Field(default_factory=list)
    eradication_steps: list[str] = Field(default_factory=list)
    recovery_steps: list[str] = Field(default_factory=list)
    lessons_learned_template: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    last_updated: Optional[datetime] = None
    author: str = ""
    version: str = "1.0"

    def to_searchable_text(self) -> str:
        """Convert playbook to searchable text for vector store."""
        parts = [
            f"Playbook: {self.name}",
            f"Description: {self.description}",
            f"Category: {self.category}",
            f"Techniques: {', '.join(self.attack_techniques)}",
            f"Triggers: {'; '.join(self.triggers)}",
        ]
        for phase in self.phases:
            parts.append(f"Phase {phase.phase_number} - {phase.name}: {phase.description}")
        return "\n".join(parts)
