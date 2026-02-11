"""
Pydantic models for MITRE ATT&CK data structures.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class AttackDomain(str, Enum):
    ENTERPRISE = "enterprise-attack"
    MOBILE = "mobile-attack"
    ICS = "ics-attack"


class TacticPhase(str, Enum):
    RECONNAISSANCE = "reconnaissance"
    RESOURCE_DEVELOPMENT = "resource-development"
    INITIAL_ACCESS = "initial-access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege-escalation"
    DEFENSE_EVASION = "defense-evasion"
    CREDENTIAL_ACCESS = "credential-access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral-movement"
    COLLECTION = "collection"
    COMMAND_AND_CONTROL = "command-and-control"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


class DataSource(BaseModel):
    """MITRE ATT&CK data source reference."""
    name: str
    description: str = ""


class Mitigation(BaseModel):
    """MITRE ATT&CK mitigation."""
    mitigation_id: str = Field(..., description="Mitigation ID (e.g., M1049)")
    name: str
    description: str = ""


class Detection(BaseModel):
    """Detection guidance for a technique."""
    data_source: str = ""
    data_component: str = ""
    description: str = ""


class AttackTechnique(BaseModel):
    """Full MITRE ATT&CK technique representation."""
    technique_id: str = Field(..., description="Technique ID (e.g., T1486)")
    name: str
    description: str = ""
    tactics: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    data_sources: list[str] = Field(default_factory=list)
    detection: str = ""
    mitigations: list[Mitigation] = Field(default_factory=list)
    is_subtechnique: bool = False
    parent_technique_id: Optional[str] = None
    subtechniques: list[str] = Field(default_factory=list)
    url: str = ""
    created: Optional[datetime] = None
    modified: Optional[datetime] = None
    domain: str = "enterprise-attack"
    permissions_required: list[str] = Field(default_factory=list)
    effective_permissions: list[str] = Field(default_factory=list)
    defense_bypassed: list[str] = Field(default_factory=list)
    impact_type: list[str] = Field(default_factory=list)

    def to_searchable_text(self) -> str:
        """Convert technique to searchable text for vector store."""
        parts = [
            f"Technique: {self.technique_id} - {self.name}",
            f"Description: {self.description}",
            f"Tactics: {', '.join(self.tactics)}",
            f"Platforms: {', '.join(self.platforms)}",
            f"Detection: {self.detection}",
        ]
        if self.mitigations:
            parts.append(f"Mitigations: {'; '.join(m.name for m in self.mitigations)}")
        return "\n".join(parts)


class TechniqueSearchResult(BaseModel):
    """Search result for technique queries."""
    technique: AttackTechnique
    relevance_score: float = 0.0
    matched_on: str = ""


class AttackMatrix(BaseModel):
    """Summary of loaded ATT&CK matrix."""
    domain: str
    version: str = ""
    technique_count: int = 0
    tactic_count: int = 0
    last_updated: Optional[datetime] = None
