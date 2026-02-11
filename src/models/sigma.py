"""
Pydantic models for Sigma detection rules.
"""

from __future__ import annotations

from datetime import date, datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class SigmaSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class SigmaStatus(str, Enum):
    STABLE = "stable"
    TEST = "test"
    EXPERIMENTAL = "experimental"
    DEPRECATED = "deprecated"
    UNSUPPORTED = "unsupported"


class SigmaLogSource(BaseModel):
    """Sigma rule log source definition."""
    category: Optional[str] = None
    product: Optional[str] = None
    service: Optional[str] = None
    definition: Optional[str] = None


class SigmaDetection(BaseModel):
    """Sigma rule detection logic (raw YAML structure)."""
    raw: dict[str, Any] = Field(default_factory=dict)
    condition: str = ""


class SigmaRule(BaseModel):
    """Full Sigma detection rule representation."""
    rule_id: str = Field(default="", description="Sigma rule UUID")
    title: str
    description: str = ""
    status: str = "experimental"
    level: str = "medium"
    author: str = ""
    date: Optional[str] = None
    modified: Optional[str] = None
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    logsource: SigmaLogSource = Field(default_factory=SigmaLogSource)
    detection: SigmaDetection = Field(default_factory=SigmaDetection)
    falsepositives: list[str] = Field(default_factory=list)
    fields: list[str] = Field(default_factory=list)
    filename: str = ""
    raw_yaml: str = ""

    @property
    def attack_techniques(self) -> list[str]:
        """Extract MITRE ATT&CK technique IDs from tags."""
        techniques = []
        for tag in self.tags:
            tag_lower = tag.lower()
            if tag_lower.startswith("attack.t"):
                tid = tag_lower.replace("attack.", "").upper()
                techniques.append(tid)
        return techniques

    @property
    def attack_tactics(self) -> list[str]:
        """Extract MITRE ATT&CK tactic names from tags."""
        tactics = []
        excluded_prefixes = ("attack.t", "attack.g", "attack.s", "cve.")
        for tag in self.tags:
            tag_lower = tag.lower()
            if tag_lower.startswith("attack.") and not any(
                tag_lower.startswith(p) for p in excluded_prefixes
            ):
                tactic = tag_lower.replace("attack.", "").replace("_", "-")
                tactics.append(tactic)
        return tactics

    def to_searchable_text(self) -> str:
        """Convert rule to searchable text for vector store."""
        parts = [
            f"Rule: {self.title}",
            f"Description: {self.description}",
            f"Level: {self.level}",
            f"Tags: {', '.join(self.tags)}",
        ]
        if self.logsource.category:
            parts.append(f"Log Source Category: {self.logsource.category}")
        if self.logsource.product:
            parts.append(f"Log Source Product: {self.logsource.product}")
        if self.falsepositives:
            parts.append(f"False Positives: {'; '.join(self.falsepositives)}")
        return "\n".join(parts)


class SigmaRuleSearchResult(BaseModel):
    """Search result for Sigma rule queries."""
    rule: SigmaRule
    relevance_score: float = 0.0
    es_query: Optional[str] = None
    splunk_query: Optional[str] = None


class SigmaRuleStats(BaseModel):
    """Statistics about loaded Sigma rules."""
    total_rules: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_status: dict[str, int] = Field(default_factory=dict)
    by_category: dict[str, int] = Field(default_factory=dict)
    techniques_covered: int = 0
