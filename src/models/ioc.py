"""
Pydantic models for Threat Intelligence / IOC data.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    URL = "url"
    EMAIL = "email"
    CVE = "cve"


class ThreatSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class IOC(BaseModel):
    """Individual Indicator of Compromise."""
    ioc_id: str = ""
    type: IOCType
    value: str
    description: str = ""
    severity: ThreatSeverity = ThreatSeverity.UNKNOWN
    confidence: float = Field(default=0.0, ge=0.0, le=100.0)
    source: str = ""
    tags: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    is_active: bool = True
    context: dict = Field(default_factory=dict)


class ThreatActor(BaseModel):
    """Threat actor profile."""
    actor_id: str = ""
    name: str
    aliases: list[str] = Field(default_factory=list)
    description: str = ""
    techniques: list[str] = Field(default_factory=list)
    target_sectors: list[str] = Field(default_factory=list)
    iocs: list[IOC] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)


class ThreatIntelFeed(BaseModel):
    """Threat intelligence feed metadata."""
    name: str
    url: str = ""
    type: str = ""
    last_updated: Optional[datetime] = None
    ioc_count: int = 0
    enabled: bool = True


class IOCSearchResult(BaseModel):
    """Search result for IOC queries."""
    ioc: IOC
    relevance_score: float = 0.0


class ThreatIntelSummary(BaseModel):
    """Summary of loaded threat intelligence."""
    total_iocs: int = 0
    by_type: dict[str, int] = Field(default_factory=dict)
    by_severity: dict[str, int] = Field(default_factory=dict)
    feeds: list[ThreatIntelFeed] = Field(default_factory=list)
    last_updated: Optional[datetime] = None
