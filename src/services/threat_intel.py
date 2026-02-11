"""
Threat intelligence service for IOC management and correlation.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from src.core.config import get_settings
from src.core.logging_config import get_logger
from src.models.ioc import IOC, IOCType, ThreatSeverity, ThreatIntelSummary, IOCSearchResult
from src.services.vector_store import get_vector_store

logger = get_logger(__name__)

COLLECTION_NAME = "threat_indicators"


class ThreatIntelService:
    """
    Service for managing threat intelligence and IOCs.
    Supports loading from JSON feeds, correlation with ATT&CK techniques,
    and semantic search.
    """

    def __init__(self) -> None:
        self._settings = get_settings()
        self._iocs: dict[str, IOC] = {}
        self._type_index: dict[str, list[str]] = {}
        self._technique_index: dict[str, list[str]] = {}
        self._vector_store = get_vector_store()

    @property
    def ioc_count(self) -> int:
        return len(self._iocs)

    def load_from_json(self, json_path: str | Path) -> int:
        """Load IOCs from a JSON file."""
        json_path = Path(json_path)
        if not json_path.exists():
            logger.warning("IOC file not found", path=str(json_path))
            return 0

        with open(json_path, "r") as f:
            data = json.load(f)

        count = 0
        items = data if isinstance(data, list) else data.get("iocs", data.get("indicators", []))

        for item in items:
            try:
                ioc = self._parse_ioc(item)
                if ioc:
                    self._iocs[ioc.ioc_id] = ioc
                    self._index_ioc(ioc)
                    count += 1
            except Exception as e:
                logger.debug("Failed to parse IOC", error=str(e))

        logger.info("IOCs loaded", count=count, source=str(json_path))
        return count

    def _parse_ioc(self, data: dict[str, Any]) -> Optional[IOC]:
        """Parse a raw IOC dictionary into an IOC model."""
        ioc_type_str = data.get("type", "").lower()
        type_map = {
            "ip": IOCType.IP, "ipv4": IOCType.IP, "ipv6": IOCType.IP,
            "domain": IOCType.DOMAIN, "hostname": IOCType.DOMAIN,
            "md5": IOCType.HASH_MD5, "hash_md5": IOCType.HASH_MD5,
            "sha1": IOCType.HASH_SHA1, "hash_sha1": IOCType.HASH_SHA1,
            "sha256": IOCType.HASH_SHA256, "hash_sha256": IOCType.HASH_SHA256,
            "url": IOCType.URL, "uri": IOCType.URL,
            "email": IOCType.EMAIL,
            "cve": IOCType.CVE,
        }
        ioc_type = type_map.get(ioc_type_str)
        if not ioc_type:
            return None

        value = data.get("value", data.get("indicator", ""))
        if not value:
            return None

        severity_str = data.get("severity", "unknown").lower()
        severity_map = {
            "critical": ThreatSeverity.CRITICAL,
            "high": ThreatSeverity.HIGH,
            "medium": ThreatSeverity.MEDIUM,
            "low": ThreatSeverity.LOW,
        }
        severity = severity_map.get(severity_str, ThreatSeverity.UNKNOWN)

        return IOC(
            ioc_id=data.get("id", str(uuid.uuid4())[:8]),
            type=ioc_type,
            value=value,
            description=data.get("description", ""),
            severity=severity,
            confidence=float(data.get("confidence", 0)),
            source=data.get("source", ""),
            tags=data.get("tags", []),
            attack_techniques=data.get("attack_techniques", data.get("mitre_techniques", [])),
            is_active=data.get("is_active", True),
            context=data.get("context", {}),
        )

    def _index_ioc(self, ioc: IOC) -> None:
        """Index an IOC for quick lookups."""
        type_key = ioc.type.value
        if type_key not in self._type_index:
            self._type_index[type_key] = []
        self._type_index[type_key].append(ioc.ioc_id)

        for tid in ioc.attack_techniques:
            if tid not in self._technique_index:
                self._technique_index[tid] = []
            self._technique_index[tid].append(ioc.ioc_id)

    def add_ioc(self, ioc: IOC) -> None:
        """Add a single IOC."""
        if not ioc.ioc_id:
            ioc.ioc_id = str(uuid.uuid4())[:8]
        self._iocs[ioc.ioc_id] = ioc
        self._index_ioc(ioc)

    def index_to_vector_store(self) -> int:
        """Index all IOCs into the vector store."""
        if not self._iocs:
            return 0

        documents = []
        metadatas = []
        ids = []

        for ioc_id, ioc in self._iocs.items():
            doc = f"{ioc.type.value}: {ioc.value} - {ioc.description} Tags: {', '.join(ioc.tags)}"
            documents.append(doc)
            metadatas.append({
                "ioc_id": ioc_id,
                "type": ioc.type.value,
                "value": ioc.value,
                "severity": ioc.severity.value,
                "source": ioc.source,
                "data_type": "ioc",
            })
            ids.append(f"ioc_{ioc_id}")

        self._vector_store.add_documents(COLLECTION_NAME, documents, metadatas, ids)
        logger.info("IOCs indexed to vector store", count=len(documents))
        return len(documents)

    def get_iocs_by_technique(self, technique_id: str) -> list[IOC]:
        """Get IOCs associated with a MITRE ATT&CK technique."""
        technique_id = technique_id.upper().strip()
        ioc_ids = self._technique_index.get(technique_id, [])
        return [self._iocs[iid] for iid in ioc_ids if iid in self._iocs]

    def get_iocs_by_type(self, ioc_type: IOCType) -> list[IOC]:
        """Get all IOCs of a specific type."""
        ioc_ids = self._type_index.get(ioc_type.value, [])
        return [self._iocs[iid] for iid in ioc_ids if iid in self._iocs]

    def search_iocs(self, query: str, n_results: int = 10) -> list[IOCSearchResult]:
        """Search IOCs using semantic similarity."""
        results = self._vector_store.search(COLLECTION_NAME, query, n_results)

        search_results = []
        if results and results.get("ids"):
            for i, doc_id in enumerate(results["ids"][0]):
                metadata = results["metadatas"][0][i] if results.get("metadatas") else {}
                distance = results["distances"][0][i] if results.get("distances") else 0
                ioc_id = metadata.get("ioc_id", "")

                ioc = self._iocs.get(ioc_id)
                if ioc:
                    search_results.append(
                        IOCSearchResult(ioc=ioc, relevance_score=1 - distance)
                    )

        return search_results

    def get_summary(self) -> ThreatIntelSummary:
        """Get summary statistics."""
        by_type: dict[str, int] = {}
        by_severity: dict[str, int] = {}

        for ioc in self._iocs.values():
            by_type[ioc.type.value] = by_type.get(ioc.type.value, 0) + 1
            by_severity[ioc.severity.value] = by_severity.get(ioc.severity.value, 0) + 1

        return ThreatIntelSummary(
            total_iocs=len(self._iocs),
            by_type=by_type,
            by_severity=by_severity,
            last_updated=datetime.utcnow(),
        )

    def generate_es_ioc_query(self, ioc_type: Optional[IOCType] = None) -> str:
        """Generate an Elasticsearch query to search for known IOCs."""
        iocs_to_query = (
            self.get_iocs_by_type(ioc_type) if ioc_type
            else list(self._iocs.values())
        )

        if not iocs_to_query:
            return ""

        parts = []
        ip_iocs = [i.value for i in iocs_to_query if i.type == IOCType.IP]
        domain_iocs = [i.value for i in iocs_to_query if i.type == IOCType.DOMAIN]
        hash_iocs = [i.value for i in iocs_to_query if i.type in (IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256)]

        if ip_iocs:
            parts.append(f'(destination.ip:({" OR ".join(ip_iocs[:50])}) OR source.ip:({" OR ".join(ip_iocs[:50])}))')
        if domain_iocs:
            parts.append(f'dns.question.name:({" OR ".join(domain_iocs[:50])})')
        if hash_iocs:
            parts.append(f'(file.hash.sha256:({" OR ".join(hash_iocs[:50])}) OR file.hash.md5:({" OR ".join(hash_iocs[:50])}))')

        return " OR ".join(parts)


# Singleton
_ti_service: Optional[ThreatIntelService] = None


def get_threat_intel_service() -> ThreatIntelService:
    global _ti_service
    if _ti_service is None:
        _ti_service = ThreatIntelService()
    return _ti_service
