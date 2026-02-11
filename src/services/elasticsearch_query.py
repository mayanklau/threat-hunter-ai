"""
Elasticsearch query generation service.
Generates ES queries for threat hunting based on MITRE techniques and Sigma rules.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from src.core.logging_config import get_logger
from src.models.attack import AttackTechnique
from src.models.sigma import SigmaRule
from src.models.hunting_plan import ESQuery

logger = get_logger(__name__)


# Mapping of common MITRE data sources to ECS fields
ECS_FIELD_MAP = {
    "process": {
        "creation": "event.action:\"process_created\" OR event.category:\"process\"",
        "fields": ["process.name", "process.command_line", "process.executable", "process.pid",
                    "process.parent.name", "process.parent.command_line", "user.name"],
    },
    "file": {
        "creation": "event.category:\"file\" AND event.action:(\"creation\" OR \"modification\")",
        "fields": ["file.path", "file.name", "file.extension", "file.hash.sha256", "process.name"],
    },
    "network": {
        "connection": "event.category:\"network\"",
        "fields": ["destination.ip", "destination.port", "source.ip", "network.protocol",
                    "dns.question.name", "process.name"],
    },
    "registry": {
        "modification": "event.category:\"registry\"",
        "fields": ["registry.path", "registry.key", "registry.value", "registry.data.strings",
                    "process.name"],
    },
    "authentication": {
        "logon": "event.category:\"authentication\"",
        "fields": ["user.name", "source.ip", "event.outcome", "winlog.event_id"],
    },
    "dns": {
        "query": "event.category:\"dns\" OR dns.question.name:*",
        "fields": ["dns.question.name", "dns.resolved_ip", "source.ip", "process.name"],
    },
    "command": {
        "execution": "event.category:\"process\" AND process.command_line:*",
        "fields": ["process.command_line", "process.name", "process.parent.name", "user.name"],
    },
}

# Technique-specific query templates
TECHNIQUE_QUERIES: dict[str, list[dict[str, str]]] = {
    "T1486": [
        {
            "name": "Data Encryption for Impact - Ransomware Activity",
            "description": "Detect potential ransomware encryption activity via file modifications",
            "query": '(event.category:"file" AND event.action:"modification") AND file.extension:("encrypted" OR "locked" OR "crypt" OR "enc" OR "cry")',
            "fp_guidance": "Legitimate encryption software may trigger. Verify process ancestry.",
        },
        {
            "name": "Volume Shadow Copy Deletion",
            "description": "Detect deletion of shadow copies commonly done before ransomware encryption",
            "query": 'process.command_line:(*vssadmin* AND *delete* AND *shadows*) OR process.command_line:(*wmic* AND *shadowcopy* AND *delete*)',
            "fp_guidance": "Some backup software deletes shadow copies. Verify context.",
        },
        {
            "name": "Ransomware Note Creation",
            "description": "Detect creation of common ransomware note filenames",
            "query": 'event.category:"file" AND file.name:("README.txt" OR "DECRYPT*" OR "HOW_TO_DECRYPT*" OR "RECOVER*" OR "ransom*")',
            "fp_guidance": "Check for mass creation in short time period.",
        },
    ],
    "T1059": [
        {
            "name": "Suspicious Command Interpreter Execution",
            "description": "Detect suspicious command-line interpreter usage",
            "query": 'process.name:("cmd.exe" OR "powershell.exe" OR "bash" OR "sh") AND process.parent.name:NOT("explorer.exe" OR "svchost.exe")',
            "fp_guidance": "Filter administrative terminals. Focus on unusual parent processes.",
        },
    ],
    "T1078": [
        {
            "name": "Valid Account - Unusual Logon",
            "description": "Detect logons from unusual locations or times",
            "query": 'event.category:"authentication" AND event.outcome:"success" AND NOT source.ip:(10.* OR 172.16.* OR 192.168.*)',
            "fp_guidance": "Remote workers may trigger. Correlate with VPN logs.",
        },
    ],
    "T1021": [
        {
            "name": "Remote Services - Lateral Movement",
            "description": "Detect usage of remote services for lateral movement",
            "query": '(event.action:"logon" AND winlog.event_id:(4624 OR 4625) AND winlog.logon.type:(3 OR 10)) OR (destination.port:(3389 OR 22 OR 5985 OR 5986))',
            "fp_guidance": "Administrators use these legitimately. Look for anomalous patterns.",
        },
    ],
    "T1053": [
        {
            "name": "Scheduled Task Creation",
            "description": "Detect creation of scheduled tasks for persistence",
            "query": 'process.command_line:(*schtasks* AND */create*) OR (winlog.event_id:4698)',
            "fp_guidance": "System updates create scheduled tasks. Check task action for suspicious binaries.",
        },
    ],
}


class ElasticsearchQueryService:
    """
    Generates Elasticsearch queries for threat hunting.
    Combines predefined templates with dynamic query generation
    based on technique characteristics and Sigma rule conversion.
    """

    def __init__(self, index_pattern: str = "logs-*") -> None:
        self._index_pattern = index_pattern

    def generate_queries_for_technique(
        self, technique: AttackTechnique, time_range: str = "now-24h"
    ) -> list[ESQuery]:
        """
        Generate Elasticsearch queries for a MITRE ATT&CK technique.
        Uses predefined templates and dynamic generation based on technique data.
        """
        queries: list[ESQuery] = []

        # Check for predefined queries
        tid = technique.technique_id
        parent_tid = tid.split(".")[0] if "." in tid else tid

        if parent_tid in TECHNIQUE_QUERIES:
            for template in TECHNIQUE_QUERIES[parent_tid]:
                queries.append(ESQuery(
                    name=template["name"],
                    description=template["description"],
                    query_string=template["query"],
                    index_pattern=self._index_pattern,
                    time_range=time_range,
                    false_positive_guidance=template.get("fp_guidance", ""),
                ))

        # Generate dynamic queries based on data sources
        dynamic_queries = self._generate_from_data_sources(technique, time_range)
        queries.extend(dynamic_queries)

        # Generate KQL-based queries from technique description keywords
        keyword_query = self._generate_from_keywords(technique, time_range)
        if keyword_query:
            queries.append(keyword_query)

        return queries

    def _generate_from_data_sources(
        self, technique: AttackTechnique, time_range: str
    ) -> list[ESQuery]:
        """Generate queries based on technique's required data sources."""
        queries = []

        for ds in technique.data_sources:
            ds_lower = ds.lower()
            for category, config in ECS_FIELD_MAP.items():
                if category in ds_lower:
                    for sub_key, base_query in config.items():
                        if sub_key == "fields":
                            continue
                        query = ESQuery(
                            name=f"{technique.technique_id} - {category.title()} {sub_key.title()} Detection",
                            description=f"Monitor {category} {sub_key} events for {technique.name}",
                            query_string=base_query,
                            index_pattern=self._index_pattern,
                            time_range=time_range,
                            fields=config.get("fields", []),
                            expected_results=f"Events related to {technique.name} via {category} monitoring",
                        )
                        queries.append(query)
                    break

        return queries

    def _generate_from_keywords(
        self, technique: AttackTechnique, time_range: str
    ) -> Optional[ESQuery]:
        """Generate a broad keyword-based query from technique description."""
        # Extract key terms from technique name
        name_terms = technique.name.lower().split()
        # Filter out common words
        stop_words = {"the", "a", "an", "or", "and", "of", "for", "to", "in", "on", "via", "using", "with"}
        keywords = [t for t in name_terms if t not in stop_words and len(t) > 2]

        if not keywords:
            return None

        kql_parts = [f'message:*{kw}*' for kw in keywords[:4]]
        query_string = " OR ".join(kql_parts)

        return ESQuery(
            name=f"{technique.technique_id} - Keyword Hunt",
            description=f"Broad keyword search for {technique.name} indicators in log messages",
            query_string=query_string,
            index_pattern=self._index_pattern,
            time_range=time_range,
            false_positive_guidance="Broad search - expect noise. Use for initial triage only.",
        )

    def generate_query_dsl(self, query_string: str, time_range: str = "now-24h") -> dict[str, Any]:
        """Convert a KQL query string to Elasticsearch Query DSL."""
        return {
            "query": {
                "bool": {
                    "must": [
                        {"query_string": {"query": query_string}},
                    ],
                    "filter": [
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": time_range,
                                    "lte": "now",
                                }
                            }
                        }
                    ],
                }
            },
            "size": 100,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": True,
        }

    def sigma_to_es_query(self, rule: SigmaRule, time_range: str = "now-24h") -> ESQuery:
        """Convert a Sigma rule to an Elasticsearch query."""
        from src.services.sigma_rules import SigmaRulesService
        converter = SigmaRulesService()
        es_query_string = converter.convert_to_elasticsearch(rule)

        return ESQuery(
            name=f"Sigma: {rule.title}",
            description=rule.description,
            query_string=es_query_string,
            query_dsl=self.generate_query_dsl(es_query_string, time_range) if es_query_string else {},
            index_pattern=self._index_pattern,
            time_range=time_range,
            false_positive_guidance="; ".join(rule.falsepositives) if rule.falsepositives else "",
        )


# Singleton
_es_service: Optional[ElasticsearchQueryService] = None


def get_es_query_service() -> ElasticsearchQueryService:
    global _es_service
    if _es_service is None:
        _es_service = ElasticsearchQueryService()
    return _es_service
