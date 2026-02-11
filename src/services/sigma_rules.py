"""
Sigma detection rules service.
Handles loading, searching, and converting Sigma rules.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import yaml

from src.core.config import get_settings
from src.core.logging_config import get_logger
from src.core.exceptions import SigmaRuleError
from src.models.sigma import SigmaRule, SigmaLogSource, SigmaDetection, SigmaRuleStats, SigmaRuleSearchResult
from src.services.vector_store import get_vector_store

logger = get_logger(__name__)

COLLECTION_NAME = "sigma_detection_rules"


class SigmaRulesService:
    """
    Service for managing Sigma detection rules.
    Supports loading from YAML files, semantic search,
    and conversion to Elasticsearch/Splunk queries.
    """

    def __init__(self) -> None:
        self._settings = get_settings()
        self._rules: dict[str, SigmaRule] = {}
        self._technique_index: dict[str, list[str]] = {}  # technique_id -> [rule_ids]
        self._vector_store = get_vector_store()

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    def load_from_directory(self, rules_dir: str | Path) -> int:
        """
        Recursively load Sigma rules from a directory of YAML files.
        
        Args:
            rules_dir: Path to directory containing Sigma rules
            
        Returns:
            Number of rules loaded
        """
        rules_dir = Path(rules_dir)
        if not rules_dir.exists():
            logger.warning("Sigma rules directory not found", path=str(rules_dir))
            return 0

        count = 0
        errors = 0

        for yaml_file in rules_dir.rglob("*.yml"):
            try:
                rule = self._parse_rule_file(yaml_file)
                if rule:
                    self._rules[rule.rule_id or rule.title] = rule
                    # Build technique index
                    for tid in rule.attack_techniques:
                        if tid not in self._technique_index:
                            self._technique_index[tid] = []
                        self._technique_index[tid].append(rule.rule_id or rule.title)
                    count += 1
            except Exception as e:
                errors += 1
                if errors <= 5:
                    logger.debug("Failed to parse Sigma rule", file=str(yaml_file), error=str(e))

        logger.info(
            "Sigma rules loaded",
            count=count,
            errors=errors,
            techniques_covered=len(self._technique_index),
        )
        return count

    def _parse_rule_file(self, filepath: Path) -> Optional[SigmaRule]:
        """Parse a single Sigma rule YAML file."""
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw_yaml = f.read()
                data = yaml.safe_load(raw_yaml)

            if not isinstance(data, dict):
                return None

            # Parse logsource
            ls_data = data.get("logsource", {})
            logsource = SigmaLogSource(
                category=ls_data.get("category"),
                product=ls_data.get("product"),
                service=ls_data.get("service"),
                definition=ls_data.get("definition"),
            )

            # Parse detection
            det_data = data.get("detection", {})
            detection = SigmaDetection(
                raw=det_data,
                condition=det_data.get("condition", ""),
            )

            # Parse tags
            tags = data.get("tags", [])
            if not isinstance(tags, list):
                tags = []

            rule = SigmaRule(
                rule_id=data.get("id", ""),
                title=data.get("title", filepath.stem),
                description=data.get("description", ""),
                status=data.get("status", "experimental"),
                level=data.get("level", "medium"),
                author=data.get("author", ""),
                date=str(data.get("date", "")),
                modified=str(data.get("modified", "")),
                references=data.get("references", []) or [],
                tags=tags,
                logsource=logsource,
                detection=detection,
                falsepositives=data.get("falsepositives", []) or [],
                fields=data.get("fields", []) or [],
                filename=filepath.name,
                raw_yaml=raw_yaml,
            )
            return rule

        except yaml.YAMLError:
            return None

    def load_from_json(self, json_path: str | Path) -> int:
        """Load pre-processed rules from JSON."""
        json_path = Path(json_path)
        if not json_path.exists():
            return 0

        with open(json_path, "r") as f:
            data = json.load(f)

        for item in data:
            rule = SigmaRule(**item)
            self._rules[rule.rule_id or rule.title] = rule
            for tid in rule.attack_techniques:
                if tid not in self._technique_index:
                    self._technique_index[tid] = []
                self._technique_index[tid].append(rule.rule_id or rule.title)

        logger.info("Sigma rules loaded from JSON", count=len(data))
        return len(data)

    def index_to_vector_store(self) -> int:
        """Index all loaded rules into the vector store."""
        if not self._rules:
            return 0

        documents = []
        metadatas = []
        ids = []

        for rule_key, rule in self._rules.items():
            documents.append(rule.to_searchable_text())
            metadatas.append({
                "rule_id": rule.rule_id,
                "title": rule.title,
                "level": rule.level,
                "status": rule.status,
                "techniques": ",".join(rule.attack_techniques),
                "category": rule.logsource.category or "",
                "product": rule.logsource.product or "",
                "type": "sigma_rule",
            })
            ids.append(f"sigma_{rule.rule_id or rule_key[:32]}")

        self._vector_store.add_documents(COLLECTION_NAME, documents, metadatas, ids)
        logger.info("Sigma rules indexed to vector store", count=len(documents))
        return len(documents)

    def get_rules_by_technique(self, technique_id: str) -> list[SigmaRule]:
        """Get all Sigma rules mapped to a MITRE ATT&CK technique."""
        technique_id = technique_id.upper().strip()
        rule_keys = self._technique_index.get(technique_id, [])
        return [self._rules[k] for k in rule_keys if k in self._rules]

    def search_rules(self, query: str, n_results: int = 10) -> list[SigmaRuleSearchResult]:
        """Search rules using semantic similarity."""
        results = self._vector_store.search(COLLECTION_NAME, query, n_results)

        search_results = []
        if results and results.get("ids"):
            for i, doc_id in enumerate(results["ids"][0]):
                metadata = results["metadatas"][0][i] if results.get("metadatas") else {}
                distance = results["distances"][0][i] if results.get("distances") else 0
                rule_id = metadata.get("rule_id", "")
                title = metadata.get("title", "")

                rule = self._rules.get(rule_id) or self._rules.get(title)
                if rule:
                    search_results.append(
                        SigmaRuleSearchResult(
                            rule=rule,
                            relevance_score=1 - distance,
                        )
                    )

        return search_results

    def convert_to_elasticsearch(self, rule: SigmaRule) -> str:
        """
        Convert a Sigma rule to Elasticsearch query string.
        This is a simplified converter - for production use, consider pySigma.
        """
        detection = rule.detection.raw
        condition = rule.detection.condition
        
        if not detection:
            return ""

        query_parts = []

        for key, value in detection.items():
            if key == "condition":
                continue

            if isinstance(value, dict):
                for field, pattern in value.items():
                    if field.endswith("|contains"):
                        field_name = field.replace("|contains", "")
                        if isinstance(pattern, list):
                            or_parts = [f'{field_name}:*{p}*' for p in pattern]
                            query_parts.append(f"({' OR '.join(or_parts)})")
                        else:
                            query_parts.append(f'{field_name}:*{pattern}*')
                    elif field.endswith("|endswith"):
                        field_name = field.replace("|endswith", "")
                        if isinstance(pattern, list):
                            or_parts = [f'{field_name}:*{p}' for p in pattern]
                            query_parts.append(f"({' OR '.join(or_parts)})")
                        else:
                            query_parts.append(f'{field_name}:*{pattern}')
                    elif field.endswith("|startswith"):
                        field_name = field.replace("|startswith", "")
                        if isinstance(pattern, list):
                            or_parts = [f'{field_name}:{p}*' for p in pattern]
                            query_parts.append(f"({' OR '.join(or_parts)})")
                        else:
                            query_parts.append(f'{field_name}:{pattern}*')
                    else:
                        if isinstance(pattern, list):
                            or_parts = [f'{field}:"{p}"' for p in pattern]
                            query_parts.append(f"({' OR '.join(or_parts)})")
                        else:
                            query_parts.append(f'{field}:"{pattern}"')

        operator = " AND "
        if condition and "or" in condition.lower():
            operator = " OR "

        return operator.join(query_parts) if query_parts else ""

    def convert_to_splunk(self, rule: SigmaRule) -> str:
        """Convert a Sigma rule to Splunk SPL query (simplified)."""
        detection = rule.detection.raw
        if not detection:
            return ""

        search_parts = []
        index = "*"

        if rule.logsource.product:
            index = rule.logsource.product

        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, dict):
                for field, pattern in value.items():
                    clean_field = field.split("|")[0]
                    if isinstance(pattern, list):
                        or_parts = [f'{clean_field}="{p}"' for p in pattern]
                        search_parts.append(f"({' OR '.join(or_parts)})")
                    else:
                        search_parts.append(f'{clean_field}="{pattern}"')

        spl = f"index={index} " + " ".join(search_parts)
        return spl

    def get_stats(self) -> SigmaRuleStats:
        """Get statistics about loaded rules."""
        by_severity: dict[str, int] = {}
        by_status: dict[str, int] = {}
        by_category: dict[str, int] = {}

        for rule in self._rules.values():
            by_severity[rule.level] = by_severity.get(rule.level, 0) + 1
            by_status[rule.status] = by_status.get(rule.status, 0) + 1
            cat = rule.logsource.category or "unknown"
            by_category[cat] = by_category.get(cat, 0) + 1

        return SigmaRuleStats(
            total_rules=len(self._rules),
            by_severity=by_severity,
            by_status=by_status,
            by_category=by_category,
            techniques_covered=len(self._technique_index),
        )

    def export_rules(self, output_path: str | Path) -> None:
        """Export rules to JSON."""
        data = [r.model_dump() for r in self._rules.values()]
        with open(output_path, "w") as f:
            json.dump(data, f, indent=2, default=str)


# Singleton
_sigma_service: Optional[SigmaRulesService] = None


def get_sigma_service() -> SigmaRulesService:
    global _sigma_service
    if _sigma_service is None:
        _sigma_service = SigmaRulesService()
    return _sigma_service
