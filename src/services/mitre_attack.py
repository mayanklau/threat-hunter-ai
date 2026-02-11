"""
MITRE ATT&CK service for technique lookup, search, and management.
Handles loading ATT&CK data from STIX/JSON and indexing into vector store.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from src.core.config import get_settings, get_vector_store_config
from src.core.logging_config import get_logger
from src.core.exceptions import TechniqueNotFoundError
from src.models.attack import AttackTechnique, Mitigation, TechniqueSearchResult
from src.services.vector_store import get_vector_store

logger = get_logger(__name__)

COLLECTION_NAME = "mitre_attack_techniques"


class MitreAttackService:
    """
    Service for MITRE ATT&CK technique management.
    Loads techniques from STIX JSON, indexes them in ChromaDB,
    and provides lookup/search capabilities.
    """

    def __init__(self) -> None:
        self._settings = get_settings()
        self._techniques: dict[str, AttackTechnique] = {}
        self._vector_store = get_vector_store()
        self._loaded = False

    @property
    def technique_count(self) -> int:
        return len(self._techniques)

    def load_from_stix(self, stix_path: str | Path) -> int:
        """
        Load MITRE ATT&CK techniques from STIX JSON bundle.
        
        Args:
            stix_path: Path to enterprise-attack.json STIX bundle
            
        Returns:
            Number of techniques loaded
        """
        stix_path = Path(stix_path)
        if not stix_path.exists():
            logger.warning("STIX file not found", path=str(stix_path))
            return 0

        with open(stix_path, "r") as f:
            bundle = json.load(f)

        objects = bundle.get("objects", [])

        # Build lookup maps
        mitigations_map: dict[str, list[Mitigation]] = {}
        tactic_map: dict[str, str] = {}

        # First pass: collect relationships and tactics
        for obj in objects:
            obj_type = obj.get("type", "")

            if obj_type == "x-mitre-tactic":
                short_name = obj.get("x_mitre_shortname", "")
                tactic_map[obj.get("id", "")] = short_name

            elif obj_type == "course-of-action":
                ext_refs = obj.get("external_references", [])
                mid = ""
                for ref in ext_refs:
                    if ref.get("source_name") == "mitre-attack":
                        mid = ref.get("external_id", "")
                        break
                if mid:
                    # Store for later mapping
                    pass

        # Second pass: extract techniques
        for obj in objects:
            if obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
                continue

            ext_refs = obj.get("external_references", [])
            technique_id = ""
            url = ""
            for ref in ext_refs:
                if ref.get("source_name") == "mitre-attack":
                    technique_id = ref.get("external_id", "")
                    url = ref.get("url", "")
                    break

            if not technique_id:
                continue

            # Extract tactics from kill chain phases
            tactics = []
            for phase in obj.get("kill_chain_phases", []):
                if phase.get("kill_chain_name") == "mitre-attack":
                    tactics.append(phase.get("phase_name", ""))

            # Build technique
            technique = AttackTechnique(
                technique_id=technique_id,
                name=obj.get("name", ""),
                description=obj.get("description", ""),
                tactics=tactics,
                platforms=obj.get("x_mitre_platforms", []),
                data_sources=obj.get("x_mitre_data_sources", []),
                detection=obj.get("x_mitre_detection", ""),
                is_subtechnique=obj.get("x_mitre_is_subtechnique", False),
                url=url,
                domain="enterprise-attack",
                permissions_required=obj.get("x_mitre_permissions_required", []),
                effective_permissions=obj.get("x_mitre_effective_permissions", []),
                defense_bypassed=obj.get("x_mitre_defense_bypassed", []),
                impact_type=obj.get("x_mitre_impact_type", []),
            )

            # Handle parent technique for subtechniques
            if technique.is_subtechnique and "." in technique_id:
                technique.parent_technique_id = technique_id.split(".")[0]

            self._techniques[technique_id] = technique

        # Build subtechnique references
        for tid, technique in self._techniques.items():
            if technique.is_subtechnique and technique.parent_technique_id:
                parent = self._techniques.get(technique.parent_technique_id)
                if parent:
                    parent.subtechniques.append(tid)

        self._loaded = True
        logger.info("MITRE ATT&CK techniques loaded", count=len(self._techniques))
        return len(self._techniques)

    def load_from_json(self, json_path: str | Path) -> int:
        """Load techniques from a pre-processed JSON file."""
        json_path = Path(json_path)
        if not json_path.exists():
            logger.warning("JSON file not found", path=str(json_path))
            return 0

        with open(json_path, "r") as f:
            data = json.load(f)

        for item in data:
            technique = AttackTechnique(**item)
            self._techniques[technique.technique_id] = technique

        self._loaded = True
        logger.info("Techniques loaded from JSON", count=len(self._techniques))
        return len(self._techniques)

    def index_to_vector_store(self) -> int:
        """Index all loaded techniques into the vector store."""
        if not self._techniques:
            logger.warning("No techniques to index")
            return 0

        documents = []
        metadatas = []
        ids = []

        for tid, technique in self._techniques.items():
            documents.append(technique.to_searchable_text())
            metadatas.append({
                "technique_id": tid,
                "name": technique.name,
                "tactics": ",".join(technique.tactics),
                "platforms": ",".join(technique.platforms),
                "is_subtechnique": str(technique.is_subtechnique),
                "type": "mitre_technique",
            })
            ids.append(f"mitre_{tid}")

        self._vector_store.add_documents(
            COLLECTION_NAME, documents, metadatas, ids
        )

        logger.info("Techniques indexed to vector store", count=len(documents))
        return len(documents)

    def get_technique(self, technique_id: str) -> AttackTechnique:
        """
        Get a technique by its ID (e.g., T1486, T1059.001).
        
        Raises:
            TechniqueNotFoundError: If technique is not found
        """
        technique_id = technique_id.upper().strip()
        technique = self._techniques.get(technique_id)
        if not technique:
            raise TechniqueNotFoundError(
                f"Technique {technique_id} not found",
                details={"technique_id": technique_id}
            )
        return technique

    def search_techniques(
        self, query: str, n_results: int = 10
    ) -> list[TechniqueSearchResult]:
        """Search techniques using semantic similarity."""
        results = self._vector_store.search(COLLECTION_NAME, query, n_results)

        search_results = []
        if results and results.get("ids"):
            for i, doc_id in enumerate(results["ids"][0]):
                metadata = results["metadatas"][0][i] if results.get("metadatas") else {}
                distance = results["distances"][0][i] if results.get("distances") else 0
                tid = metadata.get("technique_id", "")

                technique = self._techniques.get(tid)
                if technique:
                    search_results.append(
                        TechniqueSearchResult(
                            technique=technique,
                            relevance_score=1 - distance,  # Convert distance to similarity
                            matched_on=metadata.get("name", ""),
                        )
                    )

        return search_results

    def get_techniques_by_tactic(self, tactic: str) -> list[AttackTechnique]:
        """Get all techniques for a given tactic."""
        tactic_normalized = tactic.lower().replace(" ", "-")
        return [
            t for t in self._techniques.values()
            if tactic_normalized in [ta.lower() for ta in t.tactics]
        ]

    def get_all_techniques(self) -> list[AttackTechnique]:
        """Get all loaded techniques."""
        return list(self._techniques.values())

    def export_techniques(self, output_path: str | Path) -> None:
        """Export techniques to JSON for faster loading."""
        output_path = Path(output_path)
        data = [t.model_dump() for t in self._techniques.values()]
        with open(output_path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        logger.info("Techniques exported", path=str(output_path), count=len(data))


# Singleton
_mitre_service: Optional[MitreAttackService] = None


def get_mitre_service() -> MitreAttackService:
    """Get the singleton MITRE ATT&CK service instance."""
    global _mitre_service
    if _mitre_service is None:
        _mitre_service = MitreAttackService()
    return _mitre_service
