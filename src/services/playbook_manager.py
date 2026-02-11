"""
Incident Response Playbook management service.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import yaml

from src.core.config import get_settings
from src.core.logging_config import get_logger
from src.core.exceptions import PlaybookNotFoundError
from src.models.playbook import IRPlaybook, PlaybookPhase
from src.services.vector_store import get_vector_store

logger = get_logger(__name__)

COLLECTION_NAME = "ir_playbooks"


class PlaybookManager:
    """
    Manages IR playbooks - loading, searching, and mapping to ATT&CK techniques.
    """

    def __init__(self) -> None:
        self._settings = get_settings()
        self._playbooks: dict[str, IRPlaybook] = {}
        self._technique_index: dict[str, list[str]] = {}
        self._category_index: dict[str, list[str]] = {}
        self._vector_store = get_vector_store()

    @property
    def playbook_count(self) -> int:
        return len(self._playbooks)

    def load_from_directory(self, playbooks_dir: str | Path) -> int:
        """Load playbooks from a directory of YAML files."""
        playbooks_dir = Path(playbooks_dir)
        if not playbooks_dir.exists():
            logger.warning("Playbooks directory not found", path=str(playbooks_dir))
            return 0

        count = 0
        for yaml_file in playbooks_dir.glob("*.yaml"):
            try:
                playbook = self._parse_playbook_file(yaml_file)
                if playbook:
                    self._playbooks[playbook.playbook_id] = playbook
                    self._index_playbook(playbook)
                    count += 1
            except Exception as e:
                logger.error("Failed to parse playbook", file=str(yaml_file), error=str(e))

        # Also check .yml extension
        for yaml_file in playbooks_dir.glob("*.yml"):
            try:
                playbook = self._parse_playbook_file(yaml_file)
                if playbook:
                    self._playbooks[playbook.playbook_id] = playbook
                    self._index_playbook(playbook)
                    count += 1
            except Exception as e:
                logger.error("Failed to parse playbook", file=str(yaml_file), error=str(e))

        logger.info("Playbooks loaded", count=count)
        return count

    def _parse_playbook_file(self, filepath: Path) -> Optional[IRPlaybook]:
        """Parse a playbook YAML file."""
        with open(filepath, "r") as f:
            data = yaml.safe_load(f)

        if not isinstance(data, dict):
            return None

        phases = []
        for phase_data in data.get("phases", []):
            phases.append(PlaybookPhase(
                phase_number=phase_data.get("phase_number", 0),
                name=phase_data.get("name", ""),
                description=phase_data.get("description", ""),
                actions=phase_data.get("actions", []),
                tools=phase_data.get("tools", []),
                artifacts_to_collect=phase_data.get("artifacts_to_collect", []),
                escalation_criteria=phase_data.get("escalation_criteria", []),
                time_limit_minutes=phase_data.get("time_limit_minutes"),
            ))

        playbook = IRPlaybook(
            playbook_id=data.get("playbook_id", filepath.stem),
            name=data.get("name", filepath.stem),
            description=data.get("description", ""),
            category=data.get("category", ""),
            severity=data.get("severity", "high"),
            attack_techniques=data.get("attack_techniques", []),
            triggers=data.get("triggers", []),
            phases=phases,
            containment_actions=data.get("containment_actions", []),
            eradication_steps=data.get("eradication_steps", []),
            recovery_steps=data.get("recovery_steps", []),
            lessons_learned_template=data.get("lessons_learned_template", []),
            references=data.get("references", []),
            author=data.get("author", ""),
            version=data.get("version", "1.0"),
        )
        return playbook

    def _index_playbook(self, playbook: IRPlaybook) -> None:
        """Index playbook for quick lookups."""
        for tid in playbook.attack_techniques:
            if tid not in self._technique_index:
                self._technique_index[tid] = []
            self._technique_index[tid].append(playbook.playbook_id)

        cat = playbook.category.lower()
        if cat not in self._category_index:
            self._category_index[cat] = []
        self._category_index[cat].append(playbook.playbook_id)

    def index_to_vector_store(self) -> int:
        """Index all playbooks into the vector store."""
        if not self._playbooks:
            return 0

        documents = []
        metadatas = []
        ids = []

        for pb_id, pb in self._playbooks.items():
            documents.append(pb.to_searchable_text())
            metadatas.append({
                "playbook_id": pb_id,
                "name": pb.name,
                "category": pb.category,
                "severity": pb.severity,
                "techniques": ",".join(pb.attack_techniques),
                "type": "playbook",
            })
            ids.append(f"pb_{pb_id}")

        self._vector_store.add_documents(COLLECTION_NAME, documents, metadatas, ids)
        logger.info("Playbooks indexed to vector store", count=len(documents))
        return len(documents)

    def get_playbook(self, playbook_id: str) -> IRPlaybook:
        """Get a playbook by ID."""
        pb = self._playbooks.get(playbook_id)
        if not pb:
            # Try fuzzy match by name
            for pid, playbook in self._playbooks.items():
                if playbook_id.lower() in playbook.name.lower() or playbook_id.lower() in pid.lower():
                    return playbook
            raise PlaybookNotFoundError(f"Playbook not found: {playbook_id}")
        return pb

    def get_playbooks_by_technique(self, technique_id: str) -> list[IRPlaybook]:
        """Get playbooks mapped to a technique."""
        technique_id = technique_id.upper().strip()
        pb_ids = self._technique_index.get(technique_id, [])
        return [self._playbooks[pid] for pid in pb_ids if pid in self._playbooks]

    def get_playbooks_by_category(self, category: str) -> list[IRPlaybook]:
        """Get playbooks by category."""
        pb_ids = self._category_index.get(category.lower(), [])
        return [self._playbooks[pid] for pid in pb_ids if pid in self._playbooks]

    def search_playbooks(self, query: str, n_results: int = 5) -> list[IRPlaybook]:
        """Search playbooks using semantic similarity."""
        results = self._vector_store.search(COLLECTION_NAME, query, n_results)

        playbooks = []
        if results and results.get("ids"):
            for i, doc_id in enumerate(results["ids"][0]):
                metadata = results["metadatas"][0][i] if results.get("metadatas") else {}
                pb_id = metadata.get("playbook_id", "")
                pb = self._playbooks.get(pb_id)
                if pb:
                    playbooks.append(pb)

        return playbooks

    def get_all_playbooks(self) -> list[IRPlaybook]:
        """Get all loaded playbooks."""
        return list(self._playbooks.values())


# Singleton
_playbook_manager: Optional[PlaybookManager] = None


def get_playbook_manager() -> PlaybookManager:
    global _playbook_manager
    if _playbook_manager is None:
        _playbook_manager = PlaybookManager()
    return _playbook_manager
