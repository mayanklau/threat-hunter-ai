"""
TEPES Data Ingestion Pipeline
Loads all data sources into the ChromaDB vector store for semantic search.
"""

from __future__ import annotations

import json
from pathlib import Path

from src.core.config import get_settings
from src.core.logging_config import get_logger
from src.services.vector_store import get_vector_store
from src.services.mitre_attack import get_mitre_service
from src.services.sigma_rules import get_sigma_service
from src.services.threat_intel import get_threat_intel_service
from src.services.playbook_manager import get_playbook_manager

logger = get_logger(__name__)


async def ingest_mitre(vector_store) -> int:
    """Ingest MITRE ATT&CK techniques into vector store."""
    mitre = get_mitre_service()
    count = mitre.load_data()

    if count == 0:
        logger.warning("No MITRE data to ingest")
        return 0

    documents = []
    metadatas = []
    ids = []

    for technique in mitre.get_all_techniques():
        doc_text = (
            f"{technique.technique_id} {technique.name}\n"
            f"Tactics: {', '.join(technique.tactics)}\n"
            f"Platforms: {', '.join(technique.platforms)}\n"
            f"{technique.description}"
        )
        documents.append(doc_text)
        metadatas.append({
            "technique_id": technique.technique_id,
            "name": technique.name,
            "source": "mitre_attack",
            "tactics": ",".join(technique.tactics),
        })
        ids.append(f"mitre_{technique.technique_id}")

    vector_store.add_documents(
        collection_name="mitre_techniques",
        documents=documents,
        metadatas=metadatas,
        ids=ids,
    )

    logger.info("MITRE techniques ingested", count=len(documents))
    return len(documents)


async def ingest_sigma(vector_store) -> int:
    """Ingest Sigma rules into vector store."""
    sigma = get_sigma_service()
    count = sigma.load_rules()

    if count == 0:
        logger.warning("No Sigma rules to ingest")
        return 0

    documents = []
    metadatas = []
    ids = []

    for rule in sigma.get_all_rules():
        doc_text = (
            f"{rule.title}\n"
            f"Level: {rule.level}\n"
            f"Tags: {', '.join(rule.tags)}\n"
            f"{rule.description or ''}"
        )
        documents.append(doc_text)
        metadatas.append({
            "rule_id": rule.id,
            "title": rule.title,
            "level": rule.level,
            "source": "sigma",
        })
        ids.append(f"sigma_{rule.id}")

    vector_store.add_documents(
        collection_name="sigma_rules",
        documents=documents,
        metadatas=metadatas,
        ids=ids,
    )

    logger.info("Sigma rules ingested", count=len(documents))
    return len(documents)


async def ingest_playbooks(vector_store) -> int:
    """Ingest IR playbooks into vector store."""
    pm = get_playbook_manager()
    count = pm.load_playbooks()

    if count == 0:
        logger.warning("No playbooks to ingest")
        return 0

    documents = []
    metadatas = []
    ids = []

    for playbook in pm.get_all_playbooks():
        phase_text = "\n".join(
            f"Phase {p.phase_number}: {p.name} - {p.description}"
            for p in playbook.phases
        )
        doc_text = (
            f"{playbook.name}\n"
            f"Category: {playbook.category}\n"
            f"Techniques: {', '.join(playbook.mitre_techniques)}\n"
            f"{playbook.description}\n{phase_text}"
        )
        documents.append(doc_text)
        metadatas.append({
            "playbook_id": playbook.playbook_id,
            "name": playbook.name,
            "category": playbook.category,
            "source": "playbook",
        })
        ids.append(f"playbook_{playbook.playbook_id}")

    vector_store.add_documents(
        collection_name="playbooks",
        documents=documents,
        metadatas=metadatas,
        ids=ids,
    )

    logger.info("Playbooks ingested", count=len(documents))
    return len(documents)


async def ingest_threat_intel(vector_store) -> int:
    """Ingest threat intelligence IOCs into vector store."""
    ti = get_threat_intel_service()
    count = ti.load_feeds()

    if count == 0:
        logger.warning("No threat intel to ingest")
        return 0

    documents = []
    metadatas = []
    ids = []

    for ioc in ti.get_all_iocs():
        doc_text = (
            f"IOC: {ioc.value}\n"
            f"Type: {ioc.ioc_type.value}\n"
            f"Techniques: {', '.join(ioc.related_techniques)}\n"
            f"{ioc.description or ''}"
        )
        documents.append(doc_text)
        metadatas.append({
            "ioc_type": ioc.ioc_type.value,
            "value": ioc.value,
            "confidence": ioc.confidence,
            "source": "threat_intel",
        })
        ids.append(f"ioc_{ioc.ioc_id}")

    vector_store.add_documents(
        collection_name="threat_intel",
        documents=documents,
        metadatas=metadatas,
        ids=ids,
    )

    logger.info("Threat intel ingested", count=len(documents))
    return len(documents)


async def ingest_all() -> dict[str, int]:
    """Run full ingestion pipeline."""
    logger.info("Starting full ingestion pipeline...")

    vector_store = get_vector_store()
    results = {}

    results["mitre_techniques"] = await ingest_mitre(vector_store)
    results["sigma_rules"] = await ingest_sigma(vector_store)
    results["playbooks"] = await ingest_playbooks(vector_store)
    results["threat_intel"] = await ingest_threat_intel(vector_store)

    total = sum(results.values())
    logger.info("Ingestion pipeline complete", total_documents=total, breakdown=results)

    return results


if __name__ == "__main__":
    import asyncio
    asyncio.run(ingest_all())
