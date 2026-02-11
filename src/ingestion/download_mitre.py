"""
Download MITRE ATT&CK STIX data from official GitHub repository.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from src.core.config import get_settings
from src.core.logging_config import get_logger

logger = get_logger(__name__)

MITRE_STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)

MITRE_ICS_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "ics-attack/ics-attack.json"
)


async def download_mitre_data(data_dir: str | None = None) -> int:
    """
    Download MITRE ATT&CK Enterprise STIX bundle.

    Returns:
        Number of attack-pattern objects downloaded.
    """
    settings = get_settings()
    output_dir = Path(data_dir or settings.mitre_data_path or "./data/mitre")
    output_dir.mkdir(parents=True, exist_ok=True)

    output_file = output_dir / "enterprise-attack.json"

    logger.info("Downloading MITRE ATT&CK Enterprise data...")

    async with httpx.AsyncClient(timeout=120) as client:
        resp = await client.get(MITRE_STIX_URL)
        resp.raise_for_status()
        data = resp.json()

    output_file.write_text(json.dumps(data, indent=2))

    # Count attack-pattern objects (techniques)
    techniques = [
        obj for obj in data.get("objects", [])
        if obj.get("type") == "attack-pattern"
        and not obj.get("revoked", False)
        and not obj.get("x_mitre_deprecated", False)
    ]

    logger.info(
        "MITRE ATT&CK downloaded",
        path=str(output_file),
        total_objects=len(data.get("objects", [])),
        techniques=len(techniques),
    )

    return len(techniques)


async def download_mitre_ics(data_dir: str | None = None) -> int:
    """Download MITRE ATT&CK for ICS."""
    settings = get_settings()
    output_dir = Path(data_dir or settings.mitre_data_path or "./data/mitre")
    output_dir.mkdir(parents=True, exist_ok=True)

    output_file = output_dir / "ics-attack.json"

    logger.info("Downloading MITRE ATT&CK ICS data...")

    async with httpx.AsyncClient(timeout=120) as client:
        resp = await client.get(MITRE_ICS_URL)
        resp.raise_for_status()
        data = resp.json()

    output_file.write_text(json.dumps(data, indent=2))

    techniques = [
        obj for obj in data.get("objects", [])
        if obj.get("type") == "attack-pattern"
        and not obj.get("revoked", False)
    ]

    logger.info("MITRE ICS downloaded", techniques=len(techniques))
    return len(techniques)


if __name__ == "__main__":
    import asyncio
    asyncio.run(download_mitre_data())
