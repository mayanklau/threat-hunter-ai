"""
Download Sigma detection rules from SigmaHQ GitHub repository.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from src.core.config import get_settings
from src.core.logging_config import get_logger

logger = get_logger(__name__)

SIGMA_REPO = "https://github.com/SigmaHQ/sigma.git"
SIGMA_RULES_SUBPATH = "rules"


async def download_sigma_rules(data_dir: str | None = None) -> int:
    """
    Clone SigmaHQ and copy detection rules.

    Returns:
        Number of YAML rule files downloaded.
    """
    settings = get_settings()
    output_dir = Path(data_dir or settings.sigma_rules_path or "./data/sigma")
    output_dir.mkdir(parents=True, exist_ok=True)

    logger.info("Downloading Sigma rules from SigmaHQ...")

    with tempfile.TemporaryDirectory() as tmpdir:
        # Shallow clone to save bandwidth
        result = subprocess.run(
            ["git", "clone", "--depth", "1", SIGMA_REPO, tmpdir],
            capture_output=True,
            text=True,
            timeout=300,
        )

        if result.returncode != 0:
            logger.error("Git clone failed", stderr=result.stderr)
            raise RuntimeError(f"Failed to clone Sigma repo: {result.stderr}")

        # Copy rules directories
        rules_src = Path(tmpdir) / SIGMA_RULES_SUBPATH
        if not rules_src.exists():
            # Try alternate structure
            rules_src = Path(tmpdir) / "rules-emerging-threats"
            if not rules_src.exists():
                raise FileNotFoundError("Could not find rules directory in Sigma repo")

        rule_count = 0
        for yaml_file in Path(tmpdir).rglob("*.yml"):
            # Only copy from rules directories
            rel = yaml_file.relative_to(tmpdir)
            if str(rel).startswith("rules"):
                dest = output_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(yaml_file, dest)
                rule_count += 1

    logger.info("Sigma rules downloaded", count=rule_count, path=str(output_dir))
    return rule_count


async def download_sigma_lite(data_dir: str | None = None) -> int:
    """
    Download a curated subset of high-quality Sigma rules via GitHub API.
    Useful when git is unavailable.
    """
    import httpx

    settings = get_settings()
    output_dir = Path(data_dir or settings.sigma_rules_path or "./data/sigma")
    output_dir.mkdir(parents=True, exist_ok=True)

    # Download specific high-value rule categories
    categories = [
        "rules/windows/process_creation",
        "rules/windows/powershell",
        "rules/windows/registry",
        "rules/linux/process_creation",
        "rules/network/dns",
    ]

    api_base = "https://api.github.com/repos/SigmaHQ/sigma/contents"
    count = 0

    async with httpx.AsyncClient(timeout=60) as client:
        for category in categories:
            try:
                resp = await client.get(f"{api_base}/{category}")
                if resp.status_code != 200:
                    continue

                files = resp.json()
                cat_dir = output_dir / category
                cat_dir.mkdir(parents=True, exist_ok=True)

                for f in files:
                    if f["name"].endswith(".yml"):
                        file_resp = await client.get(f["download_url"])
                        if file_resp.status_code == 200:
                            (cat_dir / f["name"]).write_text(file_resp.text)
                            count += 1

            except Exception as e:
                logger.warning("Failed to download category", category=category, error=str(e))

    logger.info("Sigma rules (lite) downloaded", count=count)
    return count


if __name__ == "__main__":
    import asyncio
    asyncio.run(download_sigma_rules())
