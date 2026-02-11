"""
Shared pytest fixtures for TEPES tests.
"""

import pytest
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

from src.models.attack import AttackTechnique
from src.models.sigma import SigmaRule, SigmaLogSource, SigmaDetection
from src.models.ioc import IOC, IOCType
from src.models.playbook import IRPlaybook, PlaybookPhase


@pytest.fixture
def sample_technique():
    return AttackTechnique(
        technique_id="T1486",
        name="Data Encrypted for Impact",
        description=(
            "Adversaries may encrypt data on target systems or on large "
            "numbers of systems in a network to interrupt availability to "
            "system and network resources."
        ),
        tactics=["Impact"],
        platforms=["Windows", "IaaS", "Linux", "macOS"],
        data_sources=[
            "File: File Creation",
            "File: File Modification",
            "Command: Command Execution",
            "Process: Process Creation",
        ],
    )


@pytest.fixture
def sample_sigma_rule():
    return SigmaRule(
        id="12345678-aaaa-bbbb-cccc-123456789012",
        title="Shadow Copy Deletion via VSSAdmin",
        status="stable",
        description="Detects deletion of volume shadow copies using vssadmin",
        level="critical",
        logsource=SigmaLogSource(
            category="process_creation",
            product="windows",
        ),
        detection=SigmaDetection(
            condition="selection",
            selection={
                "Image|endswith": "\\vssadmin.exe",
                "CommandLine|contains|all": ["delete", "shadows"],
            },
        ),
        tags=["attack.impact", "attack.t1490"],
    )


@pytest.fixture
def sample_ioc():
    return IOC(
        ioc_id="IOC-TEST-001",
        ioc_type=IOCType.FILE_HASH_SHA256,
        value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        description="Sample test hash",
        confidence=95,
        severity="critical",
        related_techniques=["T1486", "T1059.001"],
    )


@pytest.fixture
def sample_playbook():
    return IRPlaybook(
        playbook_id="PB-TEST-001",
        name="Test Ransomware Playbook",
        category="Ransomware",
        description="Test playbook for ransomware response",
        mitre_techniques=["T1486", "T1490"],
        phases=[
            PlaybookPhase(
                phase_number=1,
                name="Detection",
                description="Identify ransomware indicators",
                actions=["Check ransom notes", "Review alerts"],
            ),
            PlaybookPhase(
                phase_number=2,
                name="Containment",
                description="Isolate affected systems",
                actions=["Network isolate", "Block C2"],
            ),
        ],
    )


@pytest.fixture
def temp_data_dir():
    """Temporary directory for test data."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)
