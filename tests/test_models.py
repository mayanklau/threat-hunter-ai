"""
Tests for TEPES data models.
"""

import pytest
from datetime import datetime

from src.models.attack import AttackTechnique, TechniqueSearchResult
from src.models.sigma import SigmaRule, SigmaLogSource, SigmaDetection
from src.models.ioc import IOC, IOCType
from src.models.playbook import IRPlaybook, PlaybookPhase
from src.models.hunting_plan import HuntingPlan, HuntingStep, ESQuery


class TestAttackModels:
    def test_technique_creation(self):
        t = AttackTechnique(
            technique_id="T1486",
            name="Data Encrypted for Impact",
            description="Adversaries may encrypt data on target systems.",
            tactics=["Impact"],
            platforms=["Windows", "Linux"],
            data_sources=["File: File Modification", "Process: Process Creation"],
        )
        assert t.technique_id == "T1486"
        assert "Impact" in t.tactics
        assert not t.is_subtechnique

    def test_subtechnique_detection(self):
        t = AttackTechnique(
            technique_id="T1059.001",
            name="PowerShell",
            description="Adversaries may abuse PowerShell.",
            tactics=["Execution"],
            is_subtechnique=True,
        )
        assert t.is_subtechnique

    def test_search_result(self):
        t = AttackTechnique(
            technique_id="T1486",
            name="Data Encrypted for Impact",
            description="Test",
            tactics=["Impact"],
        )
        r = TechniqueSearchResult(technique=t, relevance_score=0.92)
        assert r.relevance_score == 0.92
        assert r.technique.technique_id == "T1486"


class TestSigmaModels:
    def test_sigma_rule_creation(self):
        rule = SigmaRule(
            id="12345678-1234-1234-1234-123456789012",
            title="Ransomware File Extension Rename",
            status="stable",
            description="Detects ransomware file extensions",
            level="critical",
            logsource=SigmaLogSource(
                category="file_rename",
                product="windows",
            ),
            detection=SigmaDetection(
                condition="selection",
                selection={"TargetFilename|endswith": [".locked", ".encrypted"]},
            ),
            tags=["attack.impact", "attack.t1486"],
        )
        assert rule.level == "critical"
        assert "attack.t1486" in rule.tags

    def test_sigma_rule_technique_extraction(self):
        rule = SigmaRule(
            id="test-id",
            title="Test Rule",
            status="test",
            level="medium",
            logsource=SigmaLogSource(category="test"),
            detection=SigmaDetection(condition="all"),
            tags=["attack.t1486", "attack.t1059.001", "attack.impact"],
        )
        techniques = [t for t in rule.tags if t.startswith("attack.t")]
        assert len(techniques) == 2


class TestIOCModels:
    def test_ioc_creation(self):
        ioc = IOC(
            ioc_id="IOC-001",
            ioc_type=IOCType.FILE_HASH_SHA256,
            value="e3b0c44298fc1c149afbf4c8996fb924",
            confidence=95,
            related_techniques=["T1486"],
        )
        assert ioc.ioc_type == IOCType.FILE_HASH_SHA256
        assert ioc.confidence == 95

    def test_ioc_types(self):
        assert IOCType.IP.value == "ip"
        assert IOCType.DOMAIN.value == "domain"
        assert IOCType.URL.value == "url"


class TestPlaybookModels:
    def test_playbook_creation(self):
        pb = IRPlaybook(
            playbook_id="PB-001",
            name="Ransomware Response",
            category="Ransomware",
            description="Handle ransomware incidents",
            mitre_techniques=["T1486", "T1490"],
            phases=[
                PlaybookPhase(
                    phase_number=1,
                    name="Detection",
                    description="Identify ransomware indicators",
                    actions=["Check for ransom notes", "Review EDR alerts"],
                ),
                PlaybookPhase(
                    phase_number=2,
                    name="Containment",
                    description="Isolate affected systems",
                    actions=["Network isolate hosts", "Block C2"],
                ),
            ],
        )
        assert len(pb.phases) == 2
        assert pb.phases[0].name == "Detection"
        assert "T1486" in pb.mitre_techniques


class TestHuntingPlanModels:
    def test_hunting_plan_creation(self):
        plan = HuntingPlan(
            plan_id="HP-001",
            technique_id="T1486",
            technique_name="Data Encrypted for Impact",
            summary="Hunt for ransomware encryption activity",
            risk_level="critical",
            priority="immediate",
            hypothesis="Adversary is encrypting files for ransom",
            hunting_steps=[
                HuntingStep(
                    step_number=1,
                    title="Check for mass file modifications",
                    description="Look for bulk file rename/modify events",
                    action="Query file modification logs",
                    tools=["Elasticsearch", "EDR"],
                ),
            ],
            es_queries=[
                ESQuery(
                    name="Ransomware file extensions",
                    description="Detect known ransomware extensions",
                    query_string='file.extension:("locked" OR "encrypted" OR "crypt")',
                    index_pattern="filebeat-*",
                ),
            ],
            sigma_rules=[],
            related_iocs=[],
            related_playbooks=[],
            immediate_actions=["Isolate affected hosts", "Preserve evidence"],
            ai_analysis="Analysis placeholder",
            ai_recommendations=["Deploy EDR blocks", "Check backups"],
        )
        assert plan.risk_level == "critical"
        assert len(plan.hunting_steps) == 1
        assert len(plan.es_queries) == 1

    def test_hunting_plan_report(self):
        plan = HuntingPlan(
            plan_id="HP-002",
            technique_id="T1059",
            technique_name="Command and Scripting Interpreter",
            summary="Hunt for suspicious script execution",
            risk_level="high",
            priority="high",
            hypothesis="Adversary using scripts for execution",
            hunting_steps=[],
            es_queries=[],
            sigma_rules=[],
            related_iocs=[],
            related_playbooks=[],
            immediate_actions=["Review PowerShell logs"],
            ai_analysis="",
            ai_recommendations=[],
        )
        report = plan.to_report()
        assert "T1059" in report
        assert "Command and Scripting Interpreter" in report


class TestESQueryModel:
    def test_es_query(self):
        q = ESQuery(
            name="Test Query",
            description="Test description",
            query_string='process.name:"vssadmin.exe" AND process.args:"delete"',
            index_pattern="winlogbeat-*",
            time_range="now-24h",
        )
        assert "vssadmin" in q.query_string
        assert q.index_pattern == "winlogbeat-*"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
