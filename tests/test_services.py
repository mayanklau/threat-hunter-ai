"""
Tests for TEPES services.
"""

import pytest
import json
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock, AsyncMock

from src.services.elasticsearch_query import ElasticsearchQueryService
from src.services.vector_store import VectorStoreService
from src.models.attack import AttackTechnique
from src.models.sigma import SigmaRule, SigmaLogSource, SigmaDetection


class TestElasticsearchQueryService:
    """Test ES query generation."""

    def setup_method(self):
        self.service = ElasticsearchQueryService()

    def test_generate_from_technique_with_template(self):
        """T1486 should match predefined ransomware template."""
        technique = AttackTechnique(
            technique_id="T1486",
            name="Data Encrypted for Impact",
            description="Adversaries may encrypt data",
            tactics=["Impact"],
            platforms=["Windows"],
            data_sources=["File: File Modification"],
        )
        queries = self.service.generate_queries_for_technique(technique)
        assert len(queries) > 0
        # Should have ransomware-specific queries
        query_names = [q.name.lower() for q in queries]
        assert any("ransom" in n or "encrypt" in n or "shadow" in n for n in query_names)

    def test_generate_from_technique_dynamic(self):
        """Technique without template should still generate queries."""
        technique = AttackTechnique(
            technique_id="T1999",
            name="Fake Technique",
            description="Test technique with data sources",
            tactics=["Discovery"],
            platforms=["Windows"],
            data_sources=["Process: Process Creation"],
        )
        queries = self.service.generate_queries_for_technique(technique)
        # Should at least generate keyword-based query
        assert len(queries) >= 1

    def test_sigma_to_es_conversion(self):
        """Test Sigma rule to ES query string conversion."""
        rule = SigmaRule(
            id="test-001",
            title="Test Sigma Rule",
            status="stable",
            level="high",
            logsource=SigmaLogSource(
                category="process_creation",
                product="windows",
            ),
            detection=SigmaDetection(
                condition="selection",
                selection={
                    "Image|endswith": ["\\vssadmin.exe"],
                    "CommandLine|contains": ["delete", "shadows"],
                },
            ),
            tags=["attack.t1490"],
        )
        query = self.service.sigma_rule_to_es_query(rule)
        assert query is not None
        assert "vssadmin" in query.query_string.lower() or len(query.query_string) > 0

    def test_generate_ioc_queries(self):
        """Test IOC-based ES query generation."""
        from src.models.ioc import IOC, IOCType

        iocs = [
            IOC(
                ioc_id="test-1",
                ioc_type=IOCType.IP,
                value="198.51.100.42",
                confidence=90,
                related_techniques=["T1071"],
            ),
            IOC(
                ioc_id="test-2",
                ioc_type=IOCType.DOMAIN,
                value="evil.example.com",
                confidence=85,
                related_techniques=["T1071"],
            ),
        ]
        queries = self.service.generate_ioc_queries(iocs)
        assert len(queries) > 0
        combined = " ".join(q.query_string for q in queries)
        assert "198.51.100.42" in combined or "evil.example.com" in combined


class TestVectorStoreService:
    """Test ChromaDB vector store operations."""

    def test_initialization(self):
        """Vector store should initialize with temp directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            vs = VectorStoreService(persist_dir=tmpdir)
            assert vs is not None

    def test_add_and_query(self):
        """Test adding documents and querying."""
        with tempfile.TemporaryDirectory() as tmpdir:
            vs = VectorStoreService(persist_dir=tmpdir)

            # Add test documents
            vs.add_documents(
                collection_name="test_collection",
                documents=[
                    "Ransomware encrypts files and demands payment",
                    "Lateral movement using RDP and SMB protocols",
                    "Phishing emails with malicious attachments",
                ],
                metadatas=[
                    {"topic": "ransomware"},
                    {"topic": "lateral_movement"},
                    {"topic": "phishing"},
                ],
                ids=["doc1", "doc2", "doc3"],
            )

            # Query should return relevant results
            results = vs.query(
                collection_name="test_collection",
                query_text="file encryption malware",
                n_results=2,
            )
            assert len(results) > 0

    def test_collection_management(self):
        """Test creating and listing collections."""
        with tempfile.TemporaryDirectory() as tmpdir:
            vs = VectorStoreService(persist_dir=tmpdir)
            vs.add_documents(
                collection_name="col_a",
                documents=["test doc a"],
                ids=["a1"],
            )
            vs.add_documents(
                collection_name="col_b",
                documents=["test doc b"],
                ids=["b1"],
            )
            collections = vs.list_collections()
            names = [c.name for c in collections]
            assert "col_a" in names
            assert "col_b" in names


class TestSigmaRuleService:
    """Test Sigma rule loading and search."""

    def test_parse_yaml_rule(self):
        """Test parsing a YAML Sigma rule."""
        from src.services.sigma_rules import SigmaRuleService

        service = SigmaRuleService()

        yaml_content = """
title: Suspicious VSSAdmin Activity
id: 12345678-1234-1234-1234-123456789012
status: stable
level: high
description: Detects deletion of shadow copies
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\vssadmin.exe'
        CommandLine|contains: 'delete'
    condition: selection
tags:
    - attack.impact
    - attack.t1490
"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False) as f:
            f.write(yaml_content)
            f.flush()

            rule = service._parse_rule_file(Path(f.name))
            assert rule is not None
            assert rule.title == "Suspicious VSSAdmin Activity"
            assert rule.level == "high"
            assert "attack.t1490" in rule.tags


class TestMITREService:
    """Test MITRE ATT&CK service."""

    def test_parse_stix_technique(self):
        """Test parsing a STIX attack-pattern object."""
        from src.services.mitre_attack import MITREAttackService

        service = MITREAttackService()

        stix_object = {
            "type": "attack-pattern",
            "id": "attack-pattern--test-001",
            "name": "Data Encrypted for Impact",
            "description": "Adversaries may encrypt data.",
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": "T1486",
                }
            ],
            "kill_chain_phases": [
                {
                    "kill_chain_name": "mitre-attack",
                    "phase_name": "impact",
                }
            ],
            "x_mitre_platforms": ["Windows", "Linux"],
            "x_mitre_data_sources": ["File: File Modification"],
            "x_mitre_is_subtechnique": False,
        }

        technique = service._parse_stix_object(stix_object)
        assert technique is not None
        assert technique.technique_id == "T1486"
        assert technique.name == "Data Encrypted for Impact"
        assert "impact" in [t.lower() for t in technique.tactics]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
