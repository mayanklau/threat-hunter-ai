"""
Tests for TEPES API endpoints.
"""

import pytest
from unittest.mock import patch, AsyncMock, MagicMock
from fastapi.testclient import TestClient

from main import app
from src.models.hunting_plan import HuntingPlan, HuntingStep, ESQuery


@pytest.fixture
def client():
    """Create test client with mocked initialization."""
    with patch("main.initialize_services", new_callable=AsyncMock):
        with TestClient(app) as c:
            yield c


class TestHealthEndpoints:
    def test_root(self, client):
        resp = client.get("/")
        assert resp.status_code == 200
        data = resp.json()
        assert data["name"] == "TEPES - Threat Hunter AI"
        assert data["status"] == "operational"

    def test_health(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert "status" in data
        assert "checks" in data


class TestHuntEndpoints:
    @pytest.fixture
    def mock_hunting_engine(self):
        plan = HuntingPlan(
            plan_id="HP-TEST",
            technique_id="T1486",
            technique_name="Data Encrypted for Impact",
            summary="Test hunting plan",
            risk_level="critical",
            priority="immediate",
            hypothesis="Test hypothesis",
            hunting_steps=[
                HuntingStep(
                    step_number=1,
                    title="Test Step",
                    description="Test description",
                    action="Test action",
                    tools=["Test"],
                )
            ],
            es_queries=[
                ESQuery(
                    name="Test Query",
                    description="Test",
                    query_string='process.name:"test"',
                    index_pattern="test-*",
                )
            ],
            sigma_rules=[],
            related_iocs=[],
            related_playbooks=[],
            immediate_actions=["Test action"],
            ai_analysis="Test analysis",
            ai_recommendations=["Test rec"],
        )

        engine_mock = MagicMock()
        engine_mock.hunt_by_technique = AsyncMock(return_value=plan)
        engine_mock.hunt_by_query = AsyncMock(return_value=plan)
        return engine_mock

    def test_hunt_by_technique(self, client, mock_hunting_engine):
        with patch("src.api.routes.hunt.get_hunting_engine", return_value=mock_hunting_engine):
            resp = client.get("/api/v1/hunt/T1486")
            assert resp.status_code == 200
            data = resp.json()
            assert data["technique_id"] == "T1486"
            assert data["risk_level"] == "critical"
            assert len(data["hunting_steps"]) == 1
            assert len(data["es_queries"]) == 1

    def test_hunt_by_query(self, client, mock_hunting_engine):
        with patch("src.api.routes.hunt.get_hunting_engine", return_value=mock_hunting_engine):
            resp = client.post(
                "/api/v1/hunt/query",
                json={"query": "ransomware encrypting files"},
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["technique_id"] == "T1486"
            assert "report" in data


class TestAttackEndpoints:
    @pytest.fixture
    def mock_mitre_service(self):
        from src.models.attack import AttackTechnique, TechniqueSearchResult

        techniques = [
            AttackTechnique(
                technique_id="T1486",
                name="Data Encrypted for Impact",
                description="Test",
                tactics=["Impact"],
                platforms=["Windows"],
            ),
            AttackTechnique(
                technique_id="T1059",
                name="Command and Scripting Interpreter",
                description="Test",
                tactics=["Execution"],
                platforms=["Windows", "Linux"],
            ),
        ]

        service = MagicMock()
        service.get_all_techniques.return_value = techniques
        service.get_technique.return_value = techniques[0]
        service.get_techniques_by_tactic.return_value = [techniques[0]]
        service.search_techniques.return_value = [
            TechniqueSearchResult(technique=techniques[0], relevance_score=0.95),
        ]
        service.technique_count = 2
        return service

    def test_list_techniques(self, client, mock_mitre_service):
        with patch("src.api.routes.attack.get_mitre_service", return_value=mock_mitre_service):
            resp = client.get("/api/v1/attack/techniques")
            assert resp.status_code == 200
            data = resp.json()
            assert data["total"] == 2

    def test_get_technique(self, client, mock_mitre_service):
        with patch("src.api.routes.attack.get_mitre_service", return_value=mock_mitre_service):
            resp = client.get("/api/v1/attack/techniques/T1486")
            assert resp.status_code == 200

    def test_search_techniques(self, client, mock_mitre_service):
        with patch("src.api.routes.attack.get_mitre_service", return_value=mock_mitre_service):
            resp = client.get("/api/v1/attack/search?q=ransomware")
            assert resp.status_code == 200
            data = resp.json()
            assert len(data["results"]) == 1
            assert data["results"][0]["relevance_score"] == 0.95


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
