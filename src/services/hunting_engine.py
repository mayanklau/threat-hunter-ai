"""
Hunting Engine - Core orchestration service.
Combines MITRE ATT&CK, Sigma rules, Elasticsearch queries,
threat intelligence, and IR playbooks into comprehensive hunting plans.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from src.core.logging_config import get_logger
from src.core.exceptions import TechniqueNotFoundError
from src.models.attack import AttackTechnique
from src.models.hunting_plan import HuntingPlan, HuntingStep, ESQuery
from src.services.mitre_attack import get_mitre_service
from src.services.sigma_rules import get_sigma_service
from src.services.elasticsearch_query import get_es_query_service
from src.services.threat_intel import get_threat_intel_service
from src.services.playbook_manager import get_playbook_manager
from src.services.llm_service import get_llm_service, LLMServiceError

logger = get_logger(__name__)


class HuntingEngine:
    """
    The main hunting engine that orchestrates all services to produce
    comprehensive, actionable threat hunting plans.
    """

    def __init__(self) -> None:
        self._mitre = get_mitre_service()
        self._sigma = get_sigma_service()
        self._es_query = get_es_query_service()
        self._threat_intel = get_threat_intel_service()
        self._playbooks = get_playbook_manager()
        self._llm = get_llm_service()

    async def hunt_by_technique(
        self,
        technique_id: str,
        use_llm: bool = True,
        time_range: str = "now-24h",
    ) -> HuntingPlan:
        """
        Generate a complete hunting plan for a MITRE ATT&CK technique.
        
        Args:
            technique_id: MITRE ATT&CK technique ID (e.g., T1486)
            use_llm: Whether to use LLM for AI-powered analysis
            time_range: Elasticsearch time range for queries
            
        Returns:
            Complete HuntingPlan with all components
        """
        logger.info("Generating hunting plan", technique_id=technique_id)

        # 1. Get technique details
        technique = self._mitre.get_technique(technique_id)

        # 2. Find matching Sigma rules
        sigma_rules = self._sigma.get_rules_by_technique(technique_id)
        # Also search for rules by technique name if few direct matches
        if len(sigma_rules) < 3:
            search_results = self._sigma.search_rules(technique.name, n_results=10)
            existing_ids = {r.rule_id for r in sigma_rules}
            for sr in search_results:
                if sr.rule.rule_id not in existing_ids:
                    sigma_rules.append(sr.rule)

        # 3. Generate Elasticsearch queries
        es_queries = self._es_query.generate_queries_for_technique(technique, time_range)
        # Also convert top Sigma rules to ES queries
        for rule in sigma_rules[:5]:
            es_q = self._es_query.sigma_to_es_query(rule, time_range)
            if es_q.query_string:
                es_queries.append(es_q)

        # 4. Get related IOCs
        related_iocs = self._threat_intel.get_iocs_by_technique(technique_id)
        # Also search by technique name
        if len(related_iocs) < 5:
            ioc_results = self._threat_intel.search_iocs(technique.name, n_results=10)
            existing_ioc_ids = {i.ioc_id for i in related_iocs}
            for ir in ioc_results:
                if ir.ioc.ioc_id not in existing_ioc_ids:
                    related_iocs.append(ir.ioc)

        # 5. Get related playbooks
        related_playbooks = self._playbooks.get_playbooks_by_technique(technique_id)
        if not related_playbooks:
            related_playbooks = self._playbooks.search_playbooks(technique.name, n_results=3)

        # 6. Build hunting steps
        hunting_steps = self._build_hunting_steps(technique, sigma_rules, es_queries)

        # 7. Generate AI analysis if LLM is available
        ai_analysis = ""
        ai_recommendations = []
        hypothesis = ""

        if use_llm:
            try:
                hypothesis = await self._llm.generate_hunting_hypothesis(
                    technique.name, technique.description[:500]
                )
            except LLMServiceError:
                hypothesis = self._generate_default_hypothesis(technique)
                logger.warning("LLM unavailable for hypothesis, using default")

            try:
                sigma_summary = "\n".join(
                    f"- [{r.level}] {r.title}" for r in sigma_rules[:10]
                )
                playbook_summary = "\n".join(
                    f"- {pb.name}: {pb.description[:100]}" for pb in related_playbooks[:5]
                )
                ioc_summary = "\n".join(
                    f"- [{i.type.value}] {i.value}" for i in related_iocs[:10]
                )

                ai_analysis = await self._llm.correlate_findings(
                    technique.to_searchable_text()[:1000],
                    sigma_summary or "No matching Sigma rules found.",
                    playbook_summary or "No matching playbooks found.",
                    ioc_summary,
                )

                # Extract recommendations from analysis
                ai_recommendations = self._extract_recommendations(ai_analysis)
            except LLMServiceError:
                ai_analysis = "LLM analysis unavailable. Review the hunting steps and detection rules manually."
                logger.warning("LLM unavailable for analysis")
        else:
            hypothesis = self._generate_default_hypothesis(technique)

        # 8. Build the complete hunting plan
        plan = HuntingPlan(
            plan_id=str(uuid.uuid4())[:8],
            generated_at=datetime.utcnow(),
            technique=technique,
            technique_id=technique.technique_id,
            technique_name=technique.name,
            summary=self._generate_summary(technique, sigma_rules, related_iocs),
            risk_level=self._assess_risk_level(technique, sigma_rules, related_iocs),
            priority=self._assess_priority(technique, related_iocs),
            hypothesis=hypothesis,
            hunting_steps=hunting_steps,
            sigma_rules=sigma_rules[:20],
            es_queries=es_queries,
            related_iocs=related_iocs[:50],
            threat_context=self._build_threat_context(technique, related_iocs),
            related_playbooks=related_playbooks,
            immediate_actions=self._generate_immediate_actions(technique),
            data_sources_required=technique.data_sources,
            tools_required=self._determine_tools(technique),
            estimated_time_minutes=self._estimate_time(sigma_rules, es_queries),
            ai_analysis=ai_analysis,
            ai_recommendations=ai_recommendations,
        )

        logger.info(
            "Hunting plan generated",
            technique_id=technique_id,
            sigma_rules=len(sigma_rules),
            es_queries=len(es_queries),
            iocs=len(related_iocs),
            playbooks=len(related_playbooks),
        )

        return plan

    async def hunt_by_query(
        self, query: str, use_llm: bool = True
    ) -> HuntingPlan:
        """
        Generate a hunting plan from a natural language query.
        Searches for the most relevant technique and builds a plan.
        """
        logger.info("Natural language hunt", query=query)

        # Search for matching techniques
        results = self._mitre.search_techniques(query, n_results=3)
        if not results:
            raise TechniqueNotFoundError(
                f"No matching techniques found for query: {query}"
            )

        # Use the top match
        top_result = results[0]
        plan = await self.hunt_by_technique(
            top_result.technique.technique_id, use_llm=use_llm
        )

        # Add context about the search
        plan.analyst_notes = (
            f"This plan was generated from natural language query: '{query}'. "
            f"Top matching technique: {top_result.technique.technique_id} "
            f"({top_result.technique.name}) with relevance score: "
            f"{top_result.relevance_score:.2f}"
        )

        return plan

    def _build_hunting_steps(
        self,
        technique: AttackTechnique,
        sigma_rules: list,
        es_queries: list[ESQuery],
    ) -> list[HuntingStep]:
        """Build structured hunting steps."""
        steps = []

        # Step 1: Data Source Verification
        steps.append(HuntingStep(
            step_number=1,
            title="Verify Data Source Availability",
            description=f"Ensure the following data sources are available and ingesting: {', '.join(technique.data_sources[:5]) or 'Check relevant log sources'}",
            action="Verify data source coverage in your SIEM/ELK stack",
            expected_output="Confirmation that required data sources are available",
            tools=["Elasticsearch", "Kibana"],
        ))

        # Step 2: Run Detection Rules
        if sigma_rules:
            step_queries = []
            for rule in sigma_rules[:3]:
                es_str = self._sigma.convert_to_elasticsearch(rule)
                if es_str:
                    step_queries.append(ESQuery(
                        name=f"Sigma: {rule.title}",
                        description=rule.description[:200],
                        query_string=es_str,
                    ))

            steps.append(HuntingStep(
                step_number=2,
                title="Execute Sigma Detection Rules",
                description=f"Run {len(sigma_rules)} matching Sigma detection rules",
                action="Execute each detection rule and review results",
                expected_output="List of alerts/matches from detection rules",
                tools=["Elasticsearch", "Sigma"],
                queries=step_queries,
                triage_guidance="Review each match for false positives before escalating",
            ))

        # Step 3: Run ES Queries
        if es_queries:
            steps.append(HuntingStep(
                step_number=3,
                title="Execute Hunting Queries",
                description=f"Run {len(es_queries)} Elasticsearch hunting queries",
                action="Execute queries and analyze results for indicators of compromise",
                expected_output="Query results showing potential malicious activity",
                tools=["Elasticsearch", "Kibana"],
                queries=es_queries[:5],
                triage_guidance="Focus on unusual patterns, unexpected processes, or anomalous network connections",
            ))

        # Step 4: IOC Search
        steps.append(HuntingStep(
            step_number=4,
            title="Search for Known IOCs",
            description="Search logs for known indicators of compromise related to this technique",
            action="Cross-reference IOC feeds with environment logs",
            expected_output="Matches against known threat indicators",
            tools=["Elasticsearch", "Threat Intel Platform"],
        ))

        # Step 5: Analyze & Correlate
        steps.append(HuntingStep(
            step_number=5,
            title="Analyze and Correlate Findings",
            description="Correlate all findings across data sources to determine scope and impact",
            action="Build timeline of events and identify affected systems",
            expected_output="Incident timeline and affected asset inventory",
            tools=["Kibana", "Grafana", "Velociraptor"],
            triage_guidance="If confirmed malicious activity: proceed to IR playbook. If inconclusive: widen search scope.",
        ))

        # Step 6: Document & Report
        steps.append(HuntingStep(
            step_number=6,
            title="Document Findings and Report",
            description="Document all findings, whether positive or negative, for future reference",
            action="Create hunting report with evidence and recommendations",
            expected_output="Completed hunting report",
            tools=["Documentation System"],
        ))

        return steps

    def _generate_default_hypothesis(self, technique: AttackTechnique) -> str:
        """Generate a default hunting hypothesis when LLM is unavailable."""
        return (
            f"Hypothesis: An adversary may be leveraging {technique.technique_id} "
            f"({technique.name}) within our environment. "
            f"Evidence of this technique would be observable in "
            f"{', '.join(technique.data_sources[:3]) or 'system logs'} "
            f"as part of the {', '.join(technique.tactics[:2]) or 'attack'} "
            f"phase of an intrusion."
        )

    def _generate_summary(
        self, technique: AttackTechnique, sigma_rules: list, iocs: list
    ) -> str:
        """Generate an executive summary for the hunting plan."""
        return (
            f"Threat hunting plan for {technique.technique_id} ({technique.name}). "
            f"This technique is associated with the "
            f"{', '.join(technique.tactics)} tactic(s) and targets "
            f"{', '.join(technique.platforms[:3]) or 'multiple'} platforms. "
            f"Found {len(sigma_rules)} matching Sigma detection rules "
            f"and {len(iocs)} related IOCs for correlation."
        )

    def _assess_risk_level(
        self, technique: AttackTechnique, sigma_rules: list, iocs: list
    ) -> str:
        """Assess the risk level based on available intelligence."""
        score = 0
        # Techniques in impact/execution are higher risk
        high_risk_tactics = {"impact", "execution", "initial-access", "privilege-escalation"}
        if any(t in high_risk_tactics for t in technique.tactics):
            score += 3
        # More sigma rules = better detection but higher relevance
        if len(sigma_rules) > 10:
            score += 2
        elif len(sigma_rules) > 5:
            score += 1
        # Active IOCs increase risk
        if len(iocs) > 10:
            score += 3
        elif len(iocs) > 0:
            score += 1

        if score >= 6:
            return "critical"
        elif score >= 4:
            return "high"
        elif score >= 2:
            return "medium"
        return "low"

    def _assess_priority(self, technique: AttackTechnique, iocs: list) -> str:
        """Assess hunting priority."""
        if iocs and any(i.severity.value in ("critical", "high") for i in iocs):
            return "critical"
        if any(t in ("impact", "initial-access") for t in technique.tactics):
            return "high"
        return "medium"

    def _build_threat_context(
        self, technique: AttackTechnique, iocs: list
    ) -> str:
        """Build threat context narrative."""
        context_parts = [
            f"{technique.technique_id} ({technique.name}) is a "
            f"{', '.join(technique.tactics)} technique "
            f"targeting {', '.join(technique.platforms[:3]) or 'multiple platforms'}.",
        ]
        if iocs:
            context_parts.append(
                f"There are {len(iocs)} known IOCs associated with this technique."
            )
        return " ".join(context_parts)

    def _generate_immediate_actions(self, technique: AttackTechnique) -> list[str]:
        """Generate immediate response actions."""
        actions = [
            f"Verify {', '.join(technique.data_sources[:3]) or 'relevant log'} collection is active",
            "Check SIEM for any existing alerts related to this technique",
            "Review recent changes in network and endpoint baselines",
        ]
        if "impact" in technique.tactics:
            actions.insert(0, "URGENT: Check for active encryption/destruction activity")
            actions.insert(1, "Verify backup integrity and availability")
        if "initial-access" in technique.tactics:
            actions.insert(0, "Review perimeter security logs for anomalies")
        return actions

    def _determine_tools(self, technique: AttackTechnique) -> list[str]:
        """Determine required tools based on technique."""
        tools = ["Elasticsearch/ELK Stack", "Kibana"]
        if any("network" in ds.lower() for ds in technique.data_sources):
            tools.extend(["Zeek", "Suricata"])
        if any("process" in ds.lower() or "file" in ds.lower() for ds in technique.data_sources):
            tools.append("Velociraptor")
        tools.append("Grafana Dashboard")
        return list(set(tools))

    def _estimate_time(self, sigma_rules: list, es_queries: list[ESQuery]) -> int:
        """Estimate hunting time in minutes."""
        base = 15
        base += len(sigma_rules) * 2
        base += len(es_queries) * 3
        return min(base, 120)

    def _extract_recommendations(self, ai_analysis: str) -> list[str]:
        """Extract actionable recommendations from AI analysis."""
        recommendations = []
        lines = ai_analysis.split("\n")
        in_recommendations = False

        for line in lines:
            line = line.strip()
            if not line:
                continue
            if "recommend" in line.lower() or "action" in line.lower() or "suggest" in line.lower():
                in_recommendations = True
                continue
            if in_recommendations and (line.startswith(("-", "•", "*")) or line[0:1].isdigit()):
                clean = line.lstrip("-•* 0123456789.)")
                if clean:
                    recommendations.append(clean)

        return recommendations[:10]

    def get_service_status(self) -> dict:
        """Get status of all underlying services."""
        return {
            "mitre_techniques": self._mitre.technique_count,
            "sigma_rules": self._sigma.rule_count,
            "iocs": self._threat_intel.ioc_count,
            "playbooks": self._playbooks.playbook_count,
        }


# Singleton
_engine: Optional[HuntingEngine] = None


def get_hunting_engine() -> HuntingEngine:
    global _engine
    if _engine is None:
        _engine = HuntingEngine()
    return _engine
