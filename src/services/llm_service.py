"""
LLM service for Ollama/Mixtral integration.
Provides AI-powered analysis, summarization, and query generation.
"""

from __future__ import annotations

from typing import Any, AsyncGenerator, Optional

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from src.core.config import get_settings, get_llm_config
from src.core.logging_config import get_logger
from src.core.exceptions import LLMServiceError

logger = get_logger(__name__)


class LLMService:
    """
    Service for interacting with Ollama LLM.
    Provides threat analysis, query generation, and contextual recommendations.
    """

    def __init__(self) -> None:
        self._settings = get_settings()
        self._llm_config = get_llm_config()
        self._base_url = self._settings.ollama_base_url
        self._model = self._settings.ollama_model
        self._timeout = self._settings.ollama_timeout
        self._system_prompt = self._llm_config.get("system_prompt", "")

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
    )
    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> str:
        """
        Generate a response from the LLM.
        
        Args:
            prompt: The user prompt
            system_prompt: Override system prompt (uses default if None)
            temperature: Override temperature setting
            max_tokens: Override max tokens
            
        Returns:
            Generated text response
        """
        sys_prompt = system_prompt or self._system_prompt
        temp = temperature or self._llm_config.get("temperature", 0.1)
        tokens = max_tokens or self._llm_config.get("max_tokens", 4096)

        payload = {
            "model": self._model,
            "prompt": prompt,
            "system": sys_prompt,
            "stream": False,
            "options": {
                "temperature": temp,
                "num_predict": tokens,
                "num_ctx": self._settings.ollama_num_ctx,
            },
        }

        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.post(
                    f"{self._base_url}/api/generate",
                    json=payload,
                )
                response.raise_for_status()
                data = response.json()
                return data.get("response", "")
        except httpx.TimeoutException:
            logger.error("LLM request timed out", model=self._model)
            raise LLMServiceError("LLM request timed out")
        except httpx.HTTPStatusError as e:
            logger.error("LLM HTTP error", status=e.response.status_code)
            raise LLMServiceError(f"LLM HTTP error: {e.response.status_code}")
        except Exception as e:
            logger.error("LLM request failed", error=str(e))
            raise LLMServiceError(f"LLM request failed: {e}")

    async def generate_stream(
        self,
        prompt: str,
        system_prompt: str | None = None,
    ) -> AsyncGenerator[str, None]:
        """Stream response tokens from the LLM."""
        sys_prompt = system_prompt or self._system_prompt

        payload = {
            "model": self._model,
            "prompt": prompt,
            "system": sys_prompt,
            "stream": True,
            "options": {
                "temperature": self._llm_config.get("temperature", 0.1),
                "num_ctx": self._settings.ollama_num_ctx,
            },
        }

        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                async with client.stream(
                    "POST",
                    f"{self._base_url}/api/generate",
                    json=payload,
                ) as response:
                    async for line in response.aiter_lines():
                        if line:
                            import json
                            data = json.loads(line)
                            if "response" in data:
                                yield data["response"]
        except Exception as e:
            logger.error("LLM stream failed", error=str(e))
            raise LLMServiceError(f"LLM stream failed: {e}")

    async def analyze_technique(
        self, technique_text: str, context: str = ""
    ) -> str:
        """Generate analysis for a MITRE ATT&CK technique."""
        prompt = f"""Analyze the following MITRE ATT&CK technique for threat hunting purposes.
Provide:
1. A concise executive summary of the threat
2. Key indicators to look for in logs
3. Specific data sources needed
4. Common false positives to be aware of
5. Prioritized hunting recommendations

Technique Information:
{technique_text}

{f'Additional Context: {context}' if context else ''}

Provide your analysis in a structured format."""

        return await self.generate(prompt)

    async def generate_es_query(
        self, technique_description: str, log_source: str = ""
    ) -> str:
        """Generate Elasticsearch query for a detection scenario."""
        prompt = f"""Generate an Elasticsearch query (both Query DSL JSON and KQL string) 
for detecting the following activity:

{technique_description}

{f'Target Log Source: {log_source}' if log_source else 'Target: Standard ECS-formatted logs'}

Requirements:
- Use ECS (Elastic Common Schema) field names
- Include time range filter
- Add appropriate aggregations for analysis
- Include comments explaining each part of the query
- Consider common false positives

Provide both:
1. Elasticsearch Query DSL (JSON)
2. KQL query string
3. Brief explanation of what the query detects"""

        return await self.generate(prompt)

    async def generate_hunting_hypothesis(
        self, technique_name: str, technique_description: str
    ) -> str:
        """Generate a hunting hypothesis for a technique."""
        prompt = f"""Generate a clear, testable threat hunting hypothesis for the following 
MITRE ATT&CK technique:

Technique: {technique_name}
Description: {technique_description}

The hypothesis should:
1. Be specific and testable
2. Reference observable artifacts
3. Include expected data sources
4. Define success/failure criteria

Format: A single, well-structured hypothesis statement followed by testing criteria."""

        return await self.generate(prompt)

    async def correlate_findings(
        self,
        technique_info: str,
        sigma_rules: str,
        playbook_info: str,
        ioc_info: str = "",
    ) -> str:
        """Generate AI-powered correlation and recommendations."""
        prompt = f"""You are analyzing a threat hunting scenario. Correlate the following 
information and provide actionable recommendations:

MITRE ATT&CK Technique:
{technique_info}

Matching Sigma Detection Rules:
{sigma_rules}

Related IR Playbooks:
{playbook_info}

{f'Related IOCs: {ioc_info}' if ioc_info else ''}

Provide:
1. How these elements connect to form a detection strategy
2. Coverage gaps in the current detection rules
3. Prioritized list of actions for the SOC analyst
4. Recommended follow-up hunting queries
5. Escalation criteria"""

        return await self.generate(prompt)

    async def check_health(self) -> dict[str, Any]:
        """Check if the LLM service is healthy."""
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                response = await client.get(f"{self._base_url}/api/tags")
                response.raise_for_status()
                models = response.json().get("models", [])
                model_names = [m.get("name", "") for m in models]
                return {
                    "status": "healthy",
                    "provider": "ollama",
                    "model": self._model,
                    "model_available": any(self._model in n for n in model_names),
                    "available_models": model_names,
                }
        except Exception as e:
            return {
                "status": "unhealthy",
                "provider": "ollama",
                "model": self._model,
                "error": str(e),
            }


# Singleton
_llm_service: Optional[LLMService] = None


def get_llm_service() -> LLMService:
    """Get the singleton LLM service instance."""
    global _llm_service
    if _llm_service is None:
        _llm_service = LLMService()
    return _llm_service
