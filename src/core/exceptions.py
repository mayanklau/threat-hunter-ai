"""
Custom exception classes for Threat Hunter AI.
"""


class ThreatHunterError(Exception):
    """Base exception for all Threat Hunter AI errors."""

    def __init__(self, message: str, details: dict | None = None):
        self.message = message
        self.details = details or {}
        super().__init__(self.message)


class TechniqueNotFoundError(ThreatHunterError):
    """Raised when a MITRE ATT&CK technique is not found."""
    pass


class SigmaRuleError(ThreatHunterError):
    """Raised when there's an error processing Sigma rules."""
    pass


class LLMServiceError(ThreatHunterError):
    """Raised when the LLM service encounters an error."""
    pass


class VectorStoreError(ThreatHunterError):
    """Raised when the vector store encounters an error."""
    pass


class PlaybookNotFoundError(ThreatHunterError):
    """Raised when an IR playbook is not found."""
    pass


class IngestionError(ThreatHunterError):
    """Raised when data ingestion fails."""
    pass


class ConfigurationError(ThreatHunterError):
    """Raised when there's a configuration error."""
    pass


class ElasticsearchQueryError(ThreatHunterError):
    """Raised when Elasticsearch query generation fails."""
    pass
