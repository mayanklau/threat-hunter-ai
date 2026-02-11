"""
Core configuration management for Threat Hunter AI.
Loads settings from environment variables and YAML configuration.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import Field
from pydantic_settings import BaseSettings


BASE_DIR = Path(__file__).resolve().parent.parent.parent
CONFIG_DIR = BASE_DIR / "config"
DATA_DIR = BASE_DIR / "data"


class AppSettings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Application
    app_env: str = Field(default="production", alias="APP_ENV")
    app_debug: bool = Field(default=False, alias="APP_DEBUG")
    app_host: str = Field(default="0.0.0.0", alias="APP_HOST")
    app_port: int = Field(default=8000, alias="APP_PORT")
    app_log_level: str = Field(default="INFO", alias="APP_LOG_LEVEL")
    app_secret_key: str = Field(default="change-me", alias="APP_SECRET_KEY")

    # Ollama LLM
    ollama_base_url: str = Field(default="http://localhost:11434", alias="OLLAMA_BASE_URL")
    ollama_model: str = Field(default="mixtral:8x7b", alias="OLLAMA_MODEL")
    ollama_timeout: int = Field(default=120, alias="OLLAMA_TIMEOUT")
    ollama_num_ctx: int = Field(default=8192, alias="OLLAMA_NUM_CTX")

    # ChromaDB
    chroma_persist_dir: str = Field(default="./data/chromadb", alias="CHROMA_PERSIST_DIR")
    chroma_collection_prefix: str = Field(default="tepes", alias="CHROMA_COLLECTION_PREFIX")

    # Embeddings
    embedding_model: str = Field(default="all-MiniLM-L6-v2", alias="EMBEDDING_MODEL")
    embedding_device: str = Field(default="cpu", alias="EMBEDDING_DEVICE")

    # Elasticsearch
    es_enabled: bool = Field(default=False, alias="ES_ENABLED")
    es_hosts: str = Field(default="http://localhost:9200", alias="ES_HOSTS")
    es_username: str = Field(default="elastic", alias="ES_USERNAME")
    es_password: str = Field(default="changeme", alias="ES_PASSWORD")
    es_verify_certs: bool = Field(default=True, alias="ES_VERIFY_CERTS")
    es_index_pattern: str = Field(default="logs-*", alias="ES_INDEX_PATTERN")

    # Threat Intel
    ti_update_interval_hours: int = Field(default=24, alias="TI_UPDATE_INTERVAL_HOURS")
    ti_abuse_ipdb_key: str = Field(default="", alias="TI_ABUSE_IPDB_KEY")
    ti_alienvault_otx_key: str = Field(default="", alias="TI_ALIENVAULT_OTX_KEY")
    ti_virustotal_key: str = Field(default="", alias="TI_VIRUSTOTAL_KEY")

    # Data Paths
    mitre_data_dir: str = Field(default="./data/mitre", alias="MITRE_DATA_DIR")
    sigma_rules_dir: str = Field(default="./data/sigma", alias="SIGMA_RULES_DIR")
    playbooks_dir: str = Field(default="./data/playbooks", alias="PLAYBOOKS_DIR")
    ioc_data_dir: str = Field(default="./data/iocs", alias="IOC_DATA_DIR")

    # API Auth
    api_auth_enabled: bool = Field(default=False, alias="API_AUTH_ENABLED")
    api_key: str = Field(default="change-this", alias="API_KEY")
    jwt_secret: str = Field(default="change-this", alias="JWT_SECRET")
    jwt_algorithm: str = Field(default="HS256", alias="JWT_ALGORITHM")
    jwt_expiry_minutes: int = Field(default=60, alias="JWT_EXPIRY_MINUTES")

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        extra = "ignore"


def load_yaml_config(config_path: Optional[Path] = None) -> dict[str, Any]:
    """Load YAML configuration file."""
    if config_path is None:
        config_path = CONFIG_DIR / "settings.yaml"
    if config_path.exists():
        with open(config_path, "r") as f:
            return yaml.safe_load(f) or {}
    return {}


@lru_cache()
def get_settings() -> AppSettings:
    """Get cached application settings."""
    return AppSettings()


@lru_cache()
def get_yaml_config() -> dict[str, Any]:
    """Get cached YAML configuration."""
    return load_yaml_config()


def get_llm_config() -> dict[str, Any]:
    """Get LLM configuration from YAML."""
    config = get_yaml_config()
    return config.get("llm", {})


def get_vector_store_config() -> dict[str, Any]:
    """Get vector store configuration from YAML."""
    config = get_yaml_config()
    return config.get("vector_store", {})


def get_hunting_config() -> dict[str, Any]:
    """Get hunting configuration from YAML."""
    config = get_yaml_config()
    return config.get("hunting", {})
