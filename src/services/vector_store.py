"""
ChromaDB vector store service for semantic search across all knowledge bases.
Uses Sentence Transformers for embedding generation.
"""

from __future__ import annotations

import hashlib
from typing import Any, Optional

import chromadb
from chromadb.config import Settings as ChromaSettings

from src.core.config import get_settings, get_vector_store_config
from src.core.logging_config import get_logger
from src.core.exceptions import VectorStoreError

logger = get_logger(__name__)


class VectorStoreService:
    """
    Manages ChromaDB collections for semantic search across
    MITRE ATT&CK techniques, Sigma rules, IR playbooks, and IOCs.
    """

    def __init__(self) -> None:
        self._client: Optional[chromadb.ClientAPI] = None
        self._collections: dict[str, chromadb.Collection] = {}
        self._settings = get_settings()
        self._config = get_vector_store_config()

    def initialize(self) -> None:
        """Initialize ChromaDB client and collections."""
        try:
            persist_dir = self._settings.chroma_persist_dir
            self._client = chromadb.Client(
                ChromaSettings(
                    anonymized_telemetry=False,
                    is_persistent=True,
                    persist_directory=persist_dir,
                )
            )
            logger.info("ChromaDB initialized", persist_dir=persist_dir)
        except Exception as e:
            logger.error("Failed to initialize ChromaDB", error=str(e))
            # Fall back to in-memory client
            self._client = chromadb.Client()
            logger.warning("Falling back to in-memory ChromaDB")

    @property
    def client(self) -> chromadb.ClientAPI:
        if self._client is None:
            self.initialize()
        return self._client

    def get_or_create_collection(
        self, name: str, metadata: dict | None = None
    ) -> chromadb.Collection:
        """Get or create a ChromaDB collection."""
        prefix = self._settings.chroma_collection_prefix
        full_name = f"{prefix}_{name}"

        if full_name not in self._collections:
            self._collections[full_name] = self.client.get_or_create_collection(
                name=full_name,
                metadata=metadata or {"hnsw:space": "cosine"},
            )
            logger.info("Collection ready", collection=full_name)

        return self._collections[full_name]

    def add_documents(
        self,
        collection_name: str,
        documents: list[str],
        metadatas: list[dict[str, Any]],
        ids: list[str] | None = None,
    ) -> None:
        """Add documents to a collection."""
        collection = self.get_or_create_collection(collection_name)

        if ids is None:
            ids = [
                hashlib.md5(doc.encode()).hexdigest()[:16]
                for doc in documents
            ]

        # ChromaDB has a batch limit, process in chunks
        batch_size = 500
        total = len(documents)
        for i in range(0, total, batch_size):
            end = min(i + batch_size, total)
            collection.add(
                documents=documents[i:end],
                metadatas=metadatas[i:end],
                ids=ids[i:end],
            )
            logger.info(
                "Added document batch",
                collection=collection_name,
                batch=f"{i+1}-{end}/{total}",
            )

    def search(
        self,
        collection_name: str,
        query: str,
        n_results: int = 10,
        where: dict | None = None,
        where_document: dict | None = None,
    ) -> dict[str, Any]:
        """Search a collection using semantic similarity."""
        collection = self.get_or_create_collection(collection_name)

        try:
            kwargs: dict[str, Any] = {
                "query_texts": [query],
                "n_results": min(n_results, collection.count() or 1),
            }
            if where:
                kwargs["where"] = where
            if where_document:
                kwargs["where_document"] = where_document

            results = collection.query(**kwargs)
            logger.debug(
                "Search completed",
                collection=collection_name,
                query=query[:50],
                results=len(results.get("ids", [[]])[0]),
            )
            return results
        except Exception as e:
            logger.error("Search failed", collection=collection_name, error=str(e))
            raise VectorStoreError(f"Search failed: {e}")

    def delete_collection(self, collection_name: str) -> None:
        """Delete a collection."""
        prefix = self._settings.chroma_collection_prefix
        full_name = f"{prefix}_{collection_name}"
        try:
            self.client.delete_collection(full_name)
            self._collections.pop(full_name, None)
            logger.info("Collection deleted", collection=full_name)
        except Exception as e:
            logger.warning("Failed to delete collection", collection=full_name, error=str(e))

    def get_collection_stats(self, collection_name: str) -> dict[str, Any]:
        """Get statistics for a collection."""
        collection = self.get_or_create_collection(collection_name)
        return {
            "name": collection_name,
            "count": collection.count(),
        }

    def reset_all(self) -> None:
        """Reset all collections (for re-ingestion)."""
        config = self._config.get("collection_names", {})
        for name in config.values():
            self.delete_collection(name)
        logger.info("All collections reset")


# Singleton instance
_vector_store: Optional[VectorStoreService] = None


def get_vector_store() -> VectorStoreService:
    """Get the singleton vector store instance."""
    global _vector_store
    if _vector_store is None:
        _vector_store = VectorStoreService()
        _vector_store.initialize()
    return _vector_store
