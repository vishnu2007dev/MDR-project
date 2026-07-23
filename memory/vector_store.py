"""
memory/vector_store.py — FAISS-backed vector store for agent memory.

Agents need two kinds of memory:
  1. Short-term (HuntState): alerts and findings within the current hunt
  2. Long-term (this module): past findings from previous hunts

This module provides the long-term memory. When a hunt completes,
the VectorStore stores each AgentFinding as a text embedding.
When a new hunt starts, agents search for similar past cases and
receive them as additional context — improving reasoning quality
over time.

How vector similarity search works:
  1. Text → Embedding: "LSASS memory dumped by mimikatz.exe" is converted
     to a 384-dimensional vector by the sentence-transformers model.
  2. Storage: The vector and its metadata are stored in a FAISS index.
  3. Search: A new query text is converted to a vector, then FAISS finds
     the K most similar stored vectors by cosine similarity.
  4. Context: The matching past findings are returned as text strings
     that the LLM can read for context.

Why FAISS?
  - Created by Facebook AI Research — battle-tested at scale
  - Runs entirely in-process (no server required)
  - Extremely fast: searches millions of vectors in milliseconds
  - faiss-cpu: doesn't need a GPU — runs on any machine
  - Saves to disk as a .faiss file (persistent across restarts)

Why sentence-transformers/all-MiniLM-L6-v2?
  - 384-dimension embeddings (small and fast)
  - 80MB model size — loads quickly
  - Excellent quality for English security text
  - Runs entirely locally — no API calls

Security note:
  - The vector store saves to disk at settings.vector_path
  - No credentials or API keys are ever stored in vectors
  - Only AgentFinding text fields (summary, recommended_action) are embedded
"""

from __future__ import annotations

import json
import pickle
from pathlib import Path
from typing import Any

import numpy as np
from loguru import logger

from shared.config import settings
from shared.schemas import AgentFinding

# Import guards: FAISS and sentence-transformers are optional in dev
# The store degrades gracefully to no-op if they aren't installed
try:
    import faiss
    _FAISS_AVAILABLE = True
except ImportError:
    _FAISS_AVAILABLE = False
    logger.warning("faiss-cpu not installed — vector store disabled (run: pip install faiss-cpu)")

try:
    from sentence_transformers import SentenceTransformer
    _ST_AVAILABLE = True
except ImportError:
    _ST_AVAILABLE = False
    logger.warning(
        "sentence-transformers not installed — vector store disabled "
        "(run: pip install sentence-transformers)"
    )

# Embedding model: all-MiniLM-L6-v2 is a good balance of speed and quality.
# Downloads ~80MB on first use; cached locally in ~/.cache/huggingface/
_EMBEDDING_MODEL_NAME = "all-MiniLM-L6-v2"
_EMBEDDING_DIM = 384   # vector dimension for this model


class VectorStore:
    """
    FAISS-based persistent vector store for agent memory.

    Stores AgentFinding objects as embeddings, keyed by a text description.
    Provides similarity search to retrieve relevant past findings.

    If FAISS or sentence-transformers are not installed, all methods
    log a warning and return safe empty results (no crash).

    Usage:
        store = VectorStore()
        store.add(finding, hunt_id="hunt-abc123")
        similar = store.search_similar("LSASS memory access detected", k=3)
    """

    def __init__(self) -> None:
        """
        Initialise the embedding model and FAISS index.

        Loads an existing index from disk if available, otherwise creates
        a new empty index. The model download happens here on first run.
        """
        self._available = _FAISS_AVAILABLE and _ST_AVAILABLE
        self._index: Any = None
        self._metadata: list[dict] = []    # parallel list to FAISS index vectors
        self._model: Any = None
        self._store_path = Path(settings.vector_path)

        if not self._available:
            logger.warning("VectorStore: dependencies missing, running in no-op mode")
            return

        self._store_path.mkdir(parents=True, exist_ok=True)
        self._load_model()
        self._load_or_create_index()

    def add(self, finding: AgentFinding, hunt_id: str = "") -> bool:
        """
        Embed an AgentFinding and add it to the FAISS index.

        The embedding is computed from the finding's summary text.
        Metadata (agent_name, technique, confidence, hunt_id) is stored
        in a parallel list so we can return rich context on search.

        Args:
            finding: The AgentFinding to store.
            hunt_id: Optional hunt identifier for provenance.

        Returns:
            True if stored successfully, False if store is unavailable.
        """
        if not self._available or self._index is None:
            return False

        try:
            text = _finding_to_text(finding)
            vector = self._embed(text)
            self._index.add(vector)

            self._metadata.append({
                "agent_name":    finding.agent_name,
                "technique":     finding.mitre_technique,
                "confidence":    finding.confidence,
                "summary":       finding.summary[:500],
                "action":        finding.recommended_action[:200],
                "hunt_id":       hunt_id,
            })

            # Persist to disk after every add so we don't lose data on crash
            self._save()
            logger.debug(
                f"VectorStore: added {finding.agent_name} finding "
                f"(technique={finding.mitre_technique})"
            )
            return True

        except Exception as exc:
            logger.error(f"VectorStore.add failed: {exc}")
            return False

    def search_similar(self, query: str, k: int = 3) -> list[str]:
        """
        Find the K most similar past findings to the query text.

        Args:
            query: Text to search for (e.g. an alert summary or technique ID).
            k:     Number of results to return.

        Returns:
            List of formatted text strings describing similar past findings.
            Empty list if store is empty or unavailable.
        """
        if not self._available or self._index is None:
            return []

        # Can't search if we have fewer vectors than k
        if self._index.ntotal == 0:
            return []

        actual_k = min(k, self._index.ntotal)

        try:
            query_vec = self._embed(query)
            # FAISS returns distances and indices of nearest neighbours
            distances, indices = self._index.search(query_vec, actual_k)

            results: list[str] = []
            for dist, idx in zip(distances[0], indices[0]):
                if idx < 0 or idx >= len(self._metadata):
                    continue  # FAISS returns -1 for empty slots

                meta = self._metadata[idx]
                similarity = float(1 / (1 + dist))  # convert L2 distance to similarity score

                result_text = (
                    f"Past finding (similarity={similarity:.2f}): "
                    f"[{meta['agent_name']}] {meta['technique']} | "
                    f"Confidence={meta['confidence']:.2f} | "
                    f"Summary: {meta['summary']}"
                )
                results.append(result_text)

            return results

        except Exception as exc:
            logger.error(f"VectorStore.search_similar failed: {exc}")
            return []

    def size(self) -> int:
        """Return the number of stored vectors."""
        if self._index is None:
            return 0
        return int(self._index.ntotal)

    # ── Private helpers ───────────────────────────────────────────────────────

    def _load_model(self) -> None:
        """Load the sentence-transformers embedding model."""
        try:
            self._model = SentenceTransformer(_EMBEDDING_MODEL_NAME)
            logger.info(f"VectorStore: loaded embedding model '{_EMBEDDING_MODEL_NAME}'")
        except Exception as exc:
            logger.error(f"VectorStore: failed to load model: {exc}")
            self._available = False

    def _load_or_create_index(self) -> None:
        """
        Load existing FAISS index from disk, or create a new one.

        Uses FAISS IndexFlatL2 — a simple exact nearest-neighbour index
        using L2 (Euclidean) distance. Exact search is fine for thousands
        of vectors; approximate search (IndexIVFFlat) is only needed at scale.
        """
        index_path = self._store_path / "index.faiss"
        meta_path  = self._store_path / "metadata.pkl"

        if index_path.exists() and meta_path.exists():
            try:
                self._index = faiss.read_index(str(index_path))
                with open(meta_path, "rb") as f:
                    self._metadata = pickle.load(f)
                logger.info(
                    f"VectorStore: loaded existing index "
                    f"({self._index.ntotal} vectors)"
                )
                return
            except Exception as exc:
                logger.warning(f"VectorStore: could not load existing index ({exc}), creating new")

        # Create a new flat L2 index
        self._index = faiss.IndexFlatL2(_EMBEDDING_DIM)
        self._metadata = []
        logger.info("VectorStore: created new empty FAISS index")

    def _embed(self, text: str) -> np.ndarray:
        """
        Convert text to a 2D float32 numpy array for FAISS.

        FAISS requires shape (n, d) where n=1 and d=embedding dimension.
        float32 is required — sentence-transformers returns float32 by default.

        Args:
            text: The text to embed.

        Returns:
            numpy array of shape (1, 384).
        """
        embedding = self._model.encode([text], convert_to_numpy=True)
        return embedding.astype(np.float32)

    def _save(self) -> None:
        """Persist the FAISS index and metadata to disk."""
        if self._index is None:
            return
        try:
            faiss.write_index(self._index, str(self._store_path / "index.faiss"))
            with open(self._store_path / "metadata.pkl", "wb") as f:
                pickle.dump(self._metadata, f)
        except Exception as exc:
            logger.error(f"VectorStore: failed to save to disk: {exc}")


# ── Helper functions ───────────────────────────────────────────────────────────

def _finding_to_text(finding: AgentFinding) -> str:
    """
    Convert an AgentFinding to a flat text string for embedding.

    We embed summary + technique + action combined, not just the summary,
    so that searches for technique IDs also find relevant past cases.

    Args:
        finding: The AgentFinding to convert.

    Returns:
        A single string capturing the key semantic content of the finding.
    """
    return (
        f"Agent: {finding.agent_name}. "
        f"Technique: {finding.mitre_technique}. "
        f"Summary: {finding.summary}. "
        f"Action: {finding.recommended_action}"
    )
