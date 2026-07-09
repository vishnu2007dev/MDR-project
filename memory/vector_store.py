# sruthi and vishnu
from __future__ import annotations
import json
import pickle
from pathlib import Path
from typing import Any
import numpy as np
from loguru import logger
from shared.config import settings
from shared.schemas import AgentFinding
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
_EMBEDDING_MODEL_NAME = "all-MiniLM-L6-v2"
class VectorStore:
    def __init__(self) -> None:
        self._available = _FAISS_AVAILABLE and _ST_AVAILABLE
        self._index: Any = None
        self._model: Any = None
        self._store_path = Path(settings.vector_path)
        if not self._available:
            logger.warning("VectorStore: dependencies missing, running in no-op mode")
            return
        self._store_path.mkdir(parents=True, exist_ok=True)
        self._load_model()
        self._load_or_create_index()
    def add(self, finding: AgentFinding, hunt_id: str = "") -> bool:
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
        if not self._available or self._index is None:
            return []
        if self._index.ntotal == 0:
            return []
        actual_k = min(k, self._index.ntotal)
        try:
            query_vec = self._embed(query)
            distances, indices = self._index.search(query_vec, actual_k)
            results: list[str] = []
            for dist, idx in zip(distances[0], indices[0]):
                if idx < 0 or idx >= len(self._metadata):
                meta = self._metadata[idx]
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
        if self._index is None:
            return 0
        return int(self._index.ntotal)
    def _load_model(self) -> None:
        try:
            self._model = SentenceTransformer(_EMBEDDING_MODEL_NAME)
            logger.info(f"VectorStore: loaded embedding model '{_EMBEDDING_MODEL_NAME}'")
        except Exception as exc:
            logger.error(f"VectorStore: failed to load model: {exc}")
            self._available = False
    def _load_or_create_index(self) -> None:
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
        self._index = faiss.IndexFlatL2(_EMBEDDING_DIM)
        self._metadata = []
        logger.info("VectorStore: created new empty FAISS index")
    def _embed(self, text: str) -> np.ndarray:
        embedding = self._model.encode([text], convert_to_numpy=True)
        return embedding.astype(np.float32)
    def _save(self) -> None:
        if self._index is None:
            return
        try:
            faiss.write_index(self._index, str(self._store_path / "index.faiss"))
            with open(self._store_path / "metadata.pkl", "wb") as f:
                pickle.dump(self._metadata, f)
        except Exception as exc:
            logger.error(f"VectorStore: failed to save to disk: {exc}")
def _finding_to_text(finding: AgentFinding) -> str:
    return (
        f"Agent: {finding.agent_name}. "
        f"Technique: {finding.mitre_technique}. "
        f"Summary: {finding.summary}. "
        f"Action: {finding.recommended_action}"
    )
