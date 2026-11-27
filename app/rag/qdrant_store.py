from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import yaml

from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from app.core.config import get_settings
from app.rag.embedder import VectorEmbedder, normalize_vn_text

KNOWLEDGE_FILE = Path(__file__).resolve().parents[2] / "knowledge" / "vn_scam_patterns.yaml"


class ScamPatternRAG:
    """Qdrant-backed Vietnamese Anti-Scam Knowledge Base with hybrid lexical reranking."""

    def __init__(self, knowledge_path: Optional[Path] = None) -> None:
        self._settings = get_settings()
        self._knowledge_path = knowledge_path or KNOWLEDGE_FILE
        self.collection_name = self._settings.qdrant_collection
        self.embedder = VectorEmbedder()
        self.qdrant_mode = "memory"
        self.patterns: List[Dict[str, Any]] = []
        self._client: Optional[QdrantClient] = None
        self._initialized = False

    def _load_patterns(self) -> List[Dict[str, Any]]:
        raw = yaml.safe_load(self._knowledge_path.read_text(encoding="utf-8")) or {}
        return list(raw.get("patterns") or [])

    def _build_document_text(self, p: Dict[str, Any]) -> str:
        indicators = " ".join(p.get("indicators") or [])
        keywords = " ".join(p.get("keywords") or [])
        return f"{p.get('title', '')}. {p.get('category', '')}. {p.get('summary', '')} {indicators} {keywords}"

    def _connect_qdrant(self) -> QdrantClient:
        url = self._settings.qdrant_url
        if url:
            try:
                parsed = urlparse(url)
                kwargs: Dict[str, Any] = {
                    "url": url,
                    "api_key": self._settings.qdrant_api_key or None,
                    "timeout": 3.0,
                }
                if parsed.scheme == "https" and parsed.port is None:
                    kwargs["port"] = 443
                client = QdrantClient(**kwargs)
                client.get_collections()
                self.qdrant_mode = f"remote:{url}"
                return client
            except Exception:
                # Graceful fallback to Qdrant in-memory engine so demo never crashes
                pass

        self.qdrant_mode = "qdrant:memory"
        return QdrantClient(":memory:")

    def ensure_indexed(self) -> None:
        if self._initialized and self._client is not None:
            return

        self.patterns = self._load_patterns()
        self._client = self._connect_qdrant()

        docs = [self._build_document_text(p) for p in self.patterns]
        vectors = self.embedder.embed_documents(docs)
        dim = len(vectors[0]) if vectors else self.embedder.dimension

        existing = [c.name for c in self._client.get_collections().collections]
        need_recreate = self.collection_name not in existing
        if not need_recreate:
            try:
                info = self._client.get_collection(self.collection_name)
                existing_size = getattr(info.config.params.vectors, "size", None)
                if existing_size and existing_size != dim:
                    need_recreate = True
            except Exception:
                need_recreate = True

        if need_recreate:
            if self.collection_name in existing:
                self._client.delete_collection(self.collection_name)
            self._client.create_collection(
                collection_name=self.collection_name,
                vectors_config=VectorParams(size=dim, distance=Distance.COSINE),
            )

        points = [
            PointStruct(
                id=idx + 1,
                vector=vec,
                payload={
                    "pattern_id": p["id"],
                    "title": p["title"],
                    "category": p["category"],
                    "severity": p["severity"],
                    "summary": p["summary"],
                    "counter_question": p["counter_question"],
                    "elderly_advice": p["elderly_advice"],
                    "psych_tactics": p.get("psych_tactics") or [],
                    "keywords": p.get("keywords") or [],
                },
            )
            for idx, (p, vec) in enumerate(zip(self.patterns, vectors))
        ]
        if points:
            self._client.upsert(collection_name=self.collection_name, points=points)
        self._initialized = True

    def _lexical_bonus(self, norm_query: str, keywords: List[str]) -> float:
        if not norm_query or not keywords:
            return 0.0
        hits = sum(1 for kw in keywords if normalize_vn_text(kw) in norm_query)
        return min(1.0, hits / 3.0)

    def search(self, query: str, top_k: int = 3, min_score: float = 0.22) -> List[Dict[str, Any]]:
        if not query or not query.strip():
            return []
        self.ensure_indexed()
        assert self._client is not None

        q_vec = self.embedder.embed_query(query)
        response = self._client.query_points(
            collection_name=self.collection_name,
            query=q_vec,
            limit=max(top_k * 2, 6),
        )
        norm_q = normalize_vn_text(query)

        scored: List[Dict[str, Any]] = []
        for hit in response.points:
            payload = hit.payload or {}
            vec_score = max(0.0, float(hit.score or 0.0))
            lex_score = self._lexical_bonus(norm_q, list(payload.get("keywords") or []))
            hybrid = round(0.68 * vec_score + 0.32 * lex_score, 3)
            if hybrid < min_score:
                continue
            scored.append(
                {
                    "id": payload.get("pattern_id", ""),
                    "title": payload.get("title", ""),
                    "category": payload.get("category", ""),
                    "severity": payload.get("severity", "WARN"),
                    "score": hybrid,
                    "vectorScore": round(vec_score, 3),
                    "summary": payload.get("summary", ""),
                    "counter_question": payload.get("counter_question", ""),
                    "elderly_advice": payload.get("elderly_advice", ""),
                }
            )

        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored[:top_k]

    def status(self) -> Dict[str, Any]:
        self.ensure_indexed()
        return {
            "qdrantMode": self.qdrant_mode,
            "collection": self.collection_name,
            "patternCount": len(self.patterns),
            "embedder": self.embedder.backend_name,
            "vectorDim": self.embedder.dimension,
        }


_RAG_INSTANCE: Optional[ScamPatternRAG] = None


def get_scam_rag() -> ScamPatternRAG:
    global _RAG_INSTANCE
    if _RAG_INSTANCE is None:
        _RAG_INSTANCE = ScamPatternRAG()
    return _RAG_INSTANCE
