import hashlib
import math
import re
import unicodedata
from typing import List, Optional

import httpx
import numpy as np

from app.core.config import get_settings

DEFAULT_VECTOR_DIM = 384
TOKEN_REGEX = re.compile(r"[a-z0-9._-]+")


def normalize_vn_text(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", (text or "").lower())
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).replace("đ", "d")


def _hash_feature_vector(text: str, dim: int = DEFAULT_VECTOR_DIM) -> List[float]:
    """Deterministic 384-dim Vietnamese accent-insensitive Word + Bigram + Char-3gram dense vector."""
    norm = normalize_vn_text(text)
    tokens = TOKEN_REGEX.findall(norm)
    vec = np.zeros(dim, dtype=np.float32)

    if not tokens:
        return vec.tolist()

    # Weighted unigrams + bigrams + character 3-grams for robust Vietnamese typo/inflection recall
    features: List[tuple[str, float]] = []
    for tok in tokens:
        features.append((f"w:{tok}", 2.0))
        if len(tok) >= 4:
            for i in range(len(tok) - 2):
                features.append((f"c:{tok[i : i + 3]}", 0.45))

    for i in range(len(tokens) - 1):
        features.append((f"bg:{tokens[i]}_{tokens[i + 1]}", 2.6))

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign * weight

    norm_val = float(np.linalg.norm(vec))
    if norm_val > 0:
        vec /= norm_val
    return vec.tolist()


class VectorEmbedder:
    """3-tier pluggable dense embedder feeding Qdrant:
    1. External Embedding API (Voyage / OpenAI-compatible / Ollama) when EMBEDDING_API_KEY + URL set
    2. Local FastEmbed ONNX multilingual model (intfloat/multilingual-e5-small) on Python <=3.13 / Docker
    3. Built-in 384-dim Vietnamese Word+Bigram+CharNgram dense vector (offline & Python 3.15 safe)
    """

    def __init__(self) -> None:
        self._settings = get_settings()
        self._fastembed_model = None
        self.backend_name = "local-vn-hash-384"
        self.dimension = DEFAULT_VECTOR_DIM
        self._init_backend()

    def _init_backend(self) -> None:
        provider = self._settings.embedding_provider

        if provider in ("api", "auto") and self._settings.embedding_api_key and self._settings.embedding_base_url:
            self.backend_name = f"api:{self._settings.embedding_model}"
            return

        if provider in ("fastembed", "auto"):
            try:
                from fastembed import TextEmbedding  # type: ignore[import-not-found]

                self._fastembed_model = TextEmbedding(model_name=self._settings.embedding_model)
                sample = next(iter(self._fastembed_model.embed(["kinshield"])))
                self.dimension = len(sample)
                self.backend_name = f"fastembed:{self._settings.embedding_model}"
                return
            except Exception:
                self._fastembed_model = None

        self.backend_name = "local-vn-hash-384"
        self.dimension = DEFAULT_VECTOR_DIM

    def _call_embedding_api(self, texts: List[str]) -> Optional[List[List[float]]]:
        if not (self._settings.embedding_api_key and self._settings.embedding_base_url):
            return None
        endpoint = f"{self._settings.embedding_base_url}/embeddings"
        headers = {
            "Authorization": f"Bearer {self._settings.embedding_api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self._settings.embedding_model,
            "input": texts,
        }
        try:
            with httpx.Client(timeout=8.0) as client:
                resp = client.post(endpoint, headers=headers, json=payload)
                if resp.status_code != 200:
                    return None
                data = resp.json().get("data", [])
                vectors = [item["embedding"] for item in data if "embedding" in item]
                if len(vectors) == len(texts) and vectors:
                    self.dimension = len(vectors[0])
                    return vectors
        except Exception:
            return None
        return None

    def embed_documents(self, texts: List[str]) -> List[List[float]]:
        if not texts:
            return []
        if self.backend_name.startswith("api:"):
            api_vecs = self._call_embedding_api(texts)
            if api_vecs:
                return api_vecs
        if self._fastembed_model is not None:
            prefixed = [f"passage: {t}" for t in texts]
            return [vec.tolist() for vec in self._fastembed_model.embed(prefixed)]
        return [_hash_feature_vector(t, self.dimension) for t in texts]

    def embed_query(self, text: str) -> List[float]:
        if self.backend_name.startswith("api:"):
            api_vecs = self._call_embedding_api([text])
            if api_vecs:
                return api_vecs[0]
        if self._fastembed_model is not None:
            vec = next(iter(self._fastembed_model.embed([f"query: {text}"])))
            return vec.tolist()
        return _hash_feature_vector(text, self.dimension)
