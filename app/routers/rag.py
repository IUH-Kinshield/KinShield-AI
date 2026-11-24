from typing import Any, Dict, List
from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.rag.qdrant_store import get_scam_rag

router = APIRouter(prefix="/ai/rag", tags=["rag"])


class RagSearchRequest(BaseModel):
    query: str = Field(..., min_length=1)
    top_k: int = Field(default=3, ge=1, le=10)


@router.get("/status")
async def rag_status() -> Dict[str, Any]:
    return get_scam_rag().status()


@router.post("/search")
async def rag_search(req: RagSearchRequest) -> Dict[str, Any]:
    rag = get_scam_rag()
    matches: List[Dict[str, Any]] = rag.search(req.query, top_k=req.top_k)
    return {
        "query": req.query,
        "rag": rag.status(),
        "matches": matches,
    }
