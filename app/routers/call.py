from fastapi import APIRouter

from app.schemas.call import CallAnalysisResponse, CallChunkRequest
from app.services.call_analyzer import analyze_call_chunk

router = APIRouter(prefix="/ai", tags=["call"])


@router.post("/call-chunk", response_model=CallAnalysisResponse)
async def post_call_chunk(req: CallChunkRequest) -> CallAnalysisResponse:
    return await analyze_call_chunk(req.transcript_chunk, req.history)
