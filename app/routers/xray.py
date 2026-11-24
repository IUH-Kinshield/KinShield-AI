from fastapi import APIRouter

from app.schemas.xray import XRayAnalysisResponse, XRayRequest
from app.services.xray_analyzer import analyze_xray_multiagent

router = APIRouter(prefix="/ai", tags=["xray"])


@router.post("/xray", response_model=XRayAnalysisResponse)
async def post_xray(req: XRayRequest) -> XRayAnalysisResponse:
    return await analyze_xray_multiagent(
        text=req.text,
        url=req.url,
        image_base64=req.image_base64,
        image_mime=req.image_mime,
        tier1_signals=req.tier1_signals,
    )
