from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import call, health, rag, tts, xray


def create_app() -> FastAPI:
    app = FastAPI(
        title="KinShield AI Service",
        description="Claude-powered Multi-Agent Scam Detection, Active Forensics, Qdrant VN RAG & Vietnamese TTS",
        version="1.2.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(health.router)
    app.include_router(call.router)
    app.include_router(xray.router)
    app.include_router(tts.router)
    app.include_router(rag.router)
    return app


app = create_app()
