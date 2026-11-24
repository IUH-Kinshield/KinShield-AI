# KinShield-AI

Python FastAPI AI & Forensics Engine (Claude-native) cho **KinShield (Khiên Gia Đình)** — MoMo TechDay 2026.

## Cấu trúc package
```text
kinshield-ai/
├── prompts/                 # Versioned YAML prompts (tách biệt khỏi code)
│   ├── call_analysis.yaml
│   └── xray_agents.yaml
├── app/
│   ├── main.py              # FastAPI app factory
│   ├── core/                # config.py, prompt_loader.py
│   ├── schemas/             # Pydantic request/response models
│   ├── providers/           # claude_client.py (Anthropic Messages + Vision), tts_provider.py
│   ├── services/            # call_analyzer.py, xray_analyzer.py
│   └── routers/             # health.py, call.py, xray.py, tts.py
└── tests/
    └── test_ai.py
```

## Chạy local
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
copy .env.example .env
# Dán ANTHROPIC_API_KEY vào .env
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```
