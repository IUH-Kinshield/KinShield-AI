# KinShield-AI

Python FastAPI AI & Forensics Engine cho **KinShield (Khiên Gia Đình)** — MoMo TechDay 2026.

## Tính năng chính
- `GET /health` — Trạng thái dịch vụ và cấu hình Gemini API.
- `POST /ai/call-chunk` — Phân tích chuỗi Scam Kill-Chain 4 bước + 6 vector tâm lý Cialdini (Gemini 2.5 Flash Structured JSON + Heuristic Fallback).
- `POST /ai/tts` — Sinh giọng nói cảnh báo tiếng Việt tự nhiên (`edge-tts`) kèm LRU cache.
- `POST /ai/xray` — Soi đa phương thức tin nhắn, link, QR, ảnh chụp màn hình.

## Chạy local
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
copy .env.example .env
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```
