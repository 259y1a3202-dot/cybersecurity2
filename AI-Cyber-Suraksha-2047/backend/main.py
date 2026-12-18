from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.detectors import (
    analyze_sms,
    analyze_url,
    classify_network_event,
    is_payment_related,
)
from backend.storage import AnalysisStore


app = FastAPI(
    title="AI Cyber Suraksha 2047 API",
    description="Explainable cybersecurity awareness demo; no live network scanning.",
    version="0.1.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

try:
    store = AnalysisStore()
except RuntimeError as exc:
    raise RuntimeError(
        f"{exc} Unset GOOGLE_APPLICATION_CREDENTIALS to use local demo storage."
    ) from exc


class URLRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)


class SMSRequest(BaseModel):
    message: str = Field(min_length=2, max_length=5000)


def _save(kind: str, original: str, result: dict) -> dict:
    item = {
        "id": str(uuid4()),
        "kind": kind,
        "input": original,
        **result,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    return store.add(item)


@app.get("/api/health")
def health() -> dict:
    return {"status": "online", "storage": store.mode, "model_mode": "demonstration rules"}


@app.post("/api/analyze/url")
def url_analysis(request: URLRequest) -> dict:
    try:
        result = analyze_url(request.url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return _save("url", request.url.strip(), result)


@app.post("/api/analyze/sms")
def sms_analysis(request: SMSRequest) -> dict:
    message = request.message.strip()
    if not message:
        raise HTTPException(status_code=422, detail="Enter an SMS message to analyse.")
    result = analyze_sms(message)
    result["payment_related"] = is_payment_related(message)
    return _save("sms", message, result)


@app.get("/api/history")
def history(limit: int = Query(default=50, ge=1, le=200)) -> dict:
    return {"items": store.list(limit)}


SIMULATED_EVENTS = [
    {"id": "sim-1", "source": "192.168.1.24", "destination": "api.example.test", "port": 443, "connection_count": 5, "bytes_sent": 12000, "timestamp": "just now"},
    {"id": "sim-2", "source": "unknown", "destination": "device.example.test", "port": 3389, "connection_count": 28, "bytes_sent": 6200000, "timestamp": "2 min ago"},
    {"id": "sim-3", "source": "192.168.1.18", "destination": "updates.example.test", "port": 443, "connection_count": 3, "bytes_sent": 48000, "timestamp": "5 min ago"},
    {"id": "sim-4", "source": "192.168.1.31", "destination": "legacy.example.test", "port": 23, "connection_count": 2, "bytes_sent": 9000, "timestamp": "8 min ago"},
    {"id": "sim-5", "source": "192.168.1.12", "destination": "media.example.test", "port": 443, "connection_count": 8, "bytes_sent": 950000, "timestamp": "12 min ago"},
]


@app.get("/api/network/events")
def network_events() -> dict:
    return {
        "simulated": True,
        "events": [classify_network_event(event) for event in SIMULATED_EVENTS],
    }


@app.get("/api/upi/awareness")
def upi_awareness() -> dict:
    return {
        "notice": "Awareness guidance only. The system does not verify UPI transactions or payment requests.",
        "recommendations": [
            "A UPI PIN authorizes sending money; never enter it to receive a payment.",
            "Do not approve an unexpected collect request or scan a QR code to claim a refund.",
            "Never share your OTP, UPI PIN, card PIN, or screen-sharing access.",
            "Verify requests through a known, official phone number or banking app.",
            "If you suspect fraud in India, contact your bank promptly and report it via cybercrime.gov.in or helpline 1930.",
        ],
        "examples": [
            {"label": "Fake refund", "message": "Scan this QR code and enter your UPI PIN to receive your refund.", "risk": "High risk"},
            {"label": "Urgent account threat", "message": "Your account will be blocked today. Share the OTP to keep it active.", "risk": "High risk"},
            {"label": "Unexpected collect request", "message": "Approve this payment request to receive your prize.", "risk": "High risk"},
        ],
    }


@app.get("/api/dashboard")
def dashboard() -> dict:
    records = store.list(500)
    events = [classify_network_event(event) for event in SIMULATED_EVENTS]
    alerts = sum(item["category"] != "Safe" for item in events)
    return {
        "total_urls": sum(item["kind"] == "url" for item in records),
        "safe_urls": sum(item["kind"] == "url" and item["category"] == "Safe" for item in records),
        "suspicious_urls": sum(item["kind"] == "url" and item["category"] != "Safe" for item in records),
        "fraudulent_sms": sum(item["kind"] == "sms" and item["category"] == "Fraudulent" for item in records),
        "security_alerts": alerts,
        "history": records[:8],
        "severity": {
            "safe": sum(item["category"] == "Safe" for item in records),
            "suspicious": sum(item["category"] == "Suspicious" for item in records),
            "threat": sum(item["category"] in {"Malicious", "Fraudulent"} for item in records),
        },
        "simulated_network_alerts": alerts,
    }


FRONTEND = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/assets", StaticFiles(directory=FRONTEND), name="assets")


@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    return FileResponse(FRONTEND / "index.html")
