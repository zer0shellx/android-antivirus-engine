"""Prototype backend for the AVEngine Android Antivirus Engine.

Endpoints:
  GET  /signatures  - current signature bundle (version + hash list)
  POST /telemetry   - app reports a detection (hash + metadata only, no file content)
  GET  /telemetry   - recent detections as JSON
  GET  /dashboard   - human-readable table over the same data
"""

import re
from datetime import datetime, timezone
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, field_validator

import db

SHA256_RE = re.compile(r"^[0-9a-fA-F-]{16,80}$")

app = FastAPI(title="AVEngine Prototype Backend")
templates = Jinja2Templates(directory="templates")


@app.on_event("startup")
def on_startup() -> None:
    db.init_db()


class DetectionIn(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=128)
    sha256: str
    name: str = Field(..., min_length=1, max_length=256)
    category: str = Field(..., min_length=1, max_length=64)
    severity: str = Field(..., min_length=1, max_length=32)
    verdict: Literal["quarantined", "flagged", "ignored"] = "quarantined"

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, value: str) -> str:
        if not SHA256_RE.match(value):
            raise ValueError("sha256 must be a hex-like signature identifier")
        return value.lower()


@app.get("/signatures")
def get_signatures():
    return db.get_signature_bundle()


@app.post("/telemetry", status_code=201)
def post_telemetry(detection: DetectionIn):
    detection_id = db.insert_detection(
        {
            **detection.model_dump(),
            "reported_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    return {"id": detection_id, "status": "recorded"}


@app.get("/telemetry")
def get_telemetry(limit: int = 100):
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 500")
    return db.list_detections(limit=limit)


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    detections = db.list_detections(limit=200)
    return templates.TemplateResponse(
        request, "dashboard.html", {"detections": detections}
    )
