import hashlib
import os
from datetime import datetime, timezone
import mimetypes

ALLOWED_MIME_FIXES = {
    "audio/mp4a-latm": "audio/x-m4a",
}
from fastapi import FastAPI, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from sarvamai import SarvamAI

app = FastAPI(title="Aavaran API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

API_KEY = os.environ.get("SARVAM_API_KEY")
if not API_KEY:
    raise RuntimeError("Set SARVAM_API_KEY before starting uvicorn.")

client = SarvamAI(api_subscription_key=API_KEY)


@app.get("/api/health")
async def health():
    return {"status": "ok"}


@app.post("/api/ingest-audio")
async def ingest_audio(file: UploadFile = File(...)):
    raw = await file.read()
    sha256 = hashlib.sha256(raw).hexdigest()

    filename = file.filename or "clip.wav"
    content_type = (file.content_type or "").lower()
    content_type = ALLOWED_MIME_FIXES.get(content_type, content_type)
    if not content_type:
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"

    res = client.speech_to_text.transcribe(
        file=(filename, raw, content_type),
        model="saaras:v4",
        mode="transcribe",
    )

    return {
        "filename": filename,
        "sha256": sha256,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "language_code": getattr(res, "language_code", None),
        "transcript": getattr(res, "transcript", ""),
    }