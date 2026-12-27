import hashlib
import os
from datetime import datetime, timezone
import mimetypes

ALLOWED_MIME_FIXES = {
    "audio/mp4a-latm": "audio/x-m4a",
}
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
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


class TextIngestRequest(BaseModel):
    text: str
    incident_tag: str = "Harassment"
    filename: str = "pasted_message.txt"


class TranslateRequest(BaseModel):
    text: str
    target_language_code: str
    source_language_code: str = "auto"


class BriefingAudioRequest(BaseModel):
    text: str
    language_code: str = "en-IN"
    incident_tag: str = ""


@app.post("/api/ingest-text")
async def ingest_text(req: TextIngestRequest):
    cleaned = req.text.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Text content cannot be empty.")

    sha256 = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
    return {
        "filename": req.filename or "pasted_message.txt",
        "sha256": sha256,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "language_code": "auto",
        "transcript": cleaned,
        "incident_tag": req.incident_tag,
        "source_type": "text",
    }


@app.post("/api/translate")
async def translate_text(req: TranslateRequest):
    cleaned = req.text.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="No text provided to translate.")

    try:
        res = client.text.translate(
            input=cleaned,
            source_language_code=req.source_language_code or "auto",
            target_language_code=req.target_language_code,
            model="mayura:v1",
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Translation failed: {exc}") from exc

    return {
        "translated_text": getattr(res, "translated_text", ""),
        "source_language_code": getattr(res, "source_language_code", req.source_language_code),
        "target_language_code": req.target_language_code,
    }


@app.post("/api/briefing-audio")
async def briefing_audio(req: BriefingAudioRequest):
    cleaned = req.text.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="No text provided for spoken recap.")

    prefix = f"{req.incident_tag}. " if req.incident_tag else ""
    spoken_text = f"{prefix}{cleaned}"[:450]

    try:
        res = client.text_to_speech.convert(
            text=spoken_text,
            language_code=req.language_code or "en-IN",
            speaker="priya",
            model="bulbul:v3",
            output_audio_codec="mp3",
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Spoken recap failed: {exc}") from exc

    audios = getattr(res, "audios", None) or []
    if not audios:
        raise HTTPException(status_code=502, detail="Bulbul TTS returned no audio.")

    return {
        "audio_base64": audios[0],
        "mime_type": "audio/mpeg",
        "language_code": req.language_code or "en-IN",
    }