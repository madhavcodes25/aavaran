import asyncio
import hashlib
import io
import json
import mimetypes
import os
import re
from datetime import datetime, timezone
from typing import Any, List

ALLOWED_MIME_FIXES = {
    "audio/mp4a-latm": "audio/x-m4a",
}
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sarvamai import SarvamAI

_cors_env = os.environ.get("CORS_ORIGINS", "").strip()
CORS_ALLOW_ORIGINS = [o.strip() for o in _cors_env.split(",") if o.strip()] if _cors_env else ["*"]

app = FastAPI(title="Aavaran API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOW_ORIGINS,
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


STALKING_THREAT_PHRASES = (
    "waiting outside", "outside your", "shift ends", "know where you live",
    "follow you", "following you", "at your door", "come to your house",
    "find you", "kill", "die", "hurt", "threat", "blackmail", "leak",
    "ruin", "destroy", "revenge", "viral", "nudes", "acid", "burn",
    "watch out", "regret", "jaan", "dhamki", "khatam", "barbad",
)

HARASSMENT_PHRASES = (
    "block me", "pick up", "answer me", "why aren't you replying",
    "slap", "beat", "force", "marry", "pay me", "money", "paise",
    "shut up", "stupid", "bitch", "slut", "whore", "obsessed",
    "don't ignore me", "reply to me",
)

BOUNDARY_ESCALATION_PHRASES = (
    "stop calling", "leave me alone", "calling the police", "call the police",
    "go to the police", "do not contact", "don't contact", "blocking you",
    "stay away", "this call is being recorded", "harassing me",
    "stop messaging", "no means no", "please stop",
)


OCR_NOISE_EXACT = {
    "4g", "lte", "5g", "wifi", "message", "type a message", "online",
    "today", "yesterday", "missed voice call", "missed video call",
    "this message was deleted", "you deleted this message",
    "end-to-end encrypted", "tap for more info", "₹", "✓", "✓✓",
}


def is_ocr_noise(line: str) -> bool:
    s = line.strip()
    if not s:
        return True
    lower = s.lower()
    if lower in OCR_NOISE_EXACT:
        return True
    if re.fullmatch(r"[\W_]+", s):
        return True
    if re.fullmatch(r"\d{1,2}:\d{2}(\s?[ap]m)?", lower):
        return True
    if re.fullmatch(r"\d+(\.\d+)?\s?(kb/s|mb/s|kbps|mbps|%)", lower):
        return True
    if re.fullmatch(r"[₹$]\s?\d+([.,]\d+)?", s):
        return True
    if len(s) <= 2 and not s.isalpha():
        return True
    return False


def redact_pii_text(text: str) -> str:
    if not text:
        return text
    # Email addresses
    out = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[EMAIL_REDACTED]", text)
    # UPI IDs (e.g. name@okaxis, 9876543210@ybl)
    out = re.sub(r"\b[A-Za-z0-9._-]+@[A-Za-z]{2,}\b", "[UPI_REDACTED]", out)
    # Indian 10-digit phone numbers with optional +91 / 0 prefix and separators
    out = re.sub(r"(?<!\w)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\w)", "[PHONE_REDACTED]", out)
    # Social handles (@username)
    out = re.sub(r"(?<![A-Za-z0-9._%+-])@[A-Za-z0-9_]{2,30}\b", "[HANDLE_REDACTED]", out)
    return out


def _rule_classify_line(line: str) -> tuple[str, bool, str]:
    lower = line.lower()
    for phrase in STALKING_THREAT_PHRASES:
        if re.search(rf"\b{re.escape(phrase)}\b", lower):
            return "STALKING / THREAT", True, f"rule:{phrase}"
    for phrase in HARASSMENT_PHRASES:
        if re.search(rf"\b{re.escape(phrase)}\b", lower):
            return "HARASSMENT", True, f"rule:{phrase}"
    for phrase in BOUNDARY_ESCALATION_PHRASES:
        if re.search(rf"\b{re.escape(phrase)}\b", lower):
            return "BOUNDARY / ESCALATION", True, f"rule:{phrase}"
    return "NEUTRAL", False, "neutral"


def _heuristic_speaker_turns(segments: list[dict[str, Any]]) -> None:
    current_speaker = "Speaker A"
    for i, seg in enumerate(segments):
        lower = seg["text"].lower()
        is_boundary = seg["label"] == "BOUNDARY / ESCALATION"
        is_aggressive = seg["label"] in ("STALKING / THREAT", "HARASSMENT")

        if i > 0:
            prev_text = segments[i - 1]["text"].strip()
            prev_label = segments[i - 1]["label"]
            if prev_text.endswith("?"):
                current_speaker = "Speaker B" if current_speaker == "Speaker A" else "Speaker A"
            elif is_boundary and prev_label != "BOUNDARY / ESCALATION":
                current_speaker = "Victim"
            elif is_aggressive and prev_label == "BOUNDARY / ESCALATION":
                current_speaker = "Caller"
        elif is_boundary:
            current_speaker = "Victim"

        seg["speaker"] = current_speaker


def _suggest_incident_tag(segments: list[dict[str, Any]], is_audio: bool, fallback: str = "Harassment") -> str:
    labels = {s["label"] for s in segments}
    if "STALKING / THREAT" in labels:
        return "Coercive Call" if is_audio else "Threatening Note"
    if "HARASSMENT" in labels:
        return "Coercive Call" if is_audio else "Harassment"
    if "BOUNDARY / ESCALATION" in labels:
        return "Harassment"
    return fallback


def split_and_classify_lines(text: str, is_audio: bool = False, fallback_tag: str = "Harassment") -> dict[str, Any]:
    raw_lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    lines: list[str] = []
    for ln in raw_lines:
        parts = [p.strip() for p in re.split(r"(?<=[.!?।])\s+", ln) if p.strip()]
        lines.extend(parts if parts else [ln])

    if not lines:
        return {
            "segments": [],
            "flagged_proof": [],
            "safe_text": [],
            "noise_count": 0,
            "suggested_incident_tag": fallback_tag,
        }

    segments: list[dict[str, Any]] = []
    for ln in lines:
        noise = is_ocr_noise(ln)
        if noise:
            segments.append({
                "text": ln,
                "label": "NOISE",
                "is_proof": False,
                "is_noise": True,
                "status": "noise",
                "reason": "ocr-noise",
                "speaker": "Speaker A" if is_audio else None,
                "note": "",
            })
        else:
            label, is_proof, reason = _rule_classify_line(ln)
            segments.append({
                "text": ln,
                "label": label,
                "is_proof": is_proof,
                "is_noise": False,
                "status": "proof" if is_proof else "context",
                "reason": reason,
                "speaker": "Speaker A" if is_audio else None,
                "note": "",
            })

    if is_audio:
        _heuristic_speaker_turns(segments)

    # Stage 2: Optional Sarvam 105B structured classification & turn-splitting on non-noise lines
    non_noise_indices = [i for i, s in enumerate(segments) if not s["is_noise"]]
    if non_noise_indices:
        try:
            speaker_instr = (
                " Also assign each line a 'speaker' (e.g. 'Speaker A', 'Speaker B', 'Victim', 'Caller')."
                if is_audio else ""
            )
            prompt = (
                "Classify each numbered line with 'label' in "
                "['STALKING / THREAT', 'HARASSMENT', 'BOUNDARY / ESCALATION', 'NEUTRAL']."
                + speaker_instr
                + " Return JSON object {\"items\": [{\"index\": 0, \"label\": \"...\", \"speaker\": \"...\"}]}.\n\n"
                + "\n".join(f"{i}: {segments[i]['text']}" for i in non_noise_indices)
            )
            chat_res = client.chat.completions(
                model="sarvam-105b",
                messages=[{"role": "user", "content": prompt}],
                temperature=0.0,
                max_tokens=512,
                response_format={"type": "json_object"},
            )
            content = chat_res.choices[0].message.content or "{}"
            parsed = json.loads(content)
            valid_labels = {"STALKING / THREAT", "HARASSMENT", "BOUNDARY / ESCALATION", "NEUTRAL"}
            for item in parsed.get("items", []):
                idx = item.get("index")
                lbl = item.get("label")
                if isinstance(idx, int) and 0 <= idx < len(segments) and not segments[idx]["is_noise"] and lbl in valid_labels:
                    if segments[idx]["label"] == "NEUTRAL" or lbl != "NEUTRAL":
                        segments[idx]["label"] = lbl
                        segments[idx]["is_proof"] = lbl != "NEUTRAL"
                        segments[idx]["status"] = "proof" if lbl != "NEUTRAL" else "context"
                        if lbl != "NEUTRAL" and segments[idx]["reason"] == "neutral":
                            segments[idx]["reason"] = "sarvam-105b"
                    if is_audio and isinstance(item.get("speaker"), str) and item["speaker"].strip():
                        segments[idx]["speaker"] = item["speaker"].strip()
        except Exception:
            pass

    flagged_proof = [s["text"] for s in segments if s["is_proof"] and not s["is_noise"]]
    safe_text = [s["text"] for s in segments if not s["is_proof"] and not s["is_noise"]]
    noise_count = sum(1 for s in segments if s["is_noise"])
    suggested_tag = _suggest_incident_tag(segments, is_audio=is_audio, fallback=fallback_tag)

    return {
        "segments": segments,
        "flagged_proof": flagged_proof,
        "safe_text": safe_text,
        "noise_count": noise_count,
        "suggested_incident_tag": suggested_tag,
    }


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
    transcript = getattr(res, "transcript", "")
    classified = split_and_classify_lines(transcript, is_audio=True, fallback_tag="Coercive Call")

    return {
        "filename": filename,
        "sha256": sha256,
        "file_size_bytes": len(raw),
        "content_type": content_type,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "language_code": getattr(res, "language_code", None),
        "transcript": transcript,
        **classified,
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


class ReportRequest(BaseModel):
    entries: List[dict[str, Any]]
    target_language_code: str = "en-IN"
    redact_pii: bool = False
    case_id: str = "CASE-001"
    incident_type: str = "Stalking / Workplace"
    first_seen: str = ""
    last_seen: str = ""
    include_action_pack: bool = True


@app.post("/api/ingest-text")
async def ingest_text(req: TextIngestRequest):
    cleaned = req.text.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Text content cannot be empty.")

    raw_bytes = cleaned.encode("utf-8")
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    classified = split_and_classify_lines(cleaned)
    return {
        "filename": req.filename or "pasted_message.txt",
        "sha256": sha256,
        "file_size_bytes": len(raw_bytes),
        "content_type": "text/plain",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "language_code": "auto",
        "transcript": cleaned,
        "incident_tag": req.incident_tag,
        "source_type": "text",
        **classified,
    }


def _extract_doc_ai_text(results: Any) -> str:
    docs = getattr(results, "documents", None) or []
    parts: list[str] = []
    for doc in docs:
        pages = getattr(doc, "pages", None) or []
        if pages:
            for p in pages:
                blocks = getattr(p, "blocks", None) or []
                if blocks:
                    sorted_blocks = sorted(
                        blocks,
                        key=lambda b: getattr(b, "reading_order", 0) or 0,
                    )
                    for b in sorted_blocks:
                        txt = getattr(b, "text", None)
                        if isinstance(txt, str) and txt.strip():
                            parts.append(txt.strip())
                else:
                    for attr in ("markdown", "content", "text"):
                        val = getattr(p, attr, None)
                        if isinstance(val, str) and val.strip():
                            parts.append(val.strip())
                            break
        else:
            for attr in ("markdown", "content", "text"):
                val = getattr(doc, attr, None)
                if isinstance(val, str) and val.strip():
                    parts.append(val.strip())
                    break
    return "\n".join(parts).strip()


def _validate_image_magic(raw: bytes, filename: str, content_type: str) -> str:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    if content_type in ("image/png", "image/jpeg", "image/jpg", "image/webp"):
        return "image/jpeg" if content_type == "image/jpg" else content_type
    guessed = mimetypes.guess_type(filename)[0] or ""
    if guessed in ("image/png", "image/jpeg", "image/webp"):
        return guessed
    raise HTTPException(
        status_code=400,
        detail="Unsupported or invalid image file. Please upload a .png, .jpg, .jpeg, or .webp screenshot.",
    )


@app.post("/api/ingest-image")
async def ingest_image(
    file: UploadFile = File(...),
    incident_tag: str = Form("Harassment"),
):
    try:
        raw = await file.read()
        if not raw:
            return JSONResponse(status_code=400, content={"detail": "Uploaded image is empty."})

        sha256 = hashlib.sha256(raw).hexdigest()
        filename = file.filename or "screenshot.png"
        content_type = _validate_image_magic(raw, filename, (file.content_type or "").lower())

        try:
            job = client.doc_ai.parse(
                file=[(filename, io.BytesIO(raw), content_type)],
                output_format="json",
            )
            job_id = job.job_id
            for _ in range(30):
                status_res = client.doc_ai.get_status(job_id)
                state = (getattr(status_res, "status", "") or "").lower()
                if state in ("completed", "partially_completed", "succeeded", "done"):
                    break
                if state in ("failed", "rejected", "error"):
                    err_msg = getattr(status_res, "error", None) or f"Document AI job {state}."
                    raise RuntimeError(str(err_msg))
                await asyncio.sleep(0.75)
            else:
                raise RuntimeError("Screenshot OCR timed out while waiting for Document AI.")

            results = client.doc_ai.get_results(job_id, format="json")
            extracted_text = _extract_doc_ai_text(results)
            if not extracted_text:
                raise RuntimeError("Document AI completed but returned no text blocks.")
        except Exception as ocr_exc:
            status_code = getattr(ocr_exc, "status_code", None)
            body = getattr(ocr_exc, "body", None)
            ocr_status = f"http_{status_code}" if status_code else type(ocr_exc).__name__
            ocr_detail = f"{type(ocr_exc).__name__}"
            if status_code:
                ocr_detail += f" (HTTP {status_code})"
            ocr_detail += f": {body if body is not None else ocr_exc}"
            return JSONResponse(
                status_code=422,
                content={
                    "detail": f"Screenshot OCR failed — {ocr_detail}",
                    "ocr_status": ocr_status,
                    "ocr_error": ocr_detail,
                    "manual_text_required": True,
                    "sha256": sha256,
                    "file_size_bytes": len(raw),
                    "content_type": content_type,
                    "filename": filename,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                },
            )

        classified = split_and_classify_lines(extracted_text, is_audio=False, fallback_tag=incident_tag)
        return {
            "filename": filename,
            "sha256": sha256,
            "file_size_bytes": len(raw),
            "content_type": content_type,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "language_code": "auto",
            "transcript": extracted_text,
            "incident_tag": classified.get("suggested_incident_tag", incident_tag),
            "source_type": "image",
            "ocr_status": "completed",
            "ocr_error": None,
            "manual_text_required": False,
            **classified,
        }
    except HTTPException as http_exc:
        return JSONResponse(status_code=http_exc.status_code, content={"detail": http_exc.detail})
    except Exception as exc:
        return JSONResponse(
            status_code=502,
            content={"detail": f"{type(exc).__name__}: {exc}"},
        )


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


@app.post("/api/report")
async def generate_report(req: ReportRequest):
    if not req.entries:
        raise HTTPException(status_code=400, detail="No evidence entries to export.")

    generated_at = datetime.now(timezone.utc).isoformat()
    maybe_redact = redact_pii_text if req.redact_pii else (lambda v: v)
    timestamps = sorted([e.get("created_at", "") for e in req.entries if e.get("created_at")])
    first_seen = req.first_seen or (timestamps[0] if timestamps else generated_at)
    last_seen = req.last_seen or (timestamps[-1] if timestamps else generated_at)

    lines = [
        "# Aavaran Incident Case Dossier & Action Pack",
        f"- Case ID: `{req.case_id}`",
        f"- Incident Type: {req.incident_type}",
        f"- First Seen: {first_seen}",
        f"- Last Seen: {last_seen}",
        f"- Generated At: {generated_at}",
        f"- PII Redaction (Safe Share): {'Enabled' if req.redact_pii else 'Disabled (Custody Copy)'}",
        f"- Total Evidence Items: {len(req.entries)}",
        "",
        "> Disclaimer: Aavaran is an evidence-organization and drafting aid, not legal or law-enforcement advice.",
        "",
        "---",
        "",
        "## 1. Cyber-Cell / Platform Complaint Summary (Chronological Facts)",
    ]

    ordered_entries = sorted(req.entries, key=lambda e: e.get("created_at", ""))
    for idx, entry in enumerate(ordered_entries, start=1):
        tag = entry.get("incident_tag", "Harassment")
        src_type = entry.get("source_type", "audio")
        filename = entry.get("filename", "unknown")
        created_at = entry.get("created_at", "")
        sha256 = entry.get("sha256", "")
        transcript = maybe_redact(entry.get("transcript", ""))
        translated = maybe_redact(entry.get("translated_text") or "")

        segments = entry.get("segments") or []
        flagged = []
        safe = []
        for s in segments:
            if s.get("is_noise") or s.get("status") == "noise":
                continue
            txt = maybe_redact(s.get("text", ""))
            if not txt:
                continue
            note = maybe_redact(s.get("note", "") or "")
            note_suffix = f" [Reviewer Note: {note}]" if note else ""
            spk = f" ({s['speaker']})" if s.get("speaker") else ""
            if s.get("is_proof") or s.get("status") == "proof":
                flagged.append(f"[{s.get('label', 'PROOF')}]{spk} \"{txt}\"{note_suffix}")
            else:
                safe.append(f"{spk.strip() + ' ' if spk else ''}{txt}{note_suffix}")

        lines.extend([
            f"### Item {idx}: {tag} ({src_type}) — {filename}",
            f"- Manifest ID: `{entry.get('manifest_id', f'EV-{idx:03d}')}`",
            f"- Logged At: {created_at}",
            f"- SHA-256 Custody Hash: `{sha256}`",
            "",
            "#### Exact Flagged Quotes",
        ])
        if flagged:
            lines.extend(f"- {item}" for item in flagged)
        else:
            lines.append("- None marked")

        lines.extend(["", "#### Supporting Context"])
        if safe:
            lines.extend(f"- {item}" for item in safe)
        else:
            lines.append("- None")

        lines.extend(["", "#### Transcript / Extracted Content", transcript or "(Empty)"])
        if translated:
            lines.extend(["", f"#### Translation ({entry.get('translated_language', req.target_language_code)})", translated])
        lines.append("")

    if req.include_action_pack:
        lines.extend([
            "---",
            "",
            "## 2. Optional Calm Boundary / Cease-Contact Draft (Separate from Evidence)",
            "*(Use only if safe to send; do not engage if escalation or physical danger is present.)*",
            "",
            "> \"I am documenting all unwanted calls, messages, and visits. Do not contact me further by phone, messaging apps, social media, or in person. Any continued contact will be logged for formal reporting.\"",
            "",
            "## 3. Evidence Preservation Reminder",
            "- Do not delete original chats, DMs, voicemails, or call logs before exporting backups.",
            "- Record platform URLs, profile handles, phone numbers, and exact dates/times alongside each item.",
            "- Keep original media files untouched so their SHA-256 custody hashes remain verifiable.",
            "",
        ])

    report_md = "\n".join(lines)

    target_lang = req.target_language_code or "en-IN"
    translation_fallback = False
    warning = None

    if target_lang != "en-IN":
        # Translate in <=1800-char chunks so full dossier (headers, hashes, speaker turns) is preserved
        chunks: list[str] = []
        buf: list[str] = []
        buf_len = 0
        for ln in lines:
            if buf_len + len(ln) + 1 > 1800 and buf:
                chunks.append("\n".join(buf))
                buf = [ln]
                buf_len = len(ln)
            else:
                buf.append(ln)
                buf_len += len(ln) + 1
        if buf:
            chunks.append("\n".join(buf))

        translated_chunks: list[str] = []
        try:
            for chunk in chunks:
                res = client.text.translate(
                    input=chunk,
                    source_language_code="en-IN",
                    target_language_code=target_lang,
                    model="mayura:v1",
                )
                translated_chunks.append(getattr(res, "translated_text", "") or chunk)
            report_md = "\n".join(translated_chunks)
        except Exception as exc:
            translation_fallback = True
            warning = f"Could not translate full dossier to {target_lang} ({exc}); exported in English."

    return {
        "report_markdown": report_md,
        "language_code": "en-IN" if translation_fallback else target_lang,
        "generated_at": generated_at,
        "translation_fallback": translation_fallback,
        "warning": warning,
    }