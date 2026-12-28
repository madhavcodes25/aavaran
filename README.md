# Aavaran

**Privacy-first voice, message, and screenshot evidence-triage workbench for women facing online harassment, stalking, or coercive calls.**

> **Disclaimer:** Aavaran is an evidence-organization and drafting aid only, not legal or police advice. All evidence items stay in browser memory for the active session and are never persisted to a database.

---

## Why Aavaran?
When someone faces online harassment, coercive voice notes, or stalking, evidence is scattered across WhatsApp screenshots, call recordings, and DMs. Aavaran helps organize those fragments into a tamper-evident custody log with SHA-256 hashes, speaker turns, PII redaction, and localized escalation drafts—without storing data on a server.

## Sarvam AI Models Integrated
- **Sarvam Speech-to-Text (`saaras:v4`)**: Transcribes `.wav`, `.webm`, `.mp3`, and `.m4a` voice notes/calls with automatic language detection (`/api/ingest-audio`).
- **Sarvam Document AI (`doc_ai.parse` / `sarvam-vision-v1`)**: Extracts text blocks from `.png`, `.jpg`, `.jpeg`, and `.webp` chat screenshots (`/api/ingest-image`).
- **Sarvam Translate (`mayura:v1`)**: Translates evidence cards and full escalation reports into `en-IN`, `hi-IN`, `mr-IN`, `ta-IN`, `bn-IN`, and `gu-IN` (`/api/translate`, `/api/report`).
- **Sarvam Bulbul TTS (`bulbul:v3`)**: Generates spoken audio recaps of evidence items in the selected target language (`/api/briefing-audio`).
- **Sarvam 105B (`sarvam-105b`, optional)**: Refines line-level threat/harassment classification and speaker turns with automatic fallback to deterministic rules.

---

## Architecture & Chain-of-Custody Notes
- **Stateless Backend (`backend/app.py`)**: FastAPI processes each uploaded file or pasted text in memory, computes its raw **SHA-256** hash before any transformation, and returns structured segments (`STALKING / THREAT`, `HARASSMENT`, `BOUNDARY / ESCALATION`, `NEUTRAL`, and `NOISE`).
- **Frontend Workbench (`frontend/index.html`)**:
  - **Two-Column Editorial Inspector**: Left pane shows the evidence preview, flagged-line highlights, copy variants (`Original`, `Preview`, `Redacted working copy`), and `Create redacted working copy`; right pane displays the **Integrity and authenticity signals** ledger (SHA-256 file identity, MIME & byte size, capture timestamp, provenance/C2PA status, and editing software status).
  - **Two-Tier Export**:
    - **Custody Backup (`Export Custody JSON`)**: Unredacted hashes, timestamps, and curated lines for personal backup.
    - **Safe Share (`Report & Action Pack` / `Print / Save PDF` / `Download HTML Report`)**: PII-masked (phones, UPI IDs, emails, `@handles` redacted) in the selected Target Language for trusted friends, counselors, or cyber-cell preparation.
  - **Discreet Safety**: Pinned `Quick Exit` (`https://www.google.com`, also bound to `Esc` outside inputs) and 1-click `Wipe Local Session`.

---

## Local Setup

```bash
# 1. Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
pip install fastapi uvicorn python-multipart sarvamai pydantic

# 3. Set your Sarvam API key and start the FastAPI backend
export SARVAM_API_KEY="your_sarvam_api_key"
uvicorn backend.app:app --reload --port 8000

# 4. In a second terminal, serve the static frontend
python3 -m http.server 3000 --directory frontend
```

Open **http://localhost:3000/** in your browser (or click **Load Redacted Demo Case** to test the UI immediately).

---

## Deployment (Render Backend + Vercel Frontend)

### 1. Deploy Backend on Render
- Connect your GitHub repo (`madhavcodes25/aavaran`) to Render using `render.yaml` (or create a Web Service manually):
  - **Start Command:** `uvicorn backend.app:app --host 0.0.0.0 --port $PORT`
  - **Health Check Path:** `/api/health`
  - **Environment Variables:**
    - `SARVAM_API_KEY`: Your Sarvam AI subscription key
    - `CORS_ORIGINS`: Comma-separated list of allowed frontend URLs (e.g., `https://your-app.vercel.app,http://localhost:3000`)

### 2. Deploy Frontend on Vercel
- Import the repo in Vercel (uses `vercel.json` to serve `frontend/index.html` and `frontend/config.js`).
- Update `frontend/config.js` with your deployed Render backend URL:
  ```js
  window.AAVARAN_API_BASE = "https://your-render-service.onrender.com";
  ```

---

## Privacy & Limitations
- **In-Memory Only**: Refreshing or clicking **Wipe Local Session** clears all browser state.
- **Metadata**: Browser uploads strip some native OS/EXIF markers; Aavaran reports `NOT PRESENT` honestly when capture timestamps, C2PA markers, or editing software metadata are absent.
- **Not Legal Advice**: All summaries, boundary drafts, and escalation packs are organizational aids only.
