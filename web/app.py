"""Web dashboard: upload a pcap and browse the HTTP traffic.

Run:  uvicorn web.app:app --reload      then open http://127.0.0.1:8000
"""
import io
import os
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from analyzer import PcapError, analyze

ROOT = Path(__file__).resolve().parent.parent
STATIC = Path(__file__).resolve().parent / "static"
SAMPLE = ROOT / "samples" / "sample.pcap"
MAX_UPLOAD = int(os.environ.get("MAX_UPLOAD_MB", "200")) * 1024 * 1024
MAX_BODY = 65536

app = FastAPI(title="PCAP HTTP Analyzer")
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.post("/api/analyze")
async def analyze_upload(file: UploadFile = File(...)):
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, f"File larger than {MAX_UPLOAD // 1024 // 1024} MB")
    if not data:
        raise HTTPException(400, "Empty file")
    try:
        result = analyze(io.BytesIO(data), name=file.filename)
    except PcapError as e:
        raise HTTPException(400, str(e))
    return result.to_dict(MAX_BODY)


@app.get("/api/sample")
def analyze_sample():
    if not SAMPLE.exists():
        raise HTTPException(404, "samples/sample.pcap not found")
    return analyze(SAMPLE).to_dict(MAX_BODY)
