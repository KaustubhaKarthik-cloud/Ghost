"""Ghost backend API (FastAPI).

Endpoints:
    POST /api/scans {target, confirmed_ownership}
        -> 202 {scan_id, status}
        -> 403 when the target is not on the allowlist or ownership was
           not confirmed. The 403 is enforced server-side.
    GET  /api/scans/{scan_id}
        -> {status: running|done|failed, steps, findings_count,
            severity_counts, error}
    GET  /api/scans/{scan_id}/findings
        -> findings in the shared schema plus triage fields
           (explanation, verify_or_fix, fix draft)
    GET  /api/scans/{scan_id}/report
        -> the Day 8 Markdown report (a failure report for failed scans,
           never "0 findings, all clear")

Scans run in the background; POST returns immediately and the client polls
GET /api/scans/{scan_id}.
"""
from __future__ import annotations

from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from . import config, report as report_mod, store
from .pipeline import is_allowlisted, new_scan_record, run_pipeline

app = FastAPI(title="Ghost — AI pentester agent", version="0.1.0")


class ScanRequest(BaseModel):
    target: str = Field(..., examples=["http://localhost:3000"])
    confirmed_ownership: bool = Field(
        ..., description="I own this target or have permission to test it")


class ScanCreated(BaseModel):
    scan_id: str
    status: str


def _public_status(scan: dict) -> dict:
    return {
        "scan_id": scan["scan_id"],
        "target": scan["target"],
        "status": scan["status"],
        "started_at": scan.get("started_at", ""),
        "steps": scan["steps"],
        "findings_count": len(scan.get("triaged") or scan.get("findings") or []),
        "severity_counts": scan.get("severity_counts", {}),
        "error": scan.get("error", ""),
        "llm_used": scan.get("llm_used", ""),
        "tools_run": scan.get("tools_run", []),
    }


@app.get("/")
def root() -> dict:
    return {"service": "ghost", "status": "ok",
            "docs": "/docs"}


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "llm_provider": config.LLM_PROVIDER,
            "ollama_model": config.OLLAMA_MODEL}


@app.post("/api/scans", status_code=202, response_model=ScanCreated)
def create_scan(req: ScanRequest, background: BackgroundTasks) -> ScanCreated:
    target = (req.target or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="target is required")
    if not req.confirmed_ownership:
        raise HTTPException(
            status_code=403,
            detail="Ownership confirmation is required: tick the box "
                   "confirming you own this target or have permission "
                   "to test it.",
        )
    if not is_allowlisted(target):
        raise HTTPException(
            status_code=403,
            detail=f"Target {target} is not on the allowlist. Ghost only "
                   "scans localhost targets and domains you own.",
        )
    scan = new_scan_record(target)
    store.save_scan(scan)
    store.audit(scan["scan_id"], f"SCAN CREATED target={target}")
    background.add_task(run_pipeline, scan)
    return ScanCreated(scan_id=scan["scan_id"], status="running")


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str) -> dict:
    scan = store.load_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return _public_status(scan)


@app.get("/api/scans/{scan_id}/findings")
def get_findings(scan_id: str) -> dict:
    scan = store.load_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    triaged = scan.get("triaged") or []
    fixes = scan.get("fixes") or {}
    out = []
    for t in triaged:
        item = dict(t)
        fix = fixes.get(t["title"].lower())
        if fix:
            item["fix"] = fix
        out.append(item)
    if not out:
        # Triage has not run yet (scan still running, or failed before
        # triage): show the raw normalised scanner findings instead.
        out = [
            {**f, "final_severity": f["severity"],
             "explanation": "", "verify_or_fix": "verify",
             "needs_verification": True, "fix": None}
            for f in scan.get("findings") or []
        ]
    return {"scan_id": scan_id, "status": scan["status"],
            "findings": out}


@app.get("/api/scans/{scan_id}/report", response_class=PlainTextResponse)
def get_report(scan_id: str) -> str:
    scan = store.load_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    if scan["status"] == "running":
        return ("# Ghost security report\n\n"
                "The scan is still running. The report will be ready "
                "when the scan finishes.\n")
    path = config.DATA_DIR / scan_id / "report.md"
    if path.exists():
        return path.read_text(encoding="utf-8")
    # Report file missing but scan is not running: render from stored data.
    return report_mod.render_report_text(
        scan, scan.get("triaged") or [], scan.get("fixes") or {})
