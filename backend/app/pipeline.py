"""Ghost scan pipeline: intake -> scan -> normalize -> triage -> fix -> report.

Step order and states follow the API contract:
    steps: [{name: nmap|nuclei|zap|triage|fix_drafts,
             state: queued|running|done|failed, skipped: bool}]

Guardrails enforced here (in code, not just in the pitch):
- Allowlist only: localhost targets plus domains in config.OWNED_DOMAINS.
  Anything else is refused with 403 before any scanner runs.
- Ownership confirmation is checked server-side, not trusted from the UI.
- ZAP is cut-list aware: skipped when Docker/ZAP is unavailable, never
  faked as done, and a skipped ZAP never fails the scan.
- A missing or failing tool fails the scan with a plain-language error.
  A failed scan is never rendered as "0 findings, all clear".
"""
from __future__ import annotations

import ipaddress
import uuid
from urllib.parse import urlparse

from . import config, report as report_mod, store
from .llm import LLMError, get_provider
from .scanners import (
    Finding, ScannerError, deduplicate, run_nmap, run_nuclei, run_zap,
)
from .triage import draft_fixes, triage_findings

STEP_NAMES = ("nmap", "nuclei", "zap", "triage", "fix_drafts")


def is_allowlisted(target: str) -> bool:
    """True only for localhost targets or domains Karthik owns."""
    parsed = urlparse(target if "://" in target else f"//{target}")
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if host in ("localhost", "ip6-localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback
    except ValueError:
        pass
    if host in config.OWNED_DOMAINS:
        return True
    # Subdomains of owned domains are allowed too.
    return any(
        host.endswith("." + domain) for domain in config.OWNED_DOMAINS
    )


def new_scan_record(target: str) -> dict:
    now = report_mod.now_iso()
    return {
        "scan_id": uuid.uuid4().hex[:12],
        "target": target,
        "status": "running",
        "started_at": now,
        "updated_at": now,
        "error": "",
        "llm_used": (
            f"local Ollama {config.OLLAMA_MODEL}"
            if config.LLM_PROVIDER == "ollama"
            else f"cloud ({config.CLOUD_MODEL or 'free tier'})"
        ),
        "tools_run": [],
        "steps": [
            {"name": name, "state": "queued", "skipped": False}
            for name in STEP_NAMES
        ],
        "findings": [],
        "triaged": [],
        "fixes": {},
        "severity_counts": {},
        "report_path": "",
    }


def _set_step(scan: dict, name: str, state: str, skipped: bool = False) -> None:
    for step in scan["steps"]:
        if step["name"] == name:
            step["state"] = state
            step["skipped"] = skipped
    scan["updated_at"] = report_mod.now_iso()
    store.save_scan(scan)


def _fail(scan: dict, error: str) -> dict:
    scan["status"] = "failed"
    scan["error"] = error
    scan["updated_at"] = report_mod.now_iso()
    store.audit(scan["scan_id"], f"SCAN FAILED: {error}")
    store.save_scan(scan)
    failure_md = report_mod.build_failure_report(scan, error)
    store.save_text(scan["scan_id"], "report.md", failure_md)
    scan["report_path"] = "report.md"
    store.save_scan(scan)
    return scan


def run_pipeline(scan: dict) -> dict:
    """Run the full pipeline synchronously (called from a background task)."""
    scan_id = scan["scan_id"]
    target = scan["target"]
    store.audit(scan_id, f"SCAN START target={target} "
                          f"llm={scan['llm_used']}")
    findings: list[Finding] = []

    # --- Nmap ---------------------------------------------------------------
    _set_step(scan, "nmap", "running")
    try:
        result = run_nmap(target)
        findings.extend(result.findings)
        scan["tools_run"].append("nmap")
        store.audit(scan_id, f"nmap done: {len(result.findings)} findings")
        _set_step(scan, "nmap", "done")
    except ScannerError as exc:
        _set_step(scan, "nmap", "failed")
        return _fail(scan, str(exc))

    # --- Nuclei -------------------------------------------------------------
    _set_step(scan, "nuclei", "running")
    try:
        result = run_nuclei(target)
        findings.extend(result.findings)
        scan["tools_run"].append("nuclei")
        store.audit(scan_id, f"nuclei done: {len(result.findings)} findings")
        _set_step(scan, "nuclei", "done")
    except ScannerError as exc:
        _set_step(scan, "nuclei", "failed")
        return _fail(scan, str(exc))

    # --- ZAP (cut-list aware: skipped, never faked) -------------------------
    _set_step(scan, "zap", "running")
    try:
        result = run_zap(target)
        if result.skipped:
            scan["tools_run"].append("zap (skipped)")
            store.audit(scan_id, f"zap skipped: {result.error}")
            _set_step(scan, "zap", "skipped", skipped=True)
        else:
            findings.extend(result.findings)
            scan["tools_run"].append("zap")
            store.audit(scan_id, f"zap done: {len(result.findings)} findings")
            _set_step(scan, "zap", "done")
    except ScannerError as exc:
        # A ZAP failure is a skip, not a scan failure: ZAP is cuttable.
        store.audit(scan_id, f"zap skipped after error: {exc}")
        _set_step(scan, "zap", "skipped", skipped=True)

    # --- Normalize ----------------------------------------------------------
    findings = deduplicate(findings)
    scan["findings"] = [f.to_dict() for f in findings]
    store.audit(scan_id, f"normalized: {len(findings)} unique findings")
    store.save_scan(scan)

    # --- Triage (Day 4, one batch) ------------------------------------------
    _set_step(scan, "triage", "running")
    provider = get_provider()
    try:
        triaged, raw = triage_findings(findings, provider)
    except LLMError as exc:
        _set_step(scan, "triage", "failed")
        return _fail(scan, str(exc))
    store.save_text(scan_id, "llm_triage_raw.txt", raw)
    scan["triaged"] = triaged
    counts = {s: 0 for s in report_mod.SEVERITY_ORDER}
    for t in triaged:
        counts[t["final_severity"]] = counts.get(t["final_severity"], 0) + 1
    scan["severity_counts"] = counts
    store.audit(scan_id, f"triage done: {len(triaged)} ranked findings")
    _set_step(scan, "triage", "done")
    store.save_scan(scan)

    # --- Fix drafts (Day 5, ranked findings only) ---------------------------
    _set_step(scan, "fix_drafts", "running")
    try:
        fixes, raw_fixes = draft_fixes(triaged, provider)
    except LLMError as exc:
        _set_step(scan, "fix_drafts", "failed")
        return _fail(scan, str(exc))
    if raw_fixes:
        store.save_text(scan_id, "llm_fixes_raw.txt", raw_fixes)
    scan["fixes"] = fixes
    store.audit(scan_id, f"fix drafts done: {len(fixes)} fixes")
    _set_step(scan, "fix_drafts", "done")

    # --- Report (Day 8) -----------------------------------------------------
    md = report_mod.build_report(scan, triaged, fixes)
    store.save_text(scan_id, "report.md", md)
    scan["report_path"] = "report.md"
    scan["status"] = "done"
    scan["updated_at"] = report_mod.now_iso()
    store.audit(scan_id,
                f"SCAN DONE: {len(triaged)} findings, report written")
    store.save_scan(scan)
    return scan
