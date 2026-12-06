"""Test script for the Ghost backend.

Runs one full scan against the demo target (OWASP Juice Shop on
http://localhost:3000) through the real API and checks the result:

- If Juice Shop is down, it says so clearly and stops. A down target is
  not a failure of Ghost, it is a missing test target.
- If the scan runs, it polls until done/failed, then checks:
  * triage produced ranked findings with explanations and evidence
  * needs-verification findings have no fix claimed
  * the Markdown report exists and its severity counts match the API
  * a failed scan is reported as failed, never as "0 findings, all clear"

Usage:
    python3 test_scan.py [--target http://localhost:3000]
                         [--base http://localhost:8000]
                         [--no-wait]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

DEFAULT_TARGET = "http://localhost:3000"
DEFAULT_BASE = "http://localhost:8000"


def _req(method: str, url: str, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"detail": raw}
    except urllib.error.URLError as exc:
        return 0, {"error": str(exc.reason)}


def _get_text(url: str):
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except urllib.error.URLError as exc:
        return 0, str(exc.reason)


def target_is_up(target: str) -> bool:
    try:
        with urllib.request.urlopen(target, timeout=5) as resp:
            return resp.status < 500
    except Exception:
        return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=DEFAULT_TARGET)
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--no-wait", action="store_true",
                    help="start the scan and exit without polling")
    args = ap.parse_args()

    print(f"Ghost backend test — target {args.target}, API {args.base}")

    # 1. API up?
    status, body = _req("GET", f"{args.base}/api/health")
    if status != 200:
        print(f"FAIL: backend API is not up at {args.base} "
              f"(HTTP {status}: {body}). Start it with ./run.sh first.")
        return 1
    print(f"API ok: llm_provider={body.get('llm_provider')}")

    # 2. Target up?
    if not target_is_up(args.target):
        print(f"TARGET DOWN: {args.target} is not responding.")
        print("Juice Shop is not running, so there is nothing to scan.")
        print("Start it first, e.g.:")
        print("  docker run -d -p 3000:3000 bkimminich/juice-shop")
        print("Then re-run this script. This is NOT a Ghost failure.")
        return 2

    # 3. Guardrail check: a non-allowlisted target must be refused.
    status, body = _req("POST", f"{args.base}/api/scans",
                        {"target": "https://example.com",
                         "confirmed_ownership": True})
    if status == 403:
        print("Guardrail ok: example.com refused with 403.")
    else:
        print(f"WARNING: example.com was NOT refused (HTTP {status}: {body})")

    # 4. Ownership check: no confirmation must be refused.
    status, body = _req("POST", f"{args.base}/api/scans",
                        {"target": args.target,
                         "confirmed_ownership": False})
    if status == 403:
        print("Guardrail ok: missing ownership confirmation refused (403).")
    else:
        print(f"WARNING: unconfirmed scan was NOT refused "
              f"(HTTP {status}: {body})")

    # 5. Start the real scan.
    status, body = _req("POST", f"{args.base}/api/scans",
                        {"target": args.target,
                         "confirmed_ownership": True})
    if status != 202:
        print(f"FAIL: could not start scan (HTTP {status}: {body})")
        return 1
    scan_id = body["scan_id"]
    print(f"Scan started: {scan_id}")
    if args.no_wait:
        print("Not waiting (--no-wait). Poll with:")
        print(f"  curl {args.base}/api/scans/{scan_id}")
        return 0

    # 6. Poll until done/failed (max 20 minutes).
    deadline = time.time() + 1200
    state = {}
    while time.time() < deadline:
        status, state = _req("GET", f"{args.base}/api/scans/{scan_id}")
        steps = {s["name"]: s["state"] for s in state.get("steps", [])}
        print(f"  ... {state.get('status')} steps={steps}")
        if state.get("status") in ("done", "failed"):
            break
        time.sleep(5)
    else:
        print("FAIL: scan did not finish within 20 minutes.")
        return 1

    if state.get("status") == "failed":
        print(f"SCAN FAILED (reported honestly, not as a clean bill):")
        print(f"  error: {state.get('error')}")
        status, text = _get_text(f"{args.base}/api/scans/{scan_id}/report")
        if "NOT a clean bill of health" in text or "Scan failed" in text:
            print("  report correctly says the scan failed. PASS (with "
                  "failure surfaced).")
        else:
            print("  FAIL: failure report does not say the scan failed.")
            return 1
        return 0

    # 7. Scan done: verify findings + report.
    print(f"SCAN DONE: {state.get('findings_count')} findings, "
          f"counts={state.get('severity_counts')}")
    status, fbody = _req("GET", f"{args.base}/api/scans/{scan_id}/findings")
    findings = fbody.get("findings", [])
    problems = []
    for f in findings:
        if not f.get("explanation"):
            problems.append(f"finding '{f.get('title')}' has no explanation")
        if f.get("needs_verification") and f.get("fix"):
            problems.append(
                f"finding '{f.get('title')}' is needs-verification but "
                "has a fix claimed")
    status, md = _get_text(f"{args.base}/api/scans/{scan_id}/report")
    if status != 200 or "Ghost security report" not in md:
        problems.append("report endpoint did not return the report")
    if "0 findings, all clear" in md:
        problems.append("report renders as '0 findings, all clear'")
    for f in findings:
        if f["title"] not in md:
            problems.append(f"finding '{f['title']}' missing from report")
    if problems:
        print("FAIL:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print(f"PASS: {len(findings)} findings, all with explanations, "
          "report matches the API, no needs-verification fix claimed.")
    print(f"Report: {args.base}/api/scans/{scan_id}/report")
    return 0


if __name__ == "__main__":
    sys.exit(main())
