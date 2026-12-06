# Ghost — AI pentester agent

**Homingo Hack Days, Agents track. Team agent404 (Karthik, captain + Yashwanth Gadagani).**

Small site owners run no security checks at all, because a real pentest is out of reach. Ghost is the first check, automated and explained. Give it a website you own, it runs real security scanners, a local language model ranks what actually matters and drafts the fixes, and it hands you a report you can act on.

Zero training. No paid APIs for the demo. The scanners find the holes, the LLM only reads scanner output.

## How it works

One pipeline, one step at a time:

```
intake → Nmap → Nuclei → ZAP → normalize → LLM triage → fix drafts → Markdown report
```

1. **Intake.** Enter a target, confirm you own it or have permission to test it. Anything not on the allowlist is refused before anything runs.
2. **Scan.** Nmap maps open ports and services. Nuclei runs safe template checks for known vulnerabilities and misconfigurations. ZAP runs deeper web checks when Docker is available.
3. **Normalize.** Every scanner's output becomes one shared finding format: title, severity, target, evidence, scanner source, raw reference.
4. **Triage.** The local LLM (Ollama Qwen 7B) deduplicates findings, re-ranks them by real risk, and explains each one in plain language. Weak-evidence findings go to a "needs verification" list, never ranked, never given an invented fix.
5. **Fix drafts.** One concrete fix per ranked finding, with a verify step you can run against the target.
6. **Report.** One Markdown report per scan: summary, findings by severity, evidence plus fix drafts, scope and safety footer.

## Stack

| Layer | Choice |
| --- | --- |
| Backend | Python + FastAPI (`backend/`) |
| Frontend | React + Vite + TypeScript + Tailwind (`frontend/`) |
| Port scan | Nmap |
| Vuln scan | Nuclei (safe templates only) |
| Web scan | OWASP ZAP via Docker (skipped cleanly when unavailable, never faked) |
| Demo LLM | Ollama, Qwen 7B, local |
| Production LLM | Gemini / Groq free tier, one config swap (`GHOST_LLM_PROVIDER`) |
| Demo target | OWASP Juice Shop, local only |
| Storage | SQLite + JSON per scan |

The LLM layer is one interface, `LLMProvider`, with an Ollama implementation and a cloud stub behind a config setting. Every triage and fix prompt goes through it. Switching providers is a config change, not a rewrite.

## Safety guardrails (in the code, not just the pitch)

- **Allowlist only.** Localhost targets plus domains you own (`GHOST_OWNED_DOMAINS`). Everything else is refused with a 403.
- **Ownership confirmation.** Every scan requires an explicit confirmation, checked server-side, not just in the UI.
- **Non-destructive checks only.** Nuclei safe templates, ZAP safe mode. No exploits, no brute force, no denial of service.
- **Rate cap and hard timeouts.** A scan cannot hammer a target or hang the demo.
- **Audit log per scan.** Target, time, tools run, findings. Every report traces back to a scan you authorized.
- **A failed scan is never a clean bill of health.** If a scan fails, the report says it failed and why, never "0 findings, all clear".

## Setup

### Prerequisites (all free)

| Tool | Install |
| --- | --- |
| Nmap | `sudo apt install nmap` |
| Nuclei | Download the Linux amd64 release from https://github.com/projectdiscovery/nuclei/releases, then `nuclei -update-templates` |
| Ollama + Qwen 7B | https://ollama.com — then `ollama pull qwen2.5:7b` and `ollama serve` |
| Juice Shop (demo target) | `docker run -d -p 3000:3000 bkimminich/juice-shop`, or the prebuilt `juice-shop-<version>_node24_linux_x64.tgz` from https://github.com/juice-shop/juice-shop/releases |
| Docker (for ZAP) | Optional. ZAP is skipped cleanly without it. |
| Node 20+ | For the frontend |

### Run it

```bash
# Terminal 1 — backend (http://localhost:8000)
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
./run.sh

# Terminal 2 — frontend (http://localhost:5173)
cd frontend
npm install
npm run dev
```

Open http://localhost:5173, target is prefilled with `http://localhost:3000` (Juice Shop). Tick "I own this target or have permission to test it.", press Start scan, watch the steps light up, open a finding for its evidence and fix, export the report.

## Verified end to end

Tested 28 Nov 2026 against local OWASP Juice Shop (`backend/test_scan.py`, exit 0):

- Guardrails verified: non-allowlisted target refused (403), missing ownership confirmation refused (403).
- Full scan finished **done**: Nmap done, Nuclei done, ZAP skipped (no Docker on the build machine), triage done, fix drafts done.
- **4 findings: MEDIUM 1, LOW 3** (Prometheus Metrics exposed, HTTP Missing Security Headers, Public Swagger API, open port 3000). Triage ranked them with explanations and quoted evidence. Needs-verification findings got a verify step, no fix claimed. Ranked findings got concrete fix drafts with verify steps.
- The Markdown report matches the dashboard counts and is served at `/api/scans/{scan_id}/report`.

## The demo (3 minutes)

1. **The problem, 20s.** Small site owners run no security checks because a real pentest is out of reach. Ghost is the first check.
2. **Start the scan, 30s.** Enter the local Juice Shop target, tick ownership, start. Show the guardrail once: a non-allowlisted target gets refused.
3. **Watch it work, 60s.** Steps light up in order: Nmap, Nuclei, ZAP. Findings land in the dashboard live.
4. **Triage, 40s.** Open the top finding: evidence first, then the plain-language explanation of why it matters.
5. **The fix, 30s.** Show the drafted fix. This is the step scanners alone do not give a site owner.
6. **Close, 20s.** Export the report. One line on production: same agent, cloud LLM by config, no rebuild.

Backup: if a live scan fails on stage, switch to a recorded scan and say so plainly. A cached real result is an honest fallback, a faked live result is not.

## Known limits

- **ZAP needs Docker.** On a machine without Docker the ZAP step is honestly marked skipped. Nmap + Nuclei already produce a real, demoable finding set.
- **7B inference is slow without a GPU.** On a CPU-only machine a full scan takes ~10 minutes (model load ~95s, triage ~5 min, fix drafts ~3 min). On the demo laptop (RTX 3050) it is much faster. Start the scan early or use a pre-recorded scan as the backup.
- **Scan only targets you own or have permission to test.** The demo target is local Juice Shop. No third-party sites, ever.

## Project layout

```
ghost/
  README.md            this file
  SUBMISSION.md        Homingo submission text (draft)
  backend/             FastAPI pipeline, scanners, LLM, reports
    app/               config, llm, prompts, scanners, triage, report, store, pipeline, main
    requirements.txt
    run.sh
    test_scan.py       full end-to-end test against Juice Shop
  frontend/            React + Vite + TypeScript dashboard
    src/api.ts         API layer (scans, findings, report)
    src/components/    ScanScreen, FindingsDashboard, Severity
```

## Team

- **Karthik** (captain) — backend pipeline + LLM layer
- **Yashwanth Gadagani** — frontend + demo testing
