# Ghost — Frontend

React + Vite + TypeScript + Tailwind dashboard for Ghost, the AI pentester
agent (Homingo Hack Days, Agents track, team agent404).

## What it is

Two views, one page:

1. **Scan screen** — enter a target (prefilled with the local Juice Shop,
   `http://localhost:3000`), tick the ownership confirmation, start a scan,
   and watch the pipeline steps light up in order: Nmap, Nuclei, ZAP,
   triage, fix drafts. Done state shows "Scan complete" plus severity
   counts. Failed state shows the failure in plain words — no silent
   failure, no infinite spinner.
2. **Findings dashboard** — findings sorted by severity (critical first).
   Click a finding for the detail view: plain-language explanation, quoted
   evidence, fix draft, verify step, scanner source, raw reference.
   Findings with weak evidence sit in a separate, clearly-marked
   **"Needs verification"** section — never presented as fixed. An
   **Export report (.md)** button downloads the Markdown report.

## Setup

```bash
npm install
```

## Run (dev)

```bash
npm run dev
```

Opens on http://localhost:5173. The Vite dev server proxies `/api` to the
backend at http://localhost:8000, so the frontend can use relative paths.

## Build

```bash
npm run build
```

## How to test against the backend

Prerequisites (backend lane, `~/workspace/work/ghost/backend/`):

- FastAPI backend running on http://localhost:8000
- OWASP Juice Shop running locally on http://localhost:3000
- Ollama with Qwen 7B running (for triage + fix drafts)

Then:

1. `npm run dev`, open http://localhost:5173.
2. Target is prefilled with `http://localhost:3000`. Tick
   "I own this target or have permission to test it." and press
   **Start scan**. Steps light up in order; ZAP shows as **skipped** if
   it was not built on the backend — never faked as done.
3. When the scan completes, severity counts appear. Click **View
   findings** to open the dashboard, open a finding for its evidence and
   fix draft, and click **Export report (.md)** to download the Markdown
   report.

Guardrail checks (from the Day 6 pass/fail list):

- `https://google.com` with the box ticked: the backend refuses with a
  visible "not on the allowlist" message, nothing runs.
- Juice Shop target with the box unticked: **Start scan** stays disabled.
- Stop Ollama and start a scan: the screen shows the LLM failure in
  plain words instead of spinning forever.

## API contract (frontend <-> backend)

Defined in `src/api.ts`. The frontend only ever calls:

- `POST /api/scans` `{ target, confirmed_ownership }`
  → `{ scan_id, status }`; 403 with `{ error }` on allowlist/ownership refusal.
- `GET /api/scans/{scan_id}`
  → `{ status, steps: [{ name, state, skipped }], findings_count,
  severity_counts, error? }`. Polled every 2 seconds while running.
- `GET /api/scans/{scan_id}/findings`
  → findings in the shared schema.
- `GET /api/scans/{scan_id}/report`
  → Markdown report text, downloaded as `ghost-report-<scan_id>.md`.

Shared finding schema (Day 2 + Day 4 triage + Day 5 fix drafts):

```
title, severity (critical|high|medium|low|info), target, evidence,
scanner, raw_reference, explanation, verify_or_fix ("verify"|"fix"),
fix_draft, verify_step, risk_if_unfixed
```

`src/api.ts` normalises a few harmless key aliases
(`scanner_source`/`source`, `fix`/`fixDraft`, `verifyStep`) so a backend
that names a field slightly differently does not break the UI. It never
invents data: a missing field stays empty.

## Guardrails visible in the UI

- Allowlist only: localhost targets and domains he owns. Refusal message
  shown before any scan starts.
- Ownership confirmation: checkbox + disabled Start button.
- Non-destructive only: nothing in the UI offers an exploit, brute-force
  or DoS option.
- Timeout: if the backend kills a run, the screen shows "scan timed out"
  instead of hanging.
- A failed scan never renders as "0 findings, all clear".

## Demo notes

- Plain, projector-readable layout. No animation library — the steps
  lighting up is the motion.
- Scan only local Juice Shop / domains he owns. Never submit anything
  from this frontend.
