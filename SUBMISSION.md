# Ghost — Homingo Hack Days submission (DRAFT — file Dec 4–6)

## Event

Homingo Hack Days, Agents track. Team agent404. Pass ID HK26-ZC8JEQ.

## Problem statement

**A2 — "The full-stack AI firm"** (framing: Ghost is the pentest firm, run by an agent).
*Framing choice still open: A2 or bring-your-own within the Agents track. The code is the same either way; this draft uses A2.*

## Project name

Ghost

## One-line pitch

Give it a website you own, it scans it with real security tools, ranks what actually matters, and drafts the fixes.

## What it does

Small site owners run no security checks at all, because a real pentest is out of reach. Ghost is the first check, automated and explained.

You enter a target you own, confirm you own it, and Ghost runs Nmap and Nuclei (plus ZAP when Docker is available), normalizes everything into one finding format, and a local language model triages the findings: deduplicates them, re-ranks them by real risk, explains each one in plain language, and drafts a concrete fix with a verify step. It exports a Markdown report the owner can keep.

## What makes it an agent, not a script

The pipeline makes decisions at every step: the allowlist and ownership check decide whether a scan is even allowed to start; the triage layer decides which findings matter and which need verification instead of a fix; the fix layer decides whether the evidence supports a concrete fix or only a verify step. The LLM is the judgment layer, the scanners are the senses. No step runs on a fixed script of findings.

## Zero training

Ghost does not train a model and needs no paid APIs for the demo. The scanners already know how to find holes. The LLM only reads scanner output and ranks it. That is inference, not training. The demo runs Ollama Qwen 7B locally, free and offline. Production swaps to a free cloud API (Gemini / Groq) with one config change, no code rewrite.

## Tech stack

- Backend: Python + FastAPI
- Frontend: React + Vite + TypeScript + Tailwind
- Scanners: Nmap, Nuclei (safe templates only), OWASP ZAP (Docker, skipped cleanly when unavailable)
- LLM: Ollama Qwen 7B local (demo); Gemini / Groq free tier by config (production)
- Storage: SQLite + JSON per scan
- Demo target: OWASP Juice Shop, local only

## Safety

Allowlist only (localhost + domains we own). Ownership confirmation required on every scan, checked server-side. Non-destructive checks only: no exploits, no brute force, no denial of service. Rate cap and hard timeouts on every scan. Audit log per scan. A failed scan is reported as failed, never as "0 findings, all clear".

## Verified working

Tested end to end against local OWASP Juice Shop, 28 Nov 2026. Guardrails verified (non-allowlisted target refused, missing ownership refused). Full scan finished: Nmap done, Nuclei done, triage done, fix drafts done. 4 findings (1 medium, 3 low) with explanations, evidence, fix drafts and verify steps. Report matches the dashboard counts.

## Demo

3-minute live scan of local Juice Shop: start the scan, watch the steps light up, open the top finding, show the fix, export the report. Backup is a recorded scan if a live run fails on stage.

## Links

- Repo: *(to be added — push to GitHub before submitting)*
- Demo video / recording: *(record during the Dec 2 rehearsal)*

## Team

- U. Kaustubha Karthik (captain) — backend pipeline + LLM layer
- Yashwanth Gadagani — frontend + demo testing
