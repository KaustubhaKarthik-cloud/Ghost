# Ghost backend — AI pentester agent (Homingo Hack Days, Agents track)

FastAPI backend for Ghost: give it a site you own, it runs Nmap + Nuclei
(+ ZAP when Docker is available), the local LLM triages the findings and
drafts fixes, and it exports a Markdown report. Zero training, no paid
calls for the demo.

## What it does

Pipeline, one step at a time: **intake → Nmap → Nuclei → ZAP → normalize
→ triage → fix drafts → Markdown report**.

- `POST /api/scans` — start a scan `{target, confirmed_ownership}`.
  Returns `{scan_id, status}`. Refuses with **403** when the target is not
  on the allowlist or ownership was not confirmed (enforced server-side).
- `GET /api/scans/{scan_id}` — status, per-step state, finding counts,
  severity counts, error.
- `GET /api/scans/{scan_id}/findings` — findings in the shared schema
  plus triage fields (explanation, verify_or_fix, fix draft).
- `GET /api/scans/{scan_id}/report` — the Day 8 Markdown report. A failed
  scan returns a report that says the scan failed and why, never
  "0 findings, all clear".

## Safety guardrails (in the code)

- **Allowlist only** (`app/config.py`): localhost targets plus domains in
  `GHOST_OWNED_DOMAINS` (comma-separated). Everything else is refused.
- **Ownership confirmation** required on every scan, checked server-side.
- **Safe checks only**: Nuclei excludes `dos,brute-force,exploit,fuzz`
  template tags; ZAP runs in safe mode. No exploits, no brute force, no DoS.
- **Rate cap + hard timeouts**: Nuclei `-rate-limit 50`; per-step timeouts
  in `app/config.py`.
- **Audit log** per scan: `data/<scan_id>/audit.log` (target, time, tools
  run, findings).
- **ZAP is cut-list aware**: if Docker/ZAP is unavailable the step is
  marked `skipped: true`, never faked as done, and the scan continues.
- **Missing tools fail loudly**: if nmap / nuclei / Ollama is missing or
  down, that step fails with a plain-language error and the scan status
  becomes `failed`. Ghost never invents findings.

## Setup

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Tools needed (all free):

| Tool | Install |
| --- | --- |
| Nmap | `sudo apt install nmap`. If apt is slow/broken on your machine, the .debs can be fetched directly from the Ubuntu archive (see `backend` notes: nmap needs nmap-common, liblinear4, liblua5.4-0, libpcap0.8t64, libssh2-1t64, libibverbs1, libnl-3-200, libnl-route-3-200). |
| Nuclei | download the Linux amd64 release from https://github.com/projectdiscovery/nuclei/releases, then `nuclei -update-templates` |
| Ollama + Qwen 7B | https://ollama.com — then `ollama pull qwen2.5:7b` and `ollama serve` |
| Juice Shop (demo target) | `docker run -d -p 3000:3000 bkimminich/juice-shop`, or download the prebuilt `juice-shop-<version>_node24_linux_x64.tgz` from https://github.com/juice-shop/juice-shop/releases and run `node build/app` from the extracted folder |
| Docker (for ZAP) | optional — ZAP is skipped cleanly without it |

Environment notes (learned the hard way on the build VM):

- **Nmap needs `-sT` (TCP connect scan)** on restricted VMs/containers: the default SYN scan needs raw sockets (`CAP_NET_RAW`) and fails with "Couldn't open a raw socket". Ghost uses `-sT` always.
- **Nuclei needs stdin closed**: if stdin is left open, Nuclei blocks after the banner even with `-u` given. Ghost passes `stdin=DEVNULL` to every subprocess.
- **Nuclei needs `-duc -ni` behind a proxy**: the update check and the interactsh registration hang behind a slow egress proxy. Ghost passes both flags.
- **Nuclei template scope**: the full 14k-template set takes many minutes on a laptop. Ghost defaults to the web subset (`http/misconfiguration`, `http/exposures`, `http/vulnerabilities`, `http/default-logins`) via `GHOST_NUCLEI_TEMPLATES`; set it to empty to run every template.
- **`/tmp` is small on some VMs** (512 MB tmpfs here): do not extract Juice Shop there. The backend `data/` directory lives under `backend/data/` on the main disk instead.
- **Ollama may ship without its runner on this VM image**: `ollama serve` runs, but the first generation fails with "llama-server binary not found" because `/usr/local/lib/ollama/` has only licence files and CUDA libs. Fix: download the matching official release (`ollama-linux-amd64.tar.zst` from https://github.com/ollama/ollama/releases) and extract just `lib/ollama` into `/usr/local`, then restart `ollama serve`. No model re-download needed.
- **Ollama registry is very slow behind the egress proxy** (~2.5 MB/s, manifest fetches hang or time out with "context deadline exceeded"). `ollama pull qwen2.5:7b` took ~40 min and stalled on the final small layers. Workaround that worked: the weights blob is a plain GGUF file, so `ollama create qwen2.5:7b -f Modelfile` with `FROM ./<blob-as-.gguf>` registers the already-downloaded model without touching the registry. (On the demo laptop with normal internet, plain `ollama pull` is fine.)
- **7B inference is slow on this VM** (1.5 shared CPUs, ~8 GB RAM, no GPU): model load ~95 s, triage call ~5 min, fix-drafts call ~3 min. A full end-to-end scan took ~10 min here. The demo laptop (RTX 3050) will be much faster; on this VM, start the scan early or use a pre-recorded scan as the backup.

## Run

```bash
./run.sh
# API on http://localhost:8000, docs on http://localhost:8000/docs
```

Environment variables (all optional, defaults shown in `app/config.py`):

| Variable | Default | What it does |
| --- | --- | --- |
| `GHOST_LLM_PROVIDER` | `ollama` | `ollama` or `cloud` |
| `GHOST_OLLAMA_URL` | `http://localhost:11434` | Ollama endpoint |
| `GHOST_OLLAMA_MODEL` | `qwen2.5:7b` | Local model |
| `GHOST_CLOUD_API_URL` / `GHOST_CLOUD_API_KEY` | — | Free-tier cloud API (Gemini/Groq); config swap only, no key needed for the demo |
| `GHOST_OWNED_DOMAINS` | — | Comma-separated domains you own, added to the allowlist |
| `GHOST_DATA_DIR` | `backend/data` | Where scan JSON / reports / audit logs live |

## Test

```bash
./run.sh            # terminal 1: start the API
python3 test_scan.py   # terminal 2: full scan against http://localhost:3000
```

The test script first checks the API is up, then checks Juice Shop is
up. If Juice Shop is down it says so clearly and stops — a down target
is a missing test target, not a Ghost failure. It also verifies the two
guardrails (non-allowlisted target refused, missing ownership confirmation
refused) before starting the real scan, then polls until the scan finishes
and checks the findings and the report.

## Storage

```
data/
  ghost.db                  SQLite index of scans
  <scan_id>/
    scan.json               full scan record (steps, findings, triage, fixes)
    report.md               Day 8 Markdown report
    llm_triage_raw.txt      raw Day 4 LLM reply
    llm_fixes_raw.txt       raw Day 5 LLM reply
    audit.log               audit trail
```

## Demo notes (from the build plan)

- One live scan: enter the Juice Shop target, tick ownership,
  start, watch the steps light up, open the top critical finding, show the
  fix, export the report. Allow ~10 min on the build VM (slow CPU
  inference); on the demo laptop it will be much faster.
- Show the guardrail once: a non-allowlisted target gets refused.
- Backup: a scan recorded on 2 Dec is the honest fallback if a live scan
  fails on stage. A cached real result is fine; a faked live result is not.
