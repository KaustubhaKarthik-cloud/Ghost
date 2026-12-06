"""Ghost backend configuration.

Everything tunable lives here or in environment variables. The allowlist is
the safety core: Ghost only ever scans targets on it. Add domains Karthik
owns to OWNED_DOMAINS; localhost targets (Juice Shop) are always allowed.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("GHOST_DATA_DIR", BASE_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

# --- LLM provider -----------------------------------------------------------
# "ollama" (default): local Qwen 7B at http://localhost:11434
# "cloud": free-tier cloud API stub, config swap only (see llm.py)
LLM_PROVIDER = os.environ.get("GHOST_LLM_PROVIDER", "ollama").lower()
OLLAMA_URL = os.environ.get("GHOST_OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("GHOST_OLLAMA_MODEL", "qwen2.5:7b")
OLLAMA_TIMEOUT_S = int(os.environ.get("GHOST_OLLAMA_TIMEOUT_S", "600"))
CLOUD_API_URL = os.environ.get("GHOST_CLOUD_API_URL", "")
CLOUD_API_KEY = os.environ.get("GHOST_CLOUD_API_KEY", "")
CLOUD_MODEL = os.environ.get("GHOST_CLOUD_MODEL", "")

# --- Guardrails -------------------------------------------------------------
# Localhost targets are always allowed (Juice Shop demo target).
# Add domains Karthik owns here, e.g. {"hairfactorsalon.com"}.
OWNED_DOMAINS: set[str] = set(
    d.strip().lower()
    for d in os.environ.get("GHOST_OWNED_DOMAINS", "").split(",")
    if d.strip()
)

# Hard timeouts per pipeline step (seconds). A scan can never hang the demo.
NMAP_TIMEOUT_S = int(os.environ.get("GHOST_NMAP_TIMEOUT_S", "300"))
NUCLEI_TIMEOUT_S = int(os.environ.get("GHOST_NUCLEI_TIMEOUT_S", "600"))
ZAP_TIMEOUT_S = int(os.environ.get("GHOST_ZAP_TIMEOUT_S", "600"))
SCAN_TIMEOUT_S = int(os.environ.get("GHOST_SCAN_TIMEOUT_S", "1200"))

# Nuclei request rate cap (requests per second) so a scan cannot hammer a target.
NUCLEI_RATE_LIMIT = int(os.environ.get("GHOST_NUCLEI_RATE_LIMIT", "50"))

# Nuclei template scope. Default: the web checks that matter for a web
# target (misconfigurations, exposures, generic web vulnerabilities,
# default logins). The full 14k-template set takes many minutes on a
# laptop and is mostly non-web checks, so it is not the demo default.
# Set GHOST_NUCLEI_TEMPLATES="" to run every installed template.
_nuclei_templates = os.environ.get(
    "GHOST_NUCLEI_TEMPLATES",
    "http/misconfiguration,http/exposures,http/vulnerabilities,"
    "http/default-logins",
)
NUCLEI_TEMPLATE_DIRS: list[str] = [
    d.strip() for d in _nuclei_templates.split(",") if d.strip()
]

# Nuclei template tags that are never run: exploits, brute force, denial of
# service. Safe templates only, per the build plan.
NUCLEI_EXCLUDE_TAGS = "dos,brute-force,exploit,fuzz"

# Demo target used by the test script.
DEMO_TARGET = "http://localhost:3000"

# SQLite index of scans (per-scan JSON files hold the detail).
DB_PATH = DATA_DIR / "ghost.db"
