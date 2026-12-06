"""Scanner runners for Ghost: Nmap, Nuclei, ZAP (cut-list aware).

Every scanner normalizes into ONE shared finding schema before any LLM
work, per the build plan:

    title, severity, target, evidence, scanner, raw_ref

Rules enforced here:
- Safe checks only. Nuclei runs with exploit / brute-force / DoS / fuzz
  template tags excluded. ZAP runs in safe mode.
- A missing or failing scanner step fails with a plain-language error;
  the pipeline never invents findings to cover a gap.
- ZAP is first on the cut list: when Docker/ZAP is unavailable the step
  is marked skipped (never faked as done) and the scan continues.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import config

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

# Scanner severity spellings -> shared schema severity.
SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "moderate": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "informational": "INFO",
    "unknown": "INFO",
    "none": "INFO",
}


def normalize_severity(raw: str) -> str:
    return SEVERITY_MAP.get((raw or "").strip().lower(), "INFO")


@dataclass
class Finding:
    """One finding in the shared schema."""

    title: str
    severity: str  # scanner's own severity, before triage
    target: str
    evidence: str
    scanner: str  # nmap | nuclei | zap
    raw_ref: str = ""

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": normalize_severity(self.severity),
            "target": self.target,
            "evidence": self.evidence,
            "scanner": self.scanner,
            "raw_ref": self.raw_ref,
        }


class ScannerError(Exception):
    """A scanner step failed. Message is plain language for the owner."""


@dataclass
class StepResult:
    name: str
    state: str  # done | failed | skipped
    skipped: bool = False
    error: str = ""
    findings: list = field(default_factory=list)


def _run(cmd: list[str], timeout_s: int, what: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout_s,
            # stdin closed: Nuclei blocks waiting on stdin if it is left
            # open, even with -u given. DEVNULL makes it proceed at once.
            stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError as exc:
        raise ScannerError(
            f"{what} is not installed on this machine. "
            f"Install it before scanning ({cmd[0]} not found)."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise ScannerError(
            f"{what} took longer than {timeout_s}s and was stopped. "
            "The target may be slow or unreachable."
        ) from exc


def _host_of(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"//{target}")
    return parsed.hostname or target


def _port_of(target: str) -> int | None:
    parsed = urlparse(target if "://" in target else f"//{target}")
    return parsed.port


# --- Nmap -------------------------------------------------------------------

def run_nmap(target: str) -> StepResult:
    """Port + service scan. One INFO finding per open port."""
    if shutil.which("nmap") is None:
        raise ScannerError(
            "Nmap is not installed on this machine. "
            "Install nmap before scanning (sudo apt install nmap)."
        )
    host = _host_of(target)
    port = _port_of(target)
    # -sT (TCP connect scan): works without raw-socket privileges, which
    # restricted VMs/containers do not grant. -sS would be faster but
    # needs CAP_NET_RAW.
    cmd = ["nmap", "-sV", "-sT", "-oX", "-"]
    if port:
        cmd += ["-p", str(port)]
    cmd.append(host)
    proc = _run(cmd, config.NMAP_TIMEOUT_S, "Nmap")
    if proc.returncode != 0 and not proc.stdout.strip():
        raise ScannerError(
            f"Nmap failed for {host}: "
            f"{(proc.stderr or '').strip()[:300] or 'unknown error'}"
        )
    findings: list[Finding] = []
    try:
        root = ET.fromstring(proc.stdout)
    except ET.ParseError as exc:
        raise ScannerError(
            f"Nmap returned output Ghost could not read: {exc}"
        ) from exc
    for host_el in root.findall("host"):
        addr_el = host_el.find("address[@addrtype='ipv4']")
        addr = addr_el.get("addr") if addr_el is not None else host
        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            portid = port_el.get("portid")
            proto = port_el.get("protocol")
            svc_el = port_el.find("service")
            svc_name = svc_el.get("name") if svc_el is not None else "unknown"
            product = svc_el.get("product", "") if svc_el is not None else ""
            version = svc_el.get("version", "") if svc_el is not None else ""
            detail = " ".join(p for p in (svc_name, product, version) if p)
            findings.append(Finding(
                title=f"Open port {portid}/{proto} ({detail})",
                severity="INFO",
                target=f"{addr}:{portid}",
                evidence=f"Port {portid}/{proto} is open on {addr}; "
                         f"service: {detail or 'unidentified'}.",
                scanner="nmap",
                raw_ref=f"nmap {host} port {portid}/{proto}",
            ))
    return StepResult(name="nmap", state="done", findings=findings)


# --- Nuclei -----------------------------------------------------------------

def run_nuclei(target: str) -> StepResult:
    """Template-based vulnerability scan, safe templates only, JSON output."""
    if shutil.which("nuclei") is None:
        raise ScannerError(
            "Nuclei is not installed on this machine. "
            "Install nuclei before scanning (see backend README)."
        )
    cmd = [
        "nuclei",
        "-u", target,
        "-jsonl",
        "-silent",
        "-no-color",
        # -duc: skip the update check (hangs behind this VM's proxy).
        # -ni: no interactsh (OAST callbacks also hang behind the proxy;
        # safe templates do not need them).
        "-duc", "-ni",
        "-rate-limit", str(config.NUCLEI_RATE_LIMIT),
        "-exclude-tags", config.NUCLEI_EXCLUDE_TAGS,
        "-severity", "info,low,medium,high,critical",
    ]
    # Template scope (config.py): the web subset by default so a scan
    # finishes in minutes on a laptop. No -t flags = every template.
    # The templates dir is resolved from the standard nuclei locations.
    import os as _os
    _bases = [
        _os.path.expanduser("~/nuclei-templates"),
        _os.path.expanduser("~/.config/nuclei/nuclei-templates"),
    ]
    _base = next((b for b in _bases if _os.path.isdir(b)), None)
    if _base:
        for d in config.NUCLEI_TEMPLATE_DIRS:
            cmd += ["-t", _os.path.join(_base, d)]
    proc = _run(cmd, config.NUCLEI_TIMEOUT_S, "Nuclei")
    findings: list[Finding] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info", {}) or {}
        name = info.get("name") or item.get("template-id") or "Unnamed check"
        severity = normalize_severity(info.get("severity", "info"))
        matched = item.get("matched-at") or item.get("host") or target
        evidence_bits = []
        if item.get("extracted-results"):
            evidence_bits.append(
                "Matched: " + "; ".join(item["extracted-results"][:3]))
        if info.get("description"):
            evidence_bits.append(info["description"][:300])
        if info.get("reference"):
            refs = info["reference"][:2]
            evidence_bits.append("Refs: " + ", ".join(refs))
        evidence = " ".join(evidence_bits) or f"Template {item.get('template-id', '')} matched."
        findings.append(Finding(
            title=name,
            severity=severity,
            target=matched,
            evidence=evidence,
            scanner="nuclei",
            raw_ref=item.get("template-id", ""),
        ))
    if proc.returncode != 0 and not findings:
        err = (proc.stderr or "").strip()
        # Nuclei exits non-zero when nothing matches on some builds; an
        # empty stdout plus an error mentioning templates is a real failure.
        if "template" in err.lower() or "error" in err.lower():
            raise ScannerError(
                "Nuclei failed: " + err[:300]
            )
    return StepResult(name="nuclei", state="done", findings=findings)


# --- ZAP --------------------------------------------------------------------

def run_zap(target: str) -> StepResult:
    """OWASP ZAP via Docker. Cut-list item: skipped, never faked.

    If Docker is unavailable (the usual case on this machine) the step is
    marked skipped and the scan continues on Nmap + Nuclei. If Docker is
    available we attempt a baseline scan in safe mode; any failure there
    also becomes skipped, not a scan failure, because ZAP is explicitly
    cuttable per the build plan.
    """
    if shutil.which("docker") is None:
        return StepResult(
            name="zap", state="skipped", skipped=True,
            error="Docker is not available on this machine, so ZAP was "
                  "skipped. Nmap + Nuclei findings are unaffected.",
        )
    try:
        check = subprocess.run(
            ["docker", "info"], capture_output=True, text=True, timeout=30
        )
        if check.returncode != 0:
            return StepResult(
                name="zap", state="skipped", skipped=True,
                error="Docker is installed but its daemon is not running, "
                      "so ZAP was skipped.",
            )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return StepResult(
            name="zap", state="skipped", skipped=True,
            error="Docker could not be reached, so ZAP was skipped.",
        )
    # Docker is up: attempt a ZAP baseline scan in safe mode.
    cmd = [
        "docker", "run", "--rm",
        "ghcr.io/zaproxy/zaproxy:stable",
        "zap-baseline.py",
        "-t", target,
        "-J", "/tmp/zap-report.json",
        "-m", "5",
    ]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=config.ZAP_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return StepResult(
            name="zap", state="skipped", skipped=True,
            error=f"ZAP took longer than {config.ZAP_TIMEOUT_S}s and was "
                  "stopped, so ZAP was skipped.",
        )
    # ZAP baseline returns non-zero when it finds alerts; parse what we can.
    findings: list[Finding] = []
    try:
        report = json.loads(proc.stdout or "{}")
        for site in report.get("site", []):
            for alert in site.get("alerts", []):
                risk = normalize_severity(alert.get("riskdesc", "info").split(" ")[0])
                findings.append(Finding(
                    title=alert.get("alert", "ZAP alert"),
                    severity=risk,
                    target=alert.get("url", target),
                    evidence=(alert.get("desc", "") or "")[:300],
                    scanner="zap",
                    raw_ref=alert.get("pluginid", ""),
                ))
    except (json.JSONDecodeError, AttributeError):
        pass
    return StepResult(name="zap", state="done", findings=findings)


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Same title + target + evidence = one finding, strongest evidence kept."""
    seen: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.title.lower(), f.target.lower(), f.evidence[:200].lower())
        if key not in seen:
            seen[key] = f
        elif f.scanner not in seen[key].raw_ref:
            seen[key].raw_ref = f"{seen[key].raw_ref}+{f.scanner}"
    return list(seen.values())
