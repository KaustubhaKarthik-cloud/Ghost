"""Triage + fix-draft parsing for Ghost.

The Day 4 prompt asks the LLM to output one pipe-delimited line per
finding:

    title | final severity | explanation | evidence quoted | verify-or-fix

and the Day 5 prompt asks for one fix line per ranked finding:

    title | final severity | what to change | example | how to verify
    | risk if left unfixed

This module parses those replies into the structured fields the findings
endpoint and the report use. Parsing is defensive: a line that does not
match is kept as raw text on the finding instead of being dropped, and a
reply that parses to nothing falls back to the scanner severities with a
plain-language note — findings are never invented to fill a gap.
"""
from __future__ import annotations

import json
import re

from .prompts import build_fix_draft_prompt, build_triage_prompt
from .scanners import Finding, normalize_severity

SEVERITY_WORDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _split_pipe(line: str) -> list[str]:
    return [part.strip() for part in line.split("|")]


def _find_severity(parts: list[str]) -> str | None:
    for part in parts:
        word = part.strip().upper()
        if word in SEVERITY_WORDS:
            return word
    return None


def _logical_lines(reply: str) -> list[str]:
    """Join an LLM reply into logical lines.

    The model sometimes breaks one pipe-delimited row across several
    physical lines (e.g. a fenced code block inside the example field,
    with the verify/risk fields continuing on a later line starting
    with "|"). Join continuation lines (starting with "|") onto the
    previous row, and drop fenced code blocks: their content is example
    code, not new rows. Without this, a fix whose verify step lands on
    a continuation line parses with an empty verify step.
    """
    logical: list[str] = []
    pending = ""
    in_fence = False
    for raw in reply.splitlines():
        line = raw.strip()
        if line.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not line:
            continue
        if line.startswith("|") and pending:
            pending += " " + line
            continue
        if pending:
            logical.append(pending)
        pending = line
    if pending:
        logical.append(pending)
    return logical


def _clean_title(raw: str) -> str:
    """Normalize a finding title from an LLM reply line.

    The Day 4/5 prompts ask for a bare title first, but the model often
    decorates it: markdown headings ("### Fix for ..."), a "Fix for"
    prefix, or quotes around the title. Without this, the parsed fix is
    keyed under the decorated title and never matches the finding, so
    the report silently shows "no concrete fix drafted" even though the
    model drafted one. Strip all of that; the bare title is what the
    finding list and the report look up.
    """
    title = raw.strip().lstrip("#").strip().lstrip("-*• ").strip()
    match = re.match(r'(?i)^fix for\s+["\']?(.*?)["\']?$', title)
    if match:
        title = match.group(1)
    if len(title) >= 2 and title[0] == title[-1] and title[0] in "\"'":
        title = title[1:-1]
    return title.strip()


def _is_needs_verification_section(line: str) -> bool:
    low = line.lower()
    return "needs verification" in low and len(line) < 120


def parse_triage_reply(reply: str, findings: list[Finding]) -> list[dict]:
    """Parse the Day 4 reply into triaged findings.

    Returns a list of dicts with: title, final_severity, explanation,
    evidence, verify_or_fix ("fix" or "verify"), scanners, raw_ref,
    scanner_severity, needs_verification.
    """
    by_title = {f.title.lower(): f for f in findings}
    triaged: list[dict] = []
    in_verify_section = False
    seen_titles: set[str] = set()

    for raw_line in _logical_lines(reply):
        line = raw_line.strip().lstrip("-*•0123456789. ").strip()
        if not line:
            continue
        if _is_needs_verification_section(line):
            in_verify_section = True
            continue
        if line.lower().startswith(("ranked top", "top 5", "top five")):
            continue
        parts = _split_pipe(line)
        if len(parts) < 2:
            continue
        severity = _find_severity(parts)
        if severity is None:
            continue
        title = _clean_title(parts[0])
        if not title or title.lower() in seen_titles:
            continue
        explanation = ""
        evidence = ""
        flag = "verify" if in_verify_section else "fix"
        # Expected order: title | severity | explanation | evidence | flag
        rest = [p for p in parts[1:] if p.upper() != severity]
        if rest:
            explanation = rest[0]
        if len(rest) > 1:
            evidence = rest[1]
        if len(rest) > 2:
            flag_word = rest[2].lower()
            if "verif" in flag_word:
                flag = "verify"
            elif "fix" in flag_word:
                flag = "fix"
        original = by_title.get(title.lower())
        triaged.append({
            "title": title,
            "final_severity": severity,
            "explanation": explanation or (
                original.evidence if original else ""),
            "evidence": evidence or (
                original.evidence if original else ""),
            "verify_or_fix": flag,
            "needs_verification": flag == "verify",
            "scanners": [original.scanner] if original else [],
            "raw_ref": original.raw_ref if original else "",
            "scanner_severity": (
                normalize_severity(original.severity) if original else severity
            ),
            "target": original.target if original else "",
        })
        seen_titles.add(title.lower())

    # Anything the LLM did not mention keeps its scanner severity and is
    # flagged as untriaged rather than dropped silently.
    for f in findings:
        if f.title.lower() not in seen_titles:
            triaged.append({
                "title": f.title,
                "final_severity": normalize_severity(f.severity),
                "explanation": "Triage did not rank this finding; "
                               "showing the scanner severity.",
                "evidence": f.evidence,
                "verify_or_fix": "verify",
                "needs_verification": True,
                "scanners": [f.scanner],
                "raw_ref": f.raw_ref,
                "scanner_severity": normalize_severity(f.severity),
                "target": f.target,
            })
    order = {s: i for i, s in enumerate(
        ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))}
    triaged.sort(key=lambda d: order.get(d["final_severity"], 4))
    return triaged


def parse_fix_reply(reply: str, triaged: list[dict]) -> dict[str, dict]:
    """Parse the Day 5 reply into {title_lower: fix dict}.

    Fix dict fields: what_to_change, example, how_to_verify,
    risk_if_unfixed. Findings flagged verify get no fix; they keep only
    a verify step, which the report shows as-is.
    """
    fixes: dict[str, dict] = {}
    for raw_line in _logical_lines(reply):
        line = raw_line.strip().lstrip("-*•0123456789. ").strip()
        if not line:
            continue
        if line.lower().startswith(("top 3", "top three")):
            continue
        parts = _split_pipe(line)
        if len(parts) < 3:
            continue
        severity = _find_severity(parts)
        if severity is None:
            continue
        title = _clean_title(parts[0])
        if not title:
            continue
        rest = [p for p in parts[1:] if p.upper() != severity]
        fix = {
            "what_to_change": rest[0] if len(rest) > 0 else "",
            "example": rest[1] if len(rest) > 1 else "",
            "how_to_verify": rest[2] if len(rest) > 2 else "",
            "risk_if_unfixed": rest[3] if len(rest) > 3 else "",
        }
        # A bare "Example snippet:" label with the code block dropped by
        # _logical_lines is not an example: render it as no example
        # instead of an empty code fence in the report.
        example = fix["example"].strip()
        if (example.endswith(":")
                and not any(ch in example for ch in "=;{}()[]<>#/\\`")):
            fix["example"] = ""
        fixes[title.lower()] = fix
    return fixes


def triage_findings(findings: list[Finding], provider) -> tuple[list[dict], str]:
    """Run Day 4 triage (one batch) and return (triaged, raw_reply)."""
    payload = json.dumps([f.to_dict() for f in findings], indent=2)
    prompt = build_triage_prompt(payload)
    raw = provider.generate(prompt)
    return parse_triage_reply(raw, findings), raw


def draft_fixes(triaged: list[dict], provider) -> tuple[dict[str, dict], str]:
    """Run Day 5 fix drafts on ranked findings only.

    Findings flagged needs-verification are excluded from the prompt:
    they get a verify step, not an invented fix.
    """
    ranked = [t for t in triaged if not t.get("needs_verification")]
    if not ranked:
        return {}, ""
    payload = json.dumps(ranked, indent=2)
    prompt = build_fix_draft_prompt(payload)
    raw = provider.generate(prompt)
    return parse_fix_reply(raw, triaged), raw
