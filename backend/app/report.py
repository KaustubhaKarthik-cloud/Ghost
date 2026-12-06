"""Day 8 Markdown report builder for Ghost.

Format is fixed by ghost-report-day8.md:
1. Header: target, scan date/time, tools run, LLM used, ownership line.
2. Summary (5 lines max): totals, severity counts, top 3 fixes first.
3. Findings by severity, critical first: title, severity, plain-language
   explanation, quoted evidence, fix draft, verify step. Needs-verification
   findings sit in their own section at the end, clearly marked
   unverified, with a verify step and NO fix claimed.
4. Scope and safety footer: what was scanned, what was NOT done, audit line.

A failed scan never renders as "0 findings, all clear": build_failure_report
says the scan failed and why.
"""
from __future__ import annotations

from datetime import datetime, timezone

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _severity_counts(triaged: list[dict]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for t in triaged:
        counts[t["final_severity"]] = counts.get(t["final_severity"], 0) + 1
    return counts


def _top_fixes(triaged: list[dict], fixes: dict, n: int = 3) -> list[dict]:
    ranked = [t for t in triaged if not t.get("needs_verification")]
    out = []
    for t in ranked:
        fix = fixes.get(t["title"].lower())
        if fix and fix.get("what_to_change"):
            out.append({**t, "fix": fix})
        if len(out) >= n:
            break
    return out


def build_report(scan: dict, triaged: list[dict], fixes: dict) -> str:
    """Build the Markdown report for a finished scan."""
    counts = _severity_counts(triaged)
    total = len(triaged)
    top = _top_fixes(triaged, fixes)
    tools = ", ".join(scan.get("tools_run") or [])
    started = scan.get("started_at", "")
    llm = scan.get("llm_used", "local Ollama Qwen 7B")

    lines: list[str] = []
    lines.append(f"# Ghost security report — {scan['target']}")
    lines.append("")
    lines.append(f"- **Target:** {scan['target']}")
    lines.append(f"- **Scan date/time:** {started}")
    lines.append(f"- **Tools run:** {tools or 'none'}")
    lines.append(f"- **LLM used:** {llm}")
    lines.append("- **Ownership:** the scan owner confirmed they own this "
                 "target or have permission to test it.")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Total findings: {total}")
    lines.append("- By severity: " + ", ".join(
        f"{s} {counts[s]}" for s in SEVERITY_ORDER))
    if top:
        lines.append("- Top fixes to do first:")
        for i, t in enumerate(top, 1):
            lines.append(
                f"  {i}. {t['title']} ({t['final_severity']}): "
                f"{t['fix']['what_to_change']}")
    else:
        lines.append("- Top fixes to do first: none — no ranked finding "
                     "has a concrete fix yet.")
    lines.append("")

    lines.append("## Findings by severity")
    lines.append("")
    ranked = [t for t in triaged if not t.get("needs_verification")]
    if not ranked:
        lines.append("No ranked findings. See the needs-verification "
                     "section below.")
        lines.append("")
    for t in ranked:
        fix = fixes.get(t["title"].lower()) or {}
        lines.append(f"### {t['title']} — {t['final_severity']}")
        lines.append("")
        lines.append(f"Why it matters: {t['explanation']}")
        lines.append("")
        lines.append(f"Evidence: {t['evidence']}")
        lines.append("")
        if fix.get("what_to_change"):
            lines.append(f"Fix: {fix['what_to_change']}")
            if fix.get("example") and fix["example"].lower() != (
                    "no example, evidence too thin"):
                lines.append("")
                lines.append("```")
                lines.append(fix["example"])
                lines.append("```")
            if fix.get("how_to_verify"):
                lines.append(f"How to verify: {fix['how_to_verify']}")
            if fix.get("risk_if_unfixed"):
                lines.append(f"Risk if left unfixed: {fix['risk_if_unfixed']}")
        else:
            lines.append("Fix: no concrete fix drafted — evidence too thin "
                         "to support one. Verify the finding first.")
        lines.append("")

    needs = [t for t in triaged if t.get("needs_verification")]
    if needs:
        lines.append("## Needs verification (unverified, no fix claimed)")
        lines.append("")
        lines.append("These findings had weak evidence. They are NOT "
                     "confirmed problems and no fix is claimed for them. "
                     "Verify each one before acting on it.")
        lines.append("")
        for t in needs:
            lines.append(f"### {t['title']} — {t['final_severity']} "
                         "(unverified)")
            lines.append("")
            lines.append(f"Why it might matter: {t['explanation']}")
            lines.append("")
            lines.append(f"Evidence: {t['evidence']}")
            lines.append("")
            lines.append("Verify step: re-check this finding against the "
                         "live target before treating it as real.")
            lines.append("")

    lines.append("## Scope and safety")
    lines.append("")
    lines.append(f"- Scanned: {scan['target']} (local target / domain the "
                 "owner controls).")
    lines.append("- NOT done: no exploits, no brute force, no denial of "
                 "service. Nuclei ran with safe templates only; ZAP ran "
                 "in safe mode where it ran at all.")
    lines.append(f"- Audit: target {scan['target']}, started {started}, "
                 f"tools run: {tools or 'none'}, findings: {total}.")
    lines.append("")
    return "\n".join(lines)


def build_failure_report(scan: dict, error: str) -> str:
    """Report for a failed scan. Never renders as '0 findings, all clear'."""
    lines: list[str] = []
    lines.append(f"# Ghost security report — {scan['target']}")
    lines.append("")
    lines.append("## Scan failed — this is NOT a clean bill of health")
    lines.append("")
    lines.append(f"- **Target:** {scan['target']}")
    lines.append(f"- **Scan date/time:** {scan.get('started_at', '')}")
    lines.append(f"- **Status:** failed")
    lines.append(f"- **Why it failed:** {error}")
    lines.append("")
    lines.append("No findings are reported because the scan did not "
                 "complete. A failed scan means Ghost could not check "
                 "the target at all — it does not mean the target is "
                 "safe. Fix the problem above and run the scan again.")
    lines.append("")
    lines.append("## Scope and safety")
    lines.append("")
    lines.append("- NOT done: no exploits, no brute force, no denial of "
                 "service. Nuclei runs with safe templates only.")
    lines.append("")
    return "\n".join(lines)


def render_report_text(scan: dict, triaged: list[dict], fixes: dict) -> str:
    """Pick the right report for the scan state."""
    if scan.get("status") == "failed":
        return build_failure_report(scan, scan.get("error", "unknown error"))
    return build_report(scan, triaged, fixes)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
