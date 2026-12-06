/**
 * Ghost frontend API layer.
 *
 * Backend contract (from ghost-frontend-v1-day6.md + ghost-report-day8.md):
 *   POST /api/scans { target, confirmed_ownership }
 *     -> 200 { scan_id, status }
 *     -> 403 { error: "target not on allowlist" | "ownership confirmation required" }
 *   GET  /api/scans/{scan_id}
 *     -> { status: "running" | "done" | "failed",
 *          steps: [{ name, state, skipped }],
 *          findings_count, severity_counts, error? }
 *   GET  /api/scans/{scan_id}/findings
 *     -> findings in the shared schema
 *   GET  /api/scans/{scan_id}/report
 *     -> Markdown report (text)
 *
 * Shared finding schema (Day 2 + Day 4 triage + Day 5 fix drafts):
 *   title, severity, target, evidence, scanner (source), raw_reference,
 *   explanation, verify_or_fix ("verify" | "fix"), fix_draft, verify_step
 *
 * The normaliser below accepts the canonical keys above and a few harmless
 * aliases (scanner_source / source, fix / fixDraft, verifyStep) so a
 * backend that names a field slightly differently does not break the UI.
 * It never invents data: a missing field stays empty.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_ORDER: Severity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
];

export type StepName = 'nmap' | 'nuclei' | 'zap' | 'triage' | 'fix_drafts';
export type StepState = 'queued' | 'running' | 'done' | 'failed';

export const STEP_ORDER: StepName[] = [
  'nmap',
  'nuclei',
  'zap',
  'triage',
  'fix_drafts',
];

export const STEP_LABELS: Record<StepName, string> = {
  nmap: 'Nmap',
  nuclei: 'Nuclei',
  zap: 'ZAP',
  triage: 'Triage',
  fix_drafts: 'Fix drafts',
};

export interface ScanStep {
  name: StepName;
  state: StepState;
  skipped: boolean;
}

export type ScanStatusValue = 'running' | 'done' | 'failed';

export interface ScanStatus {
  status: ScanStatusValue;
  steps: ScanStep[];
  findings_count: number;
  severity_counts: Partial<Record<Severity, number>>;
  error?: string;
}

/** Frontend session state for one scan, shared by both views. */
export type ScanPhase = 'idle' | 'scanning' | 'done' | 'failed';

export interface ScanSession {
  scanId: string | null;
  target: string;
  phase: ScanPhase;
  status: ScanStatus | null;
  findings: Finding[];
  error: string | null;
}

export interface Finding {
  title: string;
  severity: Severity;
  target: string;
  evidence: string;
  scanner: string;
  raw_reference: string;
  /** Plain-language explanation of why it matters (Day 4 triage). */
  explanation: string;
  /** "verify" = weak evidence, needs verification, no fix claimed.
   *  "fix"    = ranked finding with a fix draft. */
  verify_or_fix: 'verify' | 'fix';
  /** Concrete fix draft (Day 5). Empty for "needs verification" findings. */
  fix_draft: string;
  /** The one check to run to confirm the finding or the fix. */
  verify_step: string;
  /** Risk if left unfixed, one plain-language line (Day 5). */
  risk_if_unfixed: string;
}

export interface StartScanResult {
  scan_id: string;
  status: string;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

async function readError(res: Response): Promise<string> {
  try {
    const data = await res.json();
    if (data && typeof data.error === 'string' && data.error.trim()) {
      return data.error;
    }
    if (data && typeof data.detail === 'string' && data.detail.trim()) {
      return data.detail;
    }
  } catch {
    // Not JSON — fall through to the status text.
  }
  return res.statusText || `Request failed (${res.status})`;
}

export async function startScan(
  target: string,
  confirmedOwnership: boolean,
): Promise<StartScanResult> {
  const res = await fetch('/api/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target, confirmed_ownership: confirmedOwnership }),
  });
  if (!res.ok) {
    throw new ApiError(res.status, await readError(res));
  }
  return (await res.json()) as StartScanResult;
}

export async function getScanStatus(scanId: string): Promise<ScanStatus> {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
  if (!res.ok) {
    throw new ApiError(res.status, await readError(res));
  }
  const data = await res.json();
  const steps: ScanStep[] = Array.isArray(data.steps)
    ? data.steps.map((s: Record<string, unknown>) => ({
        name: String(s.name ?? '') as StepName,
        state: String(s.state ?? 'queued') as StepState,
        skipped: Boolean(s.skipped),
      }))
    : [];
  return {
    status: data.status as ScanStatusValue,
    steps,
    findings_count: Number(data.findings_count ?? 0),
    severity_counts: (data.severity_counts ?? {}) as Partial<
      Record<Severity, number>
    >,
    error: typeof data.error === 'string' ? data.error : undefined,
  };
}

function normaliseSeverity(value: unknown): Severity {
  const s = String(value ?? 'info').toLowerCase();
  return (SEVERITY_ORDER as string[]).includes(s)
    ? (s as Severity)
    : 'info';
}

function firstString(
  obj: Record<string, unknown>,
  keys: string[],
): string {
  for (const key of keys) {
    const v = obj[key];
    if (typeof v === 'string' && v.trim()) return v;
  }
  return '';
}

/** Map one raw backend finding object onto the canonical Finding shape. */
export function normaliseFinding(raw: unknown): Finding {
  const r = (raw ?? {}) as Record<string, unknown>;
  const verifyOrFixRaw = firstString(r, ['verify_or_fix', 'verifyOrFix']);
  return {
    title: firstString(r, ['title']) || 'Untitled finding',
    severity: normaliseSeverity(r.severity),
    target: firstString(r, ['target']),
    evidence: firstString(r, ['evidence']),
    scanner: firstString(r, ['scanner', 'scanner_source', 'source']),
    raw_reference: firstString(r, ['raw_reference', 'rawReference']),
    explanation: firstString(r, [
      'explanation',
      'plain_language_explanation',
    ]),
    verify_or_fix:
      verifyOrFixRaw.toLowerCase() === 'verify' ? 'verify' : 'fix',
    fix_draft: firstString(r, ['fix_draft', 'fixDraft', 'fix']),
    verify_step: firstString(r, ['verify_step', 'verifyStep']),
    risk_if_unfixed: firstString(r, ['risk_if_unfixed', 'riskIfUnfixed']),
  };
}

export async function getFindings(scanId: string): Promise<Finding[]> {
  const res = await fetch(
    `/api/scans/${encodeURIComponent(scanId)}/findings`,
  );
  if (!res.ok) {
    throw new ApiError(res.status, await readError(res));
  }
  const data = await res.json();
  const list = Array.isArray(data) ? data : (data.findings ?? []);
  if (!Array.isArray(list)) return [];
  return list.map(normaliseFinding);
}

/** Download the Markdown report for a scan. Returns the report text. */
export async function getReport(scanId: string): Promise<string> {
  const res = await fetch(
    `/api/scans/${encodeURIComponent(scanId)}/report`,
  );
  if (!res.ok) {
    throw new ApiError(res.status, await readError(res));
  }
  return await res.text();
}

/** Trigger a browser download of the Markdown report for a scan. */
export async function downloadReport(scanId: string): Promise<void> {
  const markdown = await getReport(scanId);
  const blob = new Blob([markdown], { type: 'text/markdown' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `ghost-report-${scanId}.md`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/**
 * Turn a backend error string into plain words for the screen.
 * A failed scan is never shown as "0 findings, all clear".
 */
export function plainErrorMessage(error: string | undefined): string {
  const e = (error ?? '').toLowerCase();
  if (!e.trim()) {
    return 'The scan failed, and the backend did not say why. Check the backend log and try again.';
  }
  if (e.includes('timed out') || e.includes('timeout')) {
    return 'The scan timed out. The backend stopped the run — check the target is up and Ollama is running, then try again.';
  }
  if (e.includes('allowlist') || e.includes('not allowed')) {
    return 'That target is not on the allowlist. Ghost only scans localhost targets and domains you own.';
  }
  if (e.includes('ownership')) {
    return 'Ownership confirmation is required before a scan can start.';
  }
  if (e.includes('ollama') || e.includes('llm') || e.includes('model')) {
    return 'The language model (Ollama) is not running. Start Ollama with Qwen 7B and try again.';
  }
  if (e.includes('target') && e.includes('down')) {
    return 'The target is down. Start Juice Shop locally and try again.';
  }
  return error as string;
}
