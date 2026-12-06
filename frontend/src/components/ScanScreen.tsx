import { useEffect, useRef, useState } from 'react';
import {
  STEP_LABELS,
  STEP_ORDER,
  downloadReport,
  getFindings,
  getScanStatus,
  plainErrorMessage,
  startScan,
  ApiError,
  type Finding,
  type ScanSession,
  type StepName,
  type StepState,
} from '../api';
import { SeverityCounts } from './Severity';

export const EMPTY_SESSION: ScanSession = {
  scanId: null,
  target: 'http://localhost:3000',
  phase: 'idle',
  status: null,
  findings: [],
  error: null,
};

const STEP_ICONS: Record<StepState, string> = {
  queued: '○',
  running: '▶',
  done: '✓',
  failed: '✕',
};

function StepRow({
  name,
  state,
  skipped,
}: {
  name: StepName;
  state: StepState;
  skipped: boolean;
}) {
  if (skipped) {
    return (
      <li className="flex items-center gap-4 rounded-lg border border-slate-200 bg-slate-50 px-4 py-3">
        <span className="w-8 text-center text-2xl text-slate-400">–</span>
        <span className="flex-1 text-lg font-medium text-slate-500">
          {STEP_LABELS[name]}
        </span>
        <span className="rounded-full bg-slate-200 px-3 py-0.5 text-sm font-semibold text-slate-600">
          skipped
        </span>
      </li>
    );
  }
  const colors: Record<StepState, string> = {
    queued: 'border-slate-200 bg-white text-slate-500',
    running: 'border-blue-400 bg-blue-50 text-blue-900',
    done: 'border-green-400 bg-green-50 text-green-900',
    failed: 'border-red-400 bg-red-50 text-red-900',
  };
  const iconColors: Record<StepState, string> = {
    queued: 'text-slate-400',
    running: 'text-blue-600 animate-pulse',
    done: 'text-green-600',
    failed: 'text-red-600',
  };
  return (
    <li
      className={`flex items-center gap-4 rounded-lg border px-4 py-3 ${colors[state]}`}
    >
      <span className={`w-8 text-center text-2xl ${iconColors[state]}`}>
        {STEP_ICONS[state]}
      </span>
      <span className="flex-1 text-lg font-medium">{STEP_LABELS[name]}</span>
      <span className="text-sm font-semibold uppercase tracking-wide">
        {state}
      </span>
    </li>
  );
}

interface ScanScreenProps {
  session: ScanSession;
  onSessionChange: (next: ScanSession) => void;
  onViewFindings: () => void;
}

export default function ScanScreen({
  session,
  onSessionChange,
  onViewFindings,
}: ScanScreenProps) {
  const [target, setTarget] = useState(session.target);
  const [ownership, setOwnership] = useState(false);
  const [starting, setStarting] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const pollFailures = useRef(0);

  const scanning = session.phase === 'scanning';

  // Poll GET /api/scans/{scan_id} every 2 seconds while a scan is running.
  useEffect(() => {
    if (!scanning || !session.scanId) return;
    const scanId = session.scanId;
    const tick = async () => {
      try {
        const status = await getScanStatus(scanId);
        pollFailures.current = 0;
        if (status.status === 'done') {
          let findings: Finding[] = [];
          try {
            findings = await getFindings(scanId);
          } catch {
            // Findings fetch failed but the scan itself finished.
            // Show the counts from the status; the dashboard will
            // surface the fetch error if the user opens it.
          }
          onSessionChange({
            ...session,
            phase: 'done',
            status,
            findings,
            error: null,
          });
        } else if (status.status === 'failed') {
          onSessionChange({
            ...session,
            phase: 'failed',
            status,
            error: plainErrorMessage(status.error),
          });
        } else {
          onSessionChange({ ...session, status });
        }
      } catch {
        pollFailures.current += 1;
        if (pollFailures.current >= 3) {
          setNotice(
            'Lost connection to the Ghost backend — still trying. Check the backend is running on port 8000.',
          );
        }
      }
    };
    void tick();
    const timer = window.setInterval(() => void tick(), 2000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanning, session.scanId]);

  const handleStart = async () => {
    if (!ownership || !target.trim() || scanning) return;
    setStarting(true);
    setNotice(null);
    try {
      const res = await startScan(target.trim(), true);
      onSessionChange({
        scanId: res.scan_id,
        target: target.trim(),
        phase: 'scanning',
        status: null,
        findings: [],
        error: null,
      });
    } catch (err) {
      if (err instanceof ApiError) {
        onSessionChange({
          ...session,
          phase: 'failed',
          error: plainErrorMessage(err.message),
        });
      } else {
        onSessionChange({
          ...session,
          phase: 'failed',
          error:
            'Cannot reach the Ghost backend. Start the backend on port 8000 and try again.',
        });
      }
    } finally {
      setStarting(false);
    }
  };

  const handleExport = async () => {
    if (!session.scanId) return;
    setExporting(true);
    setNotice(null);
    try {
      await downloadReport(session.scanId);
    } catch {
      setNotice(
        'The report is not available for this scan yet. Finish a scan first, or check the backend log.',
      );
    } finally {
      setExporting(false);
    }
  };

  const handleReset = () => {
    setOwnership(false);
    setNotice(null);
    onSessionChange({ ...EMPTY_SESSION, target });
  };

  const steps = STEP_ORDER.map((name) => {
    const found = session.status?.steps.find((s) => s.name === name);
    return {
      name,
      state: found?.state ?? 'queued',
      skipped: found?.skipped ?? false,
    };
  });

  return (
    <div className="mx-auto max-w-3xl px-6 py-8">
      <header className="mb-8">
        <h1 className="text-4xl font-bold text-slate-900">Ghost</h1>
        <p className="mt-2 text-lg text-slate-600">
          AI pentester agent. Give it a site you own, it scans it, ranks
          what matters, and drafts the fixes.
        </p>
      </header>

      {/* Target + ownership */}
      <section className="rounded-xl border border-slate-300 bg-white p-6 shadow-sm">
        <label
          htmlFor="target"
          className="mb-2 block text-lg font-semibold text-slate-900"
        >
          Target to scan
        </label>
        <input
          id="target"
          type="text"
          value={target}
          disabled={scanning}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="http://localhost:3000"
          className="w-full rounded-lg border border-slate-300 px-4 py-3 font-mono text-lg text-slate-900 focus:border-blue-500 focus:outline-none disabled:bg-slate-100"
        />
        <p className="mt-2 text-base text-slate-500">
          Only localhost targets and domains you own. Anything else is
          refused by the backend.
        </p>

        <label className="mt-5 flex cursor-pointer items-start gap-3">
          <input
            type="checkbox"
            checked={ownership}
            disabled={scanning}
            onChange={(e) => setOwnership(e.target.checked)}
            className="mt-1 h-6 w-6 accent-blue-600"
          />
          <span className="text-lg font-medium text-slate-900">
            I own this target or have permission to test it.
          </span>
        </label>

        <div className="mt-6 flex flex-wrap gap-3">
          <button
            type="button"
            onClick={handleStart}
            disabled={!ownership || !target.trim() || scanning || starting}
            className="rounded-lg bg-blue-600 px-8 py-3 text-lg font-bold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:bg-slate-300 disabled:text-slate-500"
          >
            {starting ? 'Starting…' : scanning ? 'Scanning…' : 'Start scan'}
          </button>
          {(session.phase === 'done' || session.phase === 'failed') && (
            <button
              type="button"
              onClick={handleReset}
              className="rounded-lg border border-slate-300 bg-white px-6 py-3 text-lg font-semibold text-slate-700 hover:bg-slate-50"
            >
              New scan
            </button>
          )}
        </div>
        {!ownership && !scanning && (
          <p className="mt-3 text-base text-slate-500">
            Tick the box above to start a scan. This is a guardrail, not a
            formality.
          </p>
        )}
      </section>

      {/* Connection notice */}
      {notice && (
        <div className="mt-6 rounded-lg border border-amber-300 bg-amber-50 px-5 py-4 text-lg text-amber-900">
          {notice}
        </div>
      )}

      {/* Live progress */}
      {(scanning || session.status) && (
        <section className="mt-8">
          <h2 className="mb-4 text-2xl font-bold text-slate-900">
            Scan progress
          </h2>
          <ul className="space-y-3">
            {steps.map((s) => (
              <StepRow
                key={s.name}
                name={s.name}
                state={s.state}
                skipped={s.skipped}
              />
            ))}
          </ul>
          <p className="mt-4 text-base text-slate-500">
            Non-destructive checks only: safe Nuclei templates, ZAP safe
            mode. No exploits, no brute force, no denial of service.
          </p>
        </section>
      )}

      {/* Done state */}
      {session.phase === 'done' && session.status && (
        <section className="mt-8 rounded-xl border border-green-300 bg-green-50 p-6">
          <h2 className="text-2xl font-bold text-green-900">Scan complete</h2>
          <div className="mt-4">
            <SeverityCounts counts={session.status.severity_counts} />
          </div>
          <p className="mt-3 text-lg text-green-900">
            {session.status.findings_count === 0
              ? 'No findings on this target.'
              : 'Open the findings dashboard to read each finding, its evidence, and the fix draft.'}
          </p>
          <div className="mt-5 flex flex-wrap gap-3">
            {session.status.findings_count > 0 && (
              <button
                type="button"
                onClick={onViewFindings}
                className="rounded-lg bg-green-700 px-6 py-3 text-lg font-bold text-white hover:bg-green-800"
              >
                View findings
              </button>
            )}
            <button
              type="button"
              onClick={handleExport}
              disabled={exporting}
              className="rounded-lg border border-green-700 bg-white px-6 py-3 text-lg font-semibold text-green-800 hover:bg-green-100 disabled:opacity-50"
            >
              {exporting ? 'Preparing…' : 'Export report (.md)'}
            </button>
          </div>
        </section>
      )}

      {/* Failed state — plain words, never a silent failure */}
      {session.phase === 'failed' && session.error && (
        <section className="mt-8 rounded-xl border border-red-300 bg-red-50 p-6">
          <h2 className="text-2xl font-bold text-red-900">Scan failed</h2>
          <p className="mt-3 text-lg text-red-900">{session.error}</p>
          <p className="mt-3 text-base text-red-800">
            Nothing was scanned, and no findings are shown for a failed
            run. Fix the cause above and start a new scan.
          </p>
        </section>
      )}
    </div>
  );
}
