import { useState } from 'react';
import {
  SEVERITY_ORDER,
  downloadReport,
  type Finding,
  type ScanSession,
} from '../api';
import { SeverityChip, SeverityCounts } from './Severity';

function FindingDetail({ finding }: { finding: Finding }) {
  const needsVerification = finding.verify_or_fix === 'verify';
  return (
    <div className="border-t border-slate-200 px-5 py-5">
      {finding.explanation && (
        <div className="mb-4">
          <h4 className="text-base font-bold uppercase tracking-wide text-slate-500">
            Why it matters
          </h4>
          <p className="mt-1 text-lg text-slate-800">{finding.explanation}</p>
        </div>
      )}

      {finding.evidence && (
        <div className="mb-4">
          <h4 className="text-base font-bold uppercase tracking-wide text-slate-500">
            Evidence
          </h4>
          <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-lg bg-slate-100 px-4 py-3 font-mono text-base text-slate-800">
            {finding.evidence}
          </pre>
        </div>
      )}

      {needsVerification ? (
        <div className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3">
          <p className="text-lg font-semibold text-amber-900">
            Needs verification — this finding is not confirmed.
          </p>
          <p className="mt-1 text-base text-amber-900">
            No fix is claimed for it. Run the check below before treating
            it as real.
          </p>
          {finding.verify_step && (
            <p className="mt-2 text-lg text-amber-900">
              <span className="font-bold">Check: </span>
              {finding.verify_step}
            </p>
          )}
        </div>
      ) : (
        <>
          {finding.fix_draft && (
            <div className="mb-4">
              <h4 className="text-base font-bold uppercase tracking-wide text-slate-500">
                Fix draft
              </h4>
              <p className="mt-1 whitespace-pre-wrap text-lg text-slate-800">
                {finding.fix_draft}
              </p>
            </div>
          )}
          {finding.verify_step && (
            <div className="mb-4">
              <h4 className="text-base font-bold uppercase tracking-wide text-slate-500">
                How to verify the fix
              </h4>
              <p className="mt-1 text-lg text-slate-800">
                {finding.verify_step}
              </p>
            </div>
          )}
          {finding.risk_if_unfixed && (
            <div className="mb-4">
              <h4 className="text-base font-bold uppercase tracking-wide text-slate-500">
                Risk if left unfixed
              </h4>
              <p className="mt-1 text-lg text-slate-800">
                {finding.risk_if_unfixed}
              </p>
            </div>
          )}
        </>
      )}

      <div className="mt-4 grid gap-2 text-base text-slate-500">
        {finding.scanner && (
          <p>
            <span className="font-semibold text-slate-700">Scanner: </span>
            {finding.scanner}
          </p>
        )}
        {finding.target && (
          <p>
            <span className="font-semibold text-slate-700">Target: </span>
            <span className="font-mono">{finding.target}</span>
          </p>
        )}
        {finding.raw_reference && (
          <p>
            <span className="font-semibold text-slate-700">
              Raw reference:{' '}
            </span>
            <span className="font-mono break-all">
              {finding.raw_reference}
            </span>
          </p>
        )}
      </div>
    </div>
  );
}

function FindingCard({
  finding,
  open,
  onToggle,
}: {
  finding: Finding;
  open: boolean;
  onToggle: () => void;
}) {
  return (
    <li className="overflow-hidden rounded-xl border border-slate-300 bg-white shadow-sm">
      <button
        type="button"
        onClick={onToggle}
        className="flex w-full items-center gap-4 px-5 py-4 text-left hover:bg-slate-50"
        aria-expanded={open}
      >
        <SeverityChip severity={finding.severity} />
        <span className="flex-1 text-lg font-semibold text-slate-900">
          {finding.title}
        </span>
        <span className="text-2xl text-slate-400">{open ? '▾' : '▸'}</span>
      </button>
      {open && <FindingDetail finding={finding} />}
    </li>
  );
}

interface FindingsDashboardProps {
  session: ScanSession;
  onBack: () => void;
}

export default function FindingsDashboard({
  session,
  onBack,
}: FindingsDashboardProps) {
  const [openIndex, setOpenIndex] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const ranked = session.findings
    .filter((f) => f.verify_or_fix !== 'verify')
    .sort(
      (a, b) =>
        SEVERITY_ORDER.indexOf(a.severity) -
        SEVERITY_ORDER.indexOf(b.severity),
    );
  const needsVerification = session.findings.filter(
    (f) => f.verify_or_fix === 'verify',
  );

  const handleExport = async () => {
    if (!session.scanId) return;
    setExporting(true);
    setNotice(null);
    try {
      await downloadReport(session.scanId);
    } catch {
      setNotice(
        'The report is not available for this scan. It may have failed, or the backend could not build the report.',
      );
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl px-6 py-8">
      <button
        type="button"
        onClick={onBack}
        className="mb-6 text-lg font-semibold text-blue-700 hover:underline"
      >
        ← Back to scan
      </button>

      <header className="mb-6">
        <h1 className="text-4xl font-bold text-slate-900">Findings</h1>
        <p className="mt-2 font-mono text-lg text-slate-600">
          {session.target}
        </p>
        {session.status && (
          <div className="mt-4">
            <SeverityCounts counts={session.status.severity_counts} />
          </div>
        )}
      </header>

      <div className="mb-8 flex flex-wrap gap-3">
        <button
          type="button"
          onClick={handleExport}
          disabled={exporting || !session.scanId}
          className="rounded-lg bg-slate-900 px-6 py-3 text-lg font-bold text-white hover:bg-slate-700 disabled:opacity-50"
        >
          {exporting ? 'Preparing…' : 'Export report (.md)'}
        </button>
      </div>

      {notice && (
        <div className="mb-6 rounded-lg border border-amber-300 bg-amber-50 px-5 py-4 text-lg text-amber-900">
          {notice}
        </div>
      )}

      {session.findings.length === 0 ? (
        <p className="rounded-xl border border-slate-300 bg-white px-6 py-8 text-lg text-slate-600">
          No findings were returned for this scan. If the scan completed
          with counts above, the backend may not have served the findings
          list — check the backend log.
        </p>
      ) : (
        <>
          <ul className="space-y-4">
            {ranked.map((finding, i) => {
              const key = `ranked-${i}`;
              return (
                <FindingCard
                  key={key}
                  finding={finding}
                  open={openIndex === key}
                  onToggle={() =>
                    setOpenIndex(openIndex === key ? null : key)
                  }
                />
              );
            })}
          </ul>

          {needsVerification.length > 0 && (
            <section className="mt-10">
              <h2 className="text-2xl font-bold text-amber-900">
                Needs verification
              </h2>
              <p className="mt-2 text-lg text-amber-900">
                These findings have weak evidence. They are{' '}
                <strong>not confirmed</strong> and no fix is claimed for
                them. Verify each one before acting on it.
              </p>
              <ul className="mt-4 space-y-4">
                {needsVerification.map((finding, i) => {
                  const key = `verify-${i}`;
                  return (
                    <FindingCard
                      key={key}
                      finding={finding}
                      open={openIndex === key}
                      onToggle={() =>
                        setOpenIndex(openIndex === key ? null : key)
                      }
                    />
                  );
                })}
              </ul>
            </section>
          )}
        </>
      )}
    </div>
  );
}
