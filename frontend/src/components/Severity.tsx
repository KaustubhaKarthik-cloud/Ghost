import type { Severity } from '../api';

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: 'bg-red-100 text-red-800 border-red-300',
  high: 'bg-orange-100 text-orange-800 border-orange-300',
  medium: 'bg-yellow-100 text-yellow-800 border-yellow-300',
  low: 'bg-blue-100 text-blue-800 border-blue-300',
  info: 'bg-slate-100 text-slate-700 border-slate-300',
};

export function SeverityChip({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-block rounded-full border px-3 py-0.5 text-sm font-bold uppercase tracking-wide ${SEVERITY_STYLES[severity]}`}
    >
      {severity}
    </span>
  );
}

export function SeverityCounts({
  counts,
}: {
  counts: Partial<Record<Severity, number>>;
}) {
  const order: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  const total = order.reduce((sum, s) => sum + (counts[s] ?? 0), 0);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="text-lg font-semibold text-slate-900">
        {total} {total === 1 ? 'finding' : 'findings'}
      </span>
      {order.map((sev) => (
        <span
          key={sev}
          className={`rounded-full border px-3 py-0.5 text-sm font-bold ${SEVERITY_STYLES[sev]}`}
        >
          {counts[sev] ?? 0} {sev}
        </span>
      ))}
    </div>
  );
}
