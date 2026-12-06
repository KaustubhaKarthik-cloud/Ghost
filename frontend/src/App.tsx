import { useState } from 'react';
import ScanScreen, { EMPTY_SESSION } from './components/ScanScreen';
import FindingsDashboard from './components/FindingsDashboard';
import type { ScanSession } from './api';

type View = 'scan' | 'findings';

export default function App() {
  const [view, setView] = useState<View>('scan');
  const [session, setSession] = useState<ScanSession>(EMPTY_SESSION);

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {view === 'scan' ? (
        <ScanScreen
          session={session}
          onSessionChange={setSession}
          onViewFindings={() => setView('findings')}
        />
      ) : (
        <FindingsDashboard
          session={session}
          onBack={() => setView('scan')}
        />
      )}
      <footer className="mx-auto max-w-3xl px-6 pb-8 text-base text-slate-500">
        Ghost scans only targets you own or have permission to test —
        localhost and your own domains. Non-destructive checks only: no
        exploits, no brute force, no denial of service.
      </footer>
    </div>
  );
}
