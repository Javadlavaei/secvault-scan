import { useEffect, useState } from "react";
import {
  fetchHealth,
  fetchSarif,
  fetchScan,
  listScans,
  scanSnippet,
  seedDemoScan,
  updateFindingStatus,
} from "./api/client";
import { HeadersAuditor } from "./components/HeadersAuditor";
import { SnippetScanner } from "./components/SnippetScanner";
import { TriageTable } from "./components/TriageTable";
import type {
  FindingStatus,
  HealthResponse,
  ScanDetail,
  ScanSummary,
} from "./types/security";

export function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [activeScan, setActiveScan] = useState<ScanDetail | null>(null);
  const [tab, setTab] = useState<"triage" | "headers">("triage");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        const [h, list] = await Promise.all([fetchHealth(), listScans()]);
        setHealth(h);
        setScans(list);
        if (list.length > 0) {
          setActiveScan(await fetchScan(list[0].id));
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to connect to API");
      }
    })();
  }, []);

  async function refreshList(selected?: ScanDetail) {
    const list = await listScans();
    setScans(list);
    if (selected) {
      setActiveScan(selected);
    }
  }

  async function handleScan(payload: {
    code: string;
    filename: string;
    language: string;
  }) {
    setBusy(true);
    setError(null);
    try {
      const detail = await scanSnippet(payload);
      await refreshList(detail);
      setTab("triage");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleSeedDemo() {
    setBusy(true);
    setError(null);
    try {
      const detail = await seedDemoScan();
      await refreshList(detail);
      setTab("triage");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Demo seed failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleSelectScan(scanId: number) {
    setError(null);
    try {
      setActiveScan(await fetchScan(scanId));
      setTab("triage");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan");
    }
  }

  async function handleStatusChange(findingId: number, status: FindingStatus) {
    const updated = await updateFindingStatus(findingId, status);
    setActiveScan((prev) =>
      prev
        ? {
            ...prev,
            findings: prev.findings.map((f) => (f.id === findingId ? updated : f)),
          }
        : prev,
    );
  }

  async function handleExportSarif() {
    if (!activeScan) {
      return;
    }
    const report = await fetchSarif(activeScan.id);
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/sarif+json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `secvault-scan-${activeScan.id}.sarif`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="shell">
      <header className="topbar">
        <div>
          <h1>secvault-scan</h1>
          <p className="muted small">
            Secret detection, Python AST SAST, HTTP header auditing &amp; SARIF 2.1.0 triage
          </p>
        </div>
        <div className="topbar-meta">
          {health && (
            <span className="badge engine-pill">
              engine: {health.engine} ({health.core_version})
            </span>
          )}
          <button
            type="button"
            className={tab === "triage" ? "pill active" : "pill"}
            onClick={() => setTab("triage")}
          >
            Scanner &amp; Triage
          </button>
          <button
            type="button"
            className={tab === "headers" ? "pill active" : "pill"}
            onClick={() => setTab("headers")}
          >
            Header Auditor
          </button>
        </div>
      </header>

      {error && <div className="banner-error">{error}</div>}

      {tab === "headers" ? (
        <main className="single-col">
          <HeadersAuditor />
        </main>
      ) : (
        <main className="grid">
          <section className="stack">
            <SnippetScanner
              busy={busy}
              onScan={handleScan}
              onSeedDemo={handleSeedDemo}
            />
            <div className="panel">
              <div className="panel-head">
                <h2>Recent Scans ({scans.length})</h2>
              </div>
              {scans.length === 0 ? (
                <p className="muted small">Run a snippet scan or load the demo sample.</p>
              ) : (
                <ul className="scan-list">
                  {scans.map((s) => (
                    <li key={s.id}>
                      <button
                        type="button"
                        className={activeScan?.id === s.id ? "scan-item active" : "scan-item"}
                        onClick={() => void handleSelectScan(s.id)}
                      >
                        <span className="mono small">
                          #{s.id} {s.target}
                        </span>
                        <span className="small muted">
                          {s.total_findings} findings · {s.duration_ms} ms
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>

          <section className="stack">
            {activeScan ? (
              <>
                <div className="stats-bar">
                  <div className="stat">
                    <span>Critical</span>
                    <strong className="text-crit">{activeScan.critical_count}</strong>
                  </div>
                  <div className="stat">
                    <span>High</span>
                    <strong className="text-high">{activeScan.high_count}</strong>
                  </div>
                  <div className="stat">
                    <span>Medium</span>
                    <strong className="text-med">{activeScan.medium_count}</strong>
                  </div>
                  <div className="stat">
                    <span>Duration</span>
                    <strong>{activeScan.duration_ms} ms</strong>
                  </div>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => void handleExportSarif()}
                  >
                    Export SARIF 2.1.0
                  </button>
                </div>
                <TriageTable
                  findings={activeScan.findings}
                  onStatusChange={handleStatusChange}
                />
              </>
            ) : (
              <div className="panel">
                <h2>No active scan selected</h2>
                <p className="muted">
                  Submit a source snippet on the left or click &ldquo;Load Demo Scan&rdquo;
                  to inspect redacted secrets, AST findings, and SARIF export.
                </p>
              </div>
            )}
          </section>
        </main>
      )}
    </div>
  );
}
