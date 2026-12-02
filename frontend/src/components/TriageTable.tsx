import { useState } from "react";
import type { Finding, FindingStatus, Severity } from "../types/security";

interface TriageTableProps {
  findings: Finding[];
  onStatusChange: (findingId: number, status: FindingStatus) => Promise<void>;
}

const SEVERITIES: Array<Severity | "all"> = ["all", "critical", "high", "medium", "low"];

export function TriageTable({ findings, onStatusChange }: TriageTableProps) {
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [busyId, setBusyId] = useState<number | null>(null);

  const visible = findings.filter((f) =>
    severityFilter === "all" ? true : f.severity === severityFilter,
  );

  async function handleChange(id: number, status: FindingStatus) {
    setBusyId(id);
    try {
      await onStatusChange(id, status);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="panel">
      <div className="panel-head">
        <h2>Findings ({visible.length})</h2>
        <div className="pill-row">
          {SEVERITIES.map((sev) => (
            <button
              key={sev}
              type="button"
              className={severityFilter === sev ? "pill active" : "pill"}
              onClick={() => setSeverityFilter(sev)}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {visible.length === 0 ? (
        <p className="muted">No findings match the active filter.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Rule</th>
                <th>Location</th>
                <th>Message &amp; Redacted Snippet</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((f) => (
                <tr key={f.id}>
                  <td>
                    <span className={`badge sev-${f.severity}`}>{f.severity}</span>
                  </td>
                  <td>
                    <div className="mono">{f.rule_id}</div>
                    <div className="muted small">{f.cwe}</div>
                  </td>
                  <td className="mono small">
                    {f.file_path}:{f.line}
                  </td>
                  <td>
                    <div>{f.message}</div>
                    <code className="snippet">{f.snippet}</code>
                  </td>
                  <td>
                    <select
                      value={f.status}
                      disabled={busyId === f.id}
                      onChange={(e) =>
                        void handleChange(f.id, e.target.value as FindingStatus)
                      }
                    >
                      <option value="open">open</option>
                      <option value="suppressed">suppressed</option>
                      <option value="fixed">fixed</option>
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
