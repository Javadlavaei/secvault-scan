import { useState, type FormEvent } from "react";
import { auditHeaders } from "../api/client";
import type { HeaderAuditResponse } from "../types/security";

const SAMPLE_HEADERS = [
  "Strict-Transport-Security: max-age=31536000; includeSubDomains",
  "X-Content-Type-Options: nosniff",
  "X-Frame-Options: DENY",
  "Set-Cookie: session=abc123; HttpOnly; SameSite=Lax",
].join("\n");

function parseRawHeaders(raw: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const line of raw.split("\n")) {
    const idx = line.indexOf(":");
    if (idx <= 0) {
      continue;
    }
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (key) {
      result[key] = val;
    }
  }
  return result;
}

export function HeadersAuditor() {
  const [raw, setRaw] = useState(SAMPLE_HEADERS);
  const [report, setReport] = useState<HeaderAuditResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleAudit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const data = await auditHeaders(parseRawHeaders(raw));
      setReport(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Audit failed");
    }
  }

  return (
    <div className="panel">
      <div className="panel-head">
        <h2>HTTP Security Header Auditor</h2>
        {report && (
          <span className={`badge grade-${report.grade.toLowerCase()}`}>
            Grade {report.grade} ({report.score}/100)
          </span>
        )}
      </div>
      <form onSubmit={(e) => void handleAudit(e)}>
        <label className="field">
          <span>Response Headers (one per line)</span>
          <textarea
            rows={7}
            value={raw}
            onChange={(e) => setRaw(e.target.value)}
            spellCheck={false}
          />
        </label>
        <div className="actions">
          <button type="submit" className="btn-primary">
            Audit Headers
          </button>
        </div>
      </form>
      {error && <p className="error-text">{error}</p>}
      {report && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Header</th>
                <th>Status</th>
                <th>Score</th>
                <th>Remediation</th>
              </tr>
            </thead>
            <tbody>
              {report.checks.map((c) => (
                <tr key={c.header}>
                  <td className="mono small">{c.header}</td>
                  <td>
                    <span className={`badge st-${c.status}`}>{c.status}</span>
                  </td>
                  <td className="mono small">
                    {c.points}/{c.max_points}
                  </td>
                  <td className="small">{c.remediation || "Configured"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
