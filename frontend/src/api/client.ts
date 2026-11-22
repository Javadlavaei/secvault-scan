import type {
  Finding,
  FindingStatus,
  HeaderAuditResponse,
  HealthResponse,
  ScanDetail,
  ScanSummary,
} from "../types/security";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    const body = await res.text();
    throw new Error(body || `Request failed with ${res.status}`);
  }
  return (await res.json()) as T;
}

export function fetchHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/health");
}

export async function listScans(): Promise<ScanSummary[]> {
  const data = await requestJson<{ scans: ScanSummary[] }>("/api/v1/scans");
  return data.scans;
}

export function fetchScan(scanId: number): Promise<ScanDetail> {
  return requestJson<ScanDetail>(`/api/v1/scans/${scanId}`);
}

export function scanSnippet(payload: {
  code: string;
  filename: string;
  language: string;
}): Promise<ScanDetail> {
  return requestJson<ScanDetail>("/api/v1/scans/snippet", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function seedDemoScan(): Promise<ScanDetail> {
  return requestJson<ScanDetail>("/api/v1/demo/seed", { method: "POST" });
}

export function updateFindingStatus(
  findingId: number,
  status: FindingStatus,
): Promise<Finding> {
  return requestJson<Finding>(`/api/v1/findings/${findingId}`, {
    method: "PATCH",
    body: JSON.stringify({ status }),
  });
}

export function fetchSarif(scanId: number): Promise<Record<string, unknown>> {
  return requestJson<Record<string, unknown>>(`/api/v1/scans/${scanId}/sarif`);
}

export function auditHeaders(
  headers: Record<string, string>,
): Promise<HeaderAuditResponse> {
  return requestJson<HeaderAuditResponse>("/api/v1/audit/headers", {
    method: "POST",
    body: JSON.stringify({ headers }),
  });
}
