import type {
  ActionPlanResponse,
  AdapterCapability,
  CaseDetail,
  CaseSummary,
  DataGapItem,
  DraftLegalNotice,
  ErrorEnvelope,
  GraphResponse,
  HealthResponse,
  IOCRecord,
  LedgerEntry,
  LedgerVerificationResult,
  NodeDetailResponse,
  OSINTPivotResult,
  REReportResponse,
  RuntimeConfig,
  SyndicateCluster,
} from "./types";

// All browser requests route through the same-origin Next.js BFF proxy (/api/proxy/*)
// using HttpOnly, SameSite=Strict session cookies — zero API keys in client bundles.
export const PROXY_BASE_URL = "/api/proxy";

export function getWsBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_WS_BASE_URL?.trim();
  if (configured) return configured.replace(/\/$/, "");
  if (typeof window !== "undefined") {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const host = window.location.hostname;
    if (host === "localhost" || host === "127.0.0.1") {
      return `${proto}//${host}:8000`;
    }
    return `${proto}//${window.location.host}`;
  }
  return "ws://localhost:8000";
}

export class AdhikshaApiError extends Error {
  status: number;
  errorCode: string;
  caseId?: string | null;

  constructor(status: number, envelope: ErrorEnvelope) {
    super(envelope.message || `Request failed (${status})`);
    this.name = "AdhikshaApiError";
    this.status = status;
    this.errorCode = envelope.error_code || `HTTP_${status}`;
    this.caseId = envelope.case_id;
  }
}

function buildHeaders(extra?: HeadersInit): HeadersInit {
  const headers: Record<string, string> = {};
  if (extra && typeof extra === "object" && !Array.isArray(extra)) {
    Object.assign(headers, extra);
  }
  return headers;
}

const DEFAULT_TIMEOUT_MS = 20_000;
const LONG_TIMEOUT_MS = 120_000;

async function apiFetch<T>(
  path: string,
  init?: RequestInit,
  timeoutMs: number = DEFAULT_TIMEOUT_MS
): Promise<T> {
  const url = `${PROXY_BASE_URL}${path}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res: Response;
  try {
    res = await fetch(url, {
      ...init,
      signal: init?.signal ?? controller.signal,
      cache: "no-store",
      credentials: "same-origin",
      headers: buildHeaders(init?.headers),
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new AdhikshaApiError(408, {
        error_code: "REQUEST_TIMEOUT",
        message: `Request timed out after ${Math.round(timeoutMs / 1000)}s.`,
      });
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
  if (!res.ok) {
    let env: ErrorEnvelope = {
      error_code: `HTTP_${res.status}`,
      message: res.statusText || "Request failed",
    };
    try {
      const parsed = (await res.json()) as Partial<ErrorEnvelope>;
      if (parsed.message || parsed.error_code) {
        env = {
          error_code: parsed.error_code || env.error_code,
          message: parsed.message || env.message,
          case_id: parsed.case_id,
          details: parsed.details,
          trace_id: parsed.trace_id,
        };
      }
    } catch {
      // keep default error envelope
    }
    throw new AdhikshaApiError(res.status, env);
  }
  return (await res.json()) as T;
}

export const api = {
  getHealth: () => apiFetch<HealthResponse>("/api/v1/health"),
  getAdapters: () => apiFetch<{ adapters: AdapterCapability[] }>("/api/v1/adapters"),
  getRuntimeConfig: () => apiFetch<RuntimeConfig>("/api/v1/config/runtime"),
  issueWsTicket: (caseId: string) =>
    apiFetch<{ ticket: string; case_id: string; expires_in: number }>("/api/v1/ws-ticket", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ case_id: caseId }),
    }),

  listCases: (params?: {
    status?: string;
    unit?: string;
    priority?: string;
    sortBy?: string;
    includeArchived?: boolean;
    limit?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.status) sp.set("status", params.status);
    if (params?.unit) sp.set("unit", params.unit);
    if (params?.priority) sp.set("priority", params.priority);
    if (params?.sortBy) sp.set("sort_by", params.sortBy);
    if (params?.includeArchived) sp.set("include_archived", "true");
    sp.set("limit", String(params?.limit ?? 100));
    return apiFetch<{ items: CaseSummary[]; total: number; limit: number; offset: number }>(
      `/api/v1/cases?${sp.toString()}`
    );
  },

  getCase: (caseId: string) => apiFetch<CaseDetail>(`/api/v1/cases/${encodeURIComponent(caseId)}`),

  createCase: (body: {
    title?: string;
    complaint_text?: string;
    seed_url?: string | null;
    seed_iocs?: Array<{ type: string; value: string }>;
    officer_id?: string;
    investigating_unit?: string;
    priority?: "critical" | "high" | "normal" | "low";
    auto_run?: boolean;
  }) =>
    apiFetch<{ case_id: string; status: string; ledger_seq: number }>("/api/v1/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),

  uploadArtifact: async (formData: FormData) =>
    apiFetch<{ case_id: string; status: string; ledger_seq: number }>(
      "/api/v1/cases/upload",
      {
        method: "POST",
        body: formData,
      },
      LONG_TIMEOUT_MS
    ),

  loadDemoFixture: (fixtureId: string, autoRun = true) =>
    apiFetch<{ case_id: string; fixture_id: string; status: string }>(
      `/api/v1/cases/demo/${encodeURIComponent(fixtureId)}?auto_run=${autoRun ? "true" : "false"}`,
      { method: "POST" }
    ),

  loadAllDemoSyndicate: (autoRun = true) =>
    apiFetch<{ case_ids: string[]; auto_run: boolean }>(
      `/api/v1/cases/demo/load-all-syndicate?auto_run=${autoRun ? "true" : "false"}`,
      { method: "POST" }
    ),

  runCase: (caseId: string, maxPivotDepth?: number) =>
    apiFetch<{ case_id: string; status: string; ws_url: string }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/run`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(maxPivotDepth ? { max_pivot_depth: maxPivotDepth } : {}),
      }
    ),

  recoverResumeCase: (caseId: string) =>
    apiFetch<{ case_id: string; status: string }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/recover-resume`,
      { method: "POST" }
    ),

  resumeHitl: (
    caseId: string,
    body: {
      gate_name: "osint_approval_gate" | "legal_notice_approval_gate";
      decision: "approve" | "approve_partial" | "skip";
      approved_item_ids?: string[];
      osint_hop_approval_scope?: "depth_0_only" | "up_to_max_depth";
      officer_id: string;
      note?: string;
    }
  ) =>
    apiFetch<{ case_id: string; gate_name: string; decision: string; status: string; ledger_seq: number }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/resume`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }
    ),

  cancelCase: (caseId: string) =>
    apiFetch<{ case_id: string; status: string }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/cancel`,
      { method: "POST" }
    ),

  archiveCase: (caseId: string) =>
    apiFetch<{ case_id: string; archived: boolean }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}`,
      { method: "DELETE" }
    ),

  getCaseIocs: (caseId: string, iocType?: string) => {
    const sp = new URLSearchParams();
    if (iocType) sp.set("ioc_type", iocType);
    sp.set("limit", "500");
    return apiFetch<{ case_id: string; total: number; items: IOCRecord[] }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/iocs?${sp.toString()}`
    );
  },

  getReReport: (caseId: string) =>
    apiFetch<REReportResponse>(`/api/v1/cases/${encodeURIComponent(caseId)}/re-report`),

  getOsintPivots: (caseId: string) =>
    apiFetch<{ case_id: string; total: number; items: OSINTPivotResult[]; data_gaps: DataGapItem[] }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/osint-pivots`
    ),

  getCaseGraph: (caseId: string, hops = 2, excludeSupernodes = true) =>
    apiFetch<GraphResponse>(
      `/api/v1/graph/cases/${encodeURIComponent(caseId)}?hops=${hops}&exclude_supernodes=${excludeSupernodes}`
    ),

  getGlobalGraph: (excludeSupernodes = true, limitNodes = 300) =>
    apiFetch<GraphResponse>(
      `/api/v1/graph/global?exclude_supernodes=${excludeSupernodes}&limit_nodes=${limitNodes}`
    ),

  getNodeDetail: (nodeId: string) =>
    apiFetch<NodeDetailResponse>(`/api/v1/graph/nodes/${encodeURIComponent(nodeId)}`),

  listSyndicates: () => apiFetch<{ items: SyndicateCluster[] }>("/api/v1/syndicates"),

  getActionPlan: (caseId: string) =>
    apiFetch<ActionPlanResponse>(`/api/v1/cases/${encodeURIComponent(caseId)}/action-plan`),

  listLegalNotices: (caseId: string) =>
    apiFetch<{ items: DraftLegalNotice[] }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/legal-notices`
    ),

  approveLegalNotice: (
    caseId: string,
    noticeId: string,
    body: { officer_name: string; officer_badge_id: string; station_name: string }
  ) =>
    apiFetch<{
      notice_id: string;
      approved_by_officer: string;
      officer_badge_id: string;
      station_name: string;
      approved_at_utc: string;
      ledger_entry_hash: string;
    }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/legal-notices/${encodeURIComponent(noticeId)}/approve`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }
    ),

  getCaseLedger: (caseId: string, limit = 250) =>
    apiFetch<{ items: LedgerEntry[]; total: number; head_hash: string }>(
      `/api/v1/ledger/cases/${encodeURIComponent(caseId)}?limit=${limit}`
    ),

  verifyLedger: (caseId?: string) => {
    const sp = caseId ? `?case_id=${encodeURIComponent(caseId)}` : "";
    return apiFetch<LedgerVerificationResult>(`/api/v1/ledger/verify${sp}`);
  },

  artifactDownloadUrl: (caseId: string, artifactId: string) =>
    `${PROXY_BASE_URL}/api/v1/cases/${encodeURIComponent(caseId)}/artifacts/${encodeURIComponent(artifactId)}/download`,

  reportUrl: (caseId: string, format: "pdf" | "json" | "stix") =>
    `${PROXY_BASE_URL}/api/v1/cases/${encodeURIComponent(caseId)}/report/${format}`,

  downloadReport: async (caseId: string, format: "pdf" | "json" | "stix") => {
    const url = `${PROXY_BASE_URL}/api/v1/cases/${encodeURIComponent(caseId)}/report/${format}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), LONG_TIMEOUT_MS);
    let res: Response;
    try {
      res = await fetch(url, { credentials: "same-origin", signal: controller.signal });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        throw new AdhikshaApiError(408, {
          error_code: "REQUEST_TIMEOUT",
          message: `Report download timed out after ${Math.round(LONG_TIMEOUT_MS / 1000)}s.`,
        });
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
    if (!res.ok) {
      let msg = `${format.toUpperCase()} report is not ready yet.`;
      try {
        const parsed = (await res.json()) as Partial<ErrorEnvelope>;
        if (parsed.message) msg = parsed.message;
      } catch {
        // ignore
      }
      throw new AdhikshaApiError(res.status, { error_code: `HTTP_${res.status}`, message: msg });
    }
    const blob = await res.blob();
    const ext = format === "stix" ? "stix.json" : format;
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = `${caseId}_forensic_report.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },
};
