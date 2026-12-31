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
  OfficerAccount,
  OfficerRole,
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
const UPLOAD_TIMEOUT_MS = 600_000; // 10 min for large remote multipart uploads (>180 MB)

export type UploadPhase = "uploading" | "processing";

export interface UploadProgressEvent {
  loaded: number;
  total: number;
  percent: number;
  bytesPerSecond: number;
  etaSeconds: number | null;
  phase: UploadPhase;
}

export interface UploadArtifactOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  onProgress?: (progress: UploadProgressEvent) => void;
}

function parseErrorEnvelope(status: number, statusText: string, rawText: string): ErrorEnvelope {
  let env: ErrorEnvelope = {
    error_code: status === 413 ? "FILE_TOO_LARGE" : `HTTP_${status}`,
    message:
      status === 413
        ? "Uploaded file exceeds the server maximum upload size."
        : statusText || "Request failed",
  };
  if (!rawText) return env;
  try {
    const parsed = JSON.parse(rawText) as Partial<ErrorEnvelope> & {
      detail?: string | Array<{ msg?: string; loc?: Array<string | number> }>;
    };
    if (parsed.message || parsed.error_code) {
      env = {
        error_code: parsed.error_code || env.error_code,
        message: parsed.message || env.message,
        case_id: parsed.case_id,
        details: parsed.details,
        trace_id: parsed.trace_id,
      };
    } else if (Array.isArray(parsed.detail) && parsed.detail.length > 0) {
      const summary = parsed.detail
        .map((d) => `${Array.isArray(d.loc) ? d.loc.join(".") : "field"}: ${d.msg ?? "invalid"}`)
        .join("; ");
      env = { error_code: status === 413 ? "FILE_TOO_LARGE" : `HTTP_${status}`, message: summary };
    } else if (typeof parsed.detail === "string" && parsed.detail.trim()) {
      env = {
        error_code: status === 413 ? "FILE_TOO_LARGE" : `HTTP_${status}`,
        message: parsed.detail,
      };
    }
  } catch {
    // keep default error envelope for non-JSON proxy/gateway responses
  }
  return env;
}

function estimateFormDataSize(formData: FormData): number {
  let total = 0;
  formData.forEach((value) => {
    if (typeof value === "string") {
      total += value.length;
    } else {
      total += value.size;
    }
  });
  return total;
}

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
    const rawText = await res.text().catch(() => "");
    throw new AdhikshaApiError(res.status, parseErrorEnvelope(res.status, res.statusText, rawText));
  }
  return (await res.json()) as T;
}

export const api = {
  getHealth: () => apiFetch<HealthResponse>("/api/v1/health"),
  getAdapters: () => apiFetch<{ adapters: AdapterCapability[] }>("/api/v1/adapters"),
  getRuntimeConfig: () => apiFetch<RuntimeConfig>("/api/v1/config/runtime"),
  listOfficers: () => apiFetch<{ items: OfficerAccount[] }>("/api/v1/auth/officers"),
  createOfficer: (body: {
    username: string;
    password: string;
    full_name: string;
    badge_id: string;
    unit_name?: string;
    role: OfficerRole;
  }) =>
    apiFetch<{ officer: OfficerAccount }>("/api/v1/auth/officers", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  updateOfficer: (
    username: string,
    body: { is_active?: boolean; password?: string }
  ) =>
    apiFetch<{ officer: OfficerAccount }>(
      `/api/v1/auth/officers/${encodeURIComponent(username)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }
    ),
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

  uploadArtifact: (
    formData: FormData,
    options?: UploadArtifactOptions
  ): Promise<{ case_id: string; status: string; ledger_seq: number }> => {
    const timeoutMs = options?.timeoutMs ?? UPLOAD_TIMEOUT_MS;
    const onProgress = options?.onProgress;
    const signal = options?.signal;
    const fallbackTotal = estimateFormDataSize(formData);

    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(
          new AdhikshaApiError(499, {
            error_code: "UPLOAD_CANCELLED",
            message: "Upload cancelled by operator.",
          })
        );
        return;
      }

      const xhr = new XMLHttpRequest();
      let settled = false;
      const startTime = performance.now();
      let lastSampleTime = startTime;
      let lastLoaded = 0;
      let smoothedBps = 0;

      const onAbortSignal = () => {
        if (!settled) {
          xhr.abort();
        }
      };

      const cleanup = () => {
        if (signal) {
          signal.removeEventListener("abort", onAbortSignal);
        }
      };

      const settleResolve = (value: { case_id: string; status: string; ledger_seq: number }) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(value);
      };

      const settleReject = (err: Error) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };

      xhr.open("POST", `${PROXY_BASE_URL}/api/v1/cases/upload`, true);
      xhr.withCredentials = true;
      xhr.timeout = timeoutMs;
      xhr.setRequestHeader("Accept", "application/json");

      if (signal) {
        signal.addEventListener("abort", onAbortSignal, { once: true });
      }

      xhr.upload.onprogress = (ev: ProgressEvent) => {
        if (!onProgress) return;
        const now = performance.now();
        const total = ev.lengthComputable && ev.total > 0 ? ev.total : fallbackTotal;
        const loaded = total > 0 ? Math.min(ev.loaded, total) : ev.loaded;
        const dt = (now - lastSampleTime) / 1000;

        if (dt >= 0.08) {
          const deltaBytes = loaded - lastLoaded;
          if (deltaBytes >= 0) {
            const instantBps = deltaBytes / dt;
            const alpha = 0.28;
            smoothedBps = smoothedBps === 0 ? instantBps : alpha * instantBps + (1 - alpha) * smoothedBps;
          }
          lastSampleTime = now;
          lastLoaded = loaded;
        } else if (smoothedBps === 0) {
          const elapsed = (now - startTime) / 1000;
          if (elapsed > 0.05 && loaded > 0) {
            smoothedBps = loaded / elapsed;
          }
        }

        const isDoneSending = total > 0 && loaded >= total;
        const percent = total > 0 ? Math.min(100, Math.round((loaded / total) * 1000) / 10) : 0;
        const remaining = total > 0 ? Math.max(0, total - loaded) : 0;
        const etaSeconds = isDoneSending
          ? 0
          : smoothedBps > 0 && total > 0
            ? remaining / smoothedBps
            : null;

        onProgress({
          loaded,
          total,
          percent,
          bytesPerSecond: smoothedBps,
          etaSeconds,
          phase: isDoneSending ? "processing" : "uploading",
        });
      };

      xhr.upload.onload = () => {
        if (!onProgress) return;
        const elapsed = Math.max(0.001, (performance.now() - startTime) / 1000);
        const finalTotal = fallbackTotal > lastLoaded ? fallbackTotal : lastLoaded;
        onProgress({
          loaded: finalTotal,
          total: finalTotal,
          percent: 100,
          bytesPerSecond: smoothedBps || (finalTotal > 0 ? finalTotal / elapsed : 0),
          etaSeconds: 0,
          phase: "processing",
        });
      };

      xhr.onload = () => {
        const rawText = xhr.responseText ?? "";
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            const parsed = JSON.parse(rawText) as {
              case_id: string;
              status: string;
              ledger_seq: number;
            };
            settleResolve(parsed);
          } catch {
            settleReject(
              new AdhikshaApiError(502, {
                error_code: "INVALID_RESPONSE",
                message: "Server returned an unexpected non-JSON response.",
              })
            );
          }
          return;
        }
        settleReject(
          new AdhikshaApiError(xhr.status, parseErrorEnvelope(xhr.status, xhr.statusText, rawText))
        );
      };

      xhr.onerror = () => {
        settleReject(
          new AdhikshaApiError(0, {
            error_code: "NETWORK_ERROR",
            message: "Network error during upload. Check connectivity and try again.",
          })
        );
      };

      xhr.ontimeout = () => {
        settleReject(
          new AdhikshaApiError(408, {
            error_code: "REQUEST_TIMEOUT",
            message: `Upload timed out after ${Math.round(timeoutMs / 1000)}s.`,
          })
        );
      };

      xhr.onabort = () => {
        settleReject(
          new AdhikshaApiError(499, {
            error_code: "UPLOAD_CANCELLED",
            message: "Upload cancelled by operator.",
          })
        );
      };

      xhr.send(formData);
    });
  },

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
