"use client";

import { useEffect, useState } from "react";
import { ChevronDown, Cpu, Database, FlaskConical, Plug, Shield } from "lucide-react";

import { api } from "@/lib/api";
import type { AdapterCapability, HealthResponse, RuntimeConfig } from "@/lib/types";
import { useAuth } from "@/components/auth/AuthContext";
import { SafeDemoGallery } from "@/components/intake/SafeDemoGallery";
import { OfficerManagementPanel } from "@/components/settings/OfficerManagementPanel";
import { StatusChip } from "@/components/ui/StatusChip";

export default function SettingsPage() {
  const { officer } = useAuth();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [runtime, setRuntime] = useState<RuntimeConfig | null>(null);
  const [adapters, setAdapters] = useState<AdapterCapability[]>([]);

  useEffect(() => {
    const load = async () => {
      try {
        const [h, r, a] = await Promise.all([
          api.getHealth(),
          api.getRuntimeConfig(),
          api.getAdapters(),
        ]);
        setHealth(h);
        setRuntime(r);
        setAdapters(a.adapters);
      } catch {
        // ignore if offline
      }
    };
    void load();
  }, []);

  return (
    <div className="mx-auto max-w-[1440px] space-y-4">
      <div>
        <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.22em] text-cyanIntel">
          System Diagnostics &amp; Agency Extensibility
        </p>
        <h1 className="text-xl font-semibold tracking-tight text-slate-100">
          Adapters &amp; Runtime Control Center
        </h1>
      </div>

      {/* Diagnostic Cards */}
      <section className="grid gap-3 md:grid-cols-3">
        <div className="rounded-md border border-hairline bg-panel p-4">
          <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-cyanIntel">
            <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
            LLM Router
          </div>
          <dl className="mt-2.5 space-y-1.5 font-mono text-xs">
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Provider</dt>
              <dd className="text-slate-100">{runtime?.llm_provider ?? "—"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Model</dt>
              <dd className="truncate text-slate-100">{runtime?.llm_model ?? "—"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">OCR Backend</dt>
              <dd className="text-slate-100">{runtime?.ocr_backend ?? "—"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">PDF Renderer</dt>
              <dd className={health?.pdf_renderer_active === "reportlab_fallback" ? "text-amberWarn" : "text-emeraldOk"}>
                {health?.pdf_renderer_active === "weasyprint"
                  ? "WeasyPrint"
                  : health?.pdf_renderer_active === "reportlab_fallback"
                    ? "ReportLab (fallback)"
                    : "—"}
              </dd>
            </div>
          </dl>
        </div>

        <div className="rounded-md border border-hairline bg-panel p-4">
          <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-violetSyn">
            <Database className="h-3.5 w-3.5" aria-hidden="true" />
            Persistence &amp; Graph
          </div>
          <dl className="mt-2.5 space-y-1.5 font-mono text-xs">
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Graph Backend</dt>
              <dd className="text-slate-100">{health?.graph_backend ?? "—"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Ledger / WS Fanout</dt>
              <dd className="text-slate-100">
                {runtime?.ledger_backend ?? "—"} / {health?.ws_fanout_backend ?? runtime?.ws_fanout_backend ?? "—"}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Ed25519 Anchor</dt>
              <dd className={health?.ledger_anchor_valid === false ? "text-crimsonCrit" : "text-slate-100"}>
                {health?.ledger_anchor_valid === true
                  ? "Verified"
                  : health?.ledger_anchor_valid === false
                    ? "MISMATCH"
                    : runtime?.ledger_anchor_configured
                      ? "Key Ready"
                      : "Ephemeral"}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Max Pivot Depth</dt>
              <dd className="tabular-nums text-slate-100">{runtime?.max_pivot_depth ?? "—"}</dd>
            </div>
          </dl>
        </div>

        <div className="rounded-md border border-hairline bg-panel p-4">
          <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-emeraldOk">
            <Shield className="h-3.5 w-3.5" aria-hidden="true" />
            Security &amp; Compliance
          </div>
          <dl className="mt-2.5 space-y-1.5 font-mono text-xs">
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">MCP Transport</dt>
              <dd className={health?.mcp_transport === "http" ? "text-emeraldOk" : "text-amberWarn"}>
                {health?.mcp_transport ?? runtime?.mcp_transport ?? "—"}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">HITL Gates</dt>
              <dd className="text-slate-100">{runtime?.hitl_enabled ? "Enabled (per-hop)" : "Disabled"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Docker Sandbox</dt>
              <dd className="text-slate-100">
                {health?.sandbox_docker_available ? "Available" : "Unavailable"}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Auth / RBAC</dt>
              <dd className="text-slate-100">
                {runtime?.auth_mode === "required"
                  ? "JWT + RBAC Enforced"
                  : runtime?.auth_enabled
                    ? "Enforced"
                    : "Local Demo Mode"}
              </dd>
            </div>
          </dl>
        </div>
      </section>

      {/* Admin-only Officer Management Panel */}
      {officer?.role === "admin" && <OfficerManagementPanel />}

      {/* Plug-and-Play MCP Adapter Matrix */}
      <section className="overflow-hidden rounded-md border border-hairline bg-panel">
        <div className="flex items-center justify-between border-b border-hairline px-4 py-3">
          <div className="flex items-center gap-2">
            <Plug className="h-4 w-4 text-cyanIntel" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-100">
              Plug-and-Play FastMCP Adapter Matrix
            </h2>
          </div>
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Zero secret values exposed
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-hairline bg-obsidian/90 font-mono text-[10px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Adapter Name</th>
                <th className="px-4 py-2.5">MCP Server</th>
                <th className="px-4 py-2.5">Protocol Interface</th>
                <th className="px-4 py-2.5">Mode</th>
                <th className="px-4 py-2.5">Legal Authority</th>
                <th className="px-4 py-2.5">Configured Keys</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {adapters.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center font-mono text-slate-500">
                    Waiting for FastAPI backend `/api/v1/adapters` response…
                  </td>
                </tr>
              ) : (
                adapters.map((a) => (
                  <tr key={`${a.server}-${a.name}`} className="hover:bg-elevated/50">
                    <td className="px-4 py-2.5 font-mono font-semibold text-slate-100">{a.name}</td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-cyanIntel">{a.server}</td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300">{a.interface}</td>
                    <td className="px-4 py-2.5">
                      <StatusChip status={a.provider_mode} size="xs" />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[10px] uppercase text-slate-300">
                      {a.requires_legal_authority ? "Sec 94 BNSS Req." : "Standard"}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[10px] text-slate-400">
                      {a.configured_keys_present.length > 0
                        ? a.configured_keys_present.join(", ")
                        : "None (mock/free)"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Collapsed Training & Simulation Sandbox Accordion (strictly hidden unless EXECUTION_MODE=demo) */}
      {runtime?.execution_mode === "demo" && (
        <details className="group overflow-hidden rounded-md border border-hairline bg-panel">
          <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 text-sm font-medium text-slate-200 transition-colors hover:bg-elevated">
            <div className="flex items-center gap-2.5">
              <FlaskConical className="h-4 w-4 text-amberWarn" aria-hidden="true" />
              <span>Training &amp; Simulation Sandbox</span>
              <span className="rounded border border-hairline bg-obsidian px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
                EXECUTION_MODE=demo
              </span>
            </div>
            <ChevronDown
              className="h-4 w-4 text-slate-400 transition-transform group-open:rotate-180"
              aria-hidden="true"
            />
          </summary>
          <div className="border-t border-hairline p-4">
            <SafeDemoGallery />
          </div>
        </details>
      )}
    </div>
  );
}
