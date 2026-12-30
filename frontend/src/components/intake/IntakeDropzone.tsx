"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import {
  CheckCircle2,
  FileCode2,
  FileText,
  Image as ImageIcon,
  Loader2,
  ShieldCheck,
  Upload,
  X,
} from "lucide-react";

import { useAuth } from "@/components/auth/AuthContext";
import { AdhikshaApiError, api, type UploadProgressEvent } from "@/lib/api";
import { computeSha256Hex, formatBytes } from "@/lib/utils";
import { HashPill } from "@/components/ui/HashPill";
import { useToast } from "@/components/ui/ToastProvider";

type IntakePhase =
  | "idle"
  | "hashing"
  | "uploading"
  | "processing"
  | "complete"
  | "cancelled"
  | "error";

function formatTransferBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatSpeed(bytesPerSecond: number): string {
  if (!Number.isFinite(bytesPerSecond) || bytesPerSecond <= 0) return "—";
  if (bytesPerSecond < 1024 * 1024) return `${(bytesPerSecond / 1024).toFixed(1)} KB/s`;
  return `${(bytesPerSecond / (1024 * 1024)).toFixed(1)} MB/s`;
}

function formatEta(etaSeconds: number | null): string {
  if (etaSeconds === null || !Number.isFinite(etaSeconds)) return "calculating…";
  if (etaSeconds <= 0) return "0s";
  const rounded = Math.ceil(etaSeconds);
  if (rounded < 60) return `~${rounded}s`;
  const hrs = Math.floor(rounded / 3600);
  const mins = Math.floor((rounded % 3600) / 60);
  const secs = rounded % 60;
  const mm = String(mins).padStart(2, "0");
  const ss = String(secs).padStart(2, "0");
  return hrs > 0 ? `${hrs}:${mm}:${ss}` : `${mm}:${ss}`;
}

export function IntakeDropzone() {
  const router = useRouter();
  const { notify } = useToast();
  const { officer, authenticated } = useAuth();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const abortControllerRef = useRef<AbortController | null>(null);
  const hashSeqRef = useRef(0);

  const [dragging, setDragging] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [sha256, setSha256] = useState<string>("");
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [complaintText, setComplaintText] = useState("");
  const [officerId, setOfficerId] = useState("IO-CYBERDOME-01");
  const [unitName, setUnitName] = useState("Cyber Crime Police Station");
  const [priority, setPriority] = useState("high");
  const [phase, setPhase] = useState<IntakePhase>("idle");
  const [progress, setProgress] = useState<UploadProgressEvent | null>(null);
  const [error, setError] = useState<string | null>(null);

  const isBusy = phase === "uploading" || phase === "processing" || phase === "complete";
  const isHashing = phase === "hashing";

  const effectiveOfficerId =
    authenticated && officer ? officer.ledger_actor_id : officerId.trim() || "operator_local";

  useEffect(() => {
    return () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
    };
  }, []);

  const handleFile = async (selected: File) => {
    if (isBusy) return;
    setError(null);
    setProgress(null);
    const ext = selected.name.split(".").pop()?.toLowerCase() ?? "";
    if (!["apk", "pdf", "png", "jpg", "jpeg", "webp"].includes(ext)) {
      setError(`Unsupported file extension ".${ext}". Allowed: .apk, .pdf, .png, .jpg, .jpeg, .webp`);
      return;
    }

    const seq = ++hashSeqRef.current;
    setFile(selected);
    setSha256("computing…");
    setPhase("hashing");

    if (previewUrl) URL.revokeObjectURL(previewUrl);
    if (["png", "jpg", "jpeg", "webp"].includes(ext)) {
      setPreviewUrl(URL.createObjectURL(selected));
    } else {
      setPreviewUrl(null);
    }

    try {
      const digest = await computeSha256Hex(selected);
      if (hashSeqRef.current !== seq) return;
      setSha256(digest);
      setPhase("idle");
    } catch {
      if (hashSeqRef.current !== seq) return;
      setSha256("unavailable");
      setPhase("idle");
    }
  };

  const handleCancelUpload = () => {
    abortControllerRef.current?.abort();
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError("Select or drop an APK, PDF, or screenshot image first.");
      return;
    }
    if (isHashing || isBusy) return;

    const controller = new AbortController();
    abortControllerRef.current = controller;

    setError(null);
    setPhase("uploading");
    setProgress({
      loaded: 0,
      total: file.size,
      percent: 0,
      bytesPerSecond: 0,
      etaSeconds: null,
      phase: "uploading",
    });

    try {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("title", title.trim() || `Artifact: ${file.name}`);
      fd.append("complaint_text", complaintText.trim());
      fd.append("investigating_unit", unitName.trim() || "Cyber Crime Police Station");
      fd.append("priority", priority);
      fd.append("officer_id", effectiveOfficerId);
      fd.append("auto_run", "true");

      const res = await api.uploadArtifact(fd, {
        signal: controller.signal,
        onProgress: (ev) => {
          setProgress(ev);
          setPhase(ev.phase === "processing" ? "processing" : "uploading");
        },
      });

      setProgress((prev) => ({
        loaded: prev?.total || file.size,
        total: prev?.total || file.size,
        percent: 100,
        bytesPerSecond: prev?.bytesPerSecond ?? 0,
        etaSeconds: 0,
        phase: "processing",
      }));
      setPhase("complete");
      notify({
        kind: "success",
        title: `Case ${res.case_id} vaulted`,
        description: `SHA-256 recorded at ledger seq #${res.ledger_seq}.`,
      });
      router.push(`/cases/${encodeURIComponent(res.case_id)}`);
    } catch (err) {
      if (err instanceof AdhikshaApiError && err.errorCode === "UPLOAD_CANCELLED") {
        setPhase("cancelled");
        setProgress(null);
        notify({
          kind: "info",
          title: "Upload cancelled",
          description: "Evidence transfer was aborted before vaulting.",
        });
        return;
      }
      const msg = err instanceof Error ? err.message : "Upload failed.";
      setPhase("error");
      setError(msg);
      notify({ kind: "error", title: "Evidence intake failed", description: msg });
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
      }
    }
  };

  const isApk = file?.name.toLowerCase().endsWith(".apk");
  const isImg = Boolean(previewUrl);
  const showProgressPanel =
    phase === "hashing" ||
    phase === "uploading" ||
    phase === "processing" ||
    phase === "complete" ||
    phase === "cancelled";

  const clampedPercent =
    phase === "complete" || phase === "processing"
      ? 100
      : Math.max(0, Math.min(100, progress?.percent ?? 0));

  const phaseLabel =
    phase === "hashing"
      ? "Computing SHA-256…"
      : phase === "uploading"
        ? "Uploading…"
        : phase === "processing"
          ? "Vaulting & hashing on server…"
          : phase === "complete"
            ? "Complete"
            : phase === "cancelled"
              ? "Cancelled"
              : "";

  const totalDisplayBytes =
    progress && progress.total > 0 ? progress.total : (file?.size ?? 0);
  const loadedDisplayBytes =
    phase === "complete" || phase === "processing"
      ? totalDisplayBytes
      : (progress?.loaded ?? 0);

  return (
    <form onSubmit={handleSubmit} className="space-y-3 rounded-md border border-hairline bg-panel p-4">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-slate-100">Evidence Vault Dropzone</h2>
        <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
          APK · PDF · Screenshot OCR
        </span>
      </div>

      <div
        role="button"
        tabIndex={isBusy ? -1 : 0}
        aria-disabled={isBusy}
        onKeyDown={(e) => {
          if (isBusy) return;
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            inputRef.current?.click();
          }
        }}
        onClick={() => {
          if (!isBusy) inputRef.current?.click();
        }}
        onDragOver={(e) => {
          e.preventDefault();
          if (!isBusy) setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          if (isBusy) return;
          const dropped = e.dataTransfer.files?.[0];
          if (dropped) void handleFile(dropped);
        }}
        className={`flex min-h-[126px] flex-col items-center justify-center rounded border border-dashed p-4 text-center transition-colors ${
          isBusy
            ? "cursor-not-allowed border-slate-700/70 bg-obsidian/60 opacity-90"
            : dragging
              ? "cursor-pointer border-cyanIntel bg-cyanIntel/10"
              : "cursor-pointer border-slate-700 bg-obsidian/80 hover:border-cyanIntel/60 hover:bg-obsidian"
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          disabled={isBusy}
          accept=".apk,.pdf,.png,.jpg,.jpeg,.webp"
          className="hidden"
          onChange={(e) => {
            const picked = e.target.files?.[0];
            if (picked) void handleFile(picked);
          }}
        />
        {!file ? (
          <>
            <Upload className="mb-1.5 h-6 w-6 text-cyanIntel" aria-hidden="true" />
            <p className="text-xs font-medium text-slate-200">
              Drop APK, complaint PDF, or WhatsApp / UPI screenshot
            </p>
            <p className="mt-1 font-mono text-[10px] text-slate-400">
              Client-side SHA-256 computed prior to read-only vault intake
            </p>
          </>
        ) : (
          <div className="flex w-full flex-col items-center gap-3 sm:flex-row sm:text-left">
            {previewUrl ? (
              <img
                src={previewUrl}
                alt="Selected screenshot preview"
                className="h-16 w-16 shrink-0 rounded border border-hairline object-cover"
              />
            ) : (
              <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded border border-hairline bg-elevated">
                {isApk ? (
                  <FileCode2 className="h-6 w-6 text-crimsonCrit" aria-hidden="true" />
                ) : isImg ? (
                  <ImageIcon className="h-6 w-6 text-cyanIntel" aria-hidden="true" />
                ) : (
                  <FileText className="h-6 w-6 text-amberWarn" aria-hidden="true" />
                )}
              </div>
            )}
            <div className="min-w-0 flex-1 space-y-1">
              <div className="truncate font-mono text-xs font-semibold text-slate-100">
                {file.name}
              </div>
              <div className="font-mono text-[10px] tabular-nums text-slate-400">
                {formatBytes(file.size)} ·{" "}
                {isHashing ? "Computing SHA-256…" : "Ready for read-only vault intake"}
              </div>
              <div className="flex items-center gap-2 pt-0.5">
                {isHashing ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-cyanIntel" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5 text-emeraldOk" aria-hidden="true" />
                )}
                <HashPill prefix="SHA-256" value={sha256} head={12} tail={8} />
              </div>
            </div>
          </div>
        )}
      </div>

      {showProgressPanel && (
        <div
          aria-live="polite"
          className={`space-y-2 rounded border px-3 py-2.5 ${
            phase === "complete"
              ? "border-emeraldOk/50 bg-emeraldOk/10"
              : phase === "cancelled"
                ? "border-amberWarn/45 bg-amberWarn/10"
                : "border-cyanIntel/45 bg-obsidian/90"
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              {phase === "complete" ? (
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emeraldOk" aria-hidden="true" />
              ) : phase === "cancelled" ? (
                <X className="h-3.5 w-3.5 shrink-0 text-amberWarn" aria-hidden="true" />
              ) : (
                <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-cyanIntel" aria-hidden="true" />
              )}
              <span
                className={`truncate font-mono text-[11px] font-semibold uppercase tracking-wider ${
                  phase === "complete"
                    ? "text-emeraldOk"
                    : phase === "cancelled"
                      ? "text-amberWarn"
                      : "text-cyanIntel"
                }`}
              >
                {phaseLabel}
              </span>
            </div>

            <div className="flex shrink-0 items-center gap-2.5">
              {(phase === "uploading" || phase === "processing" || phase === "complete") && (
                <span className="font-mono text-xs font-semibold tabular-nums text-slate-100">
                  {Math.round(clampedPercent)}%
                </span>
              )}
              {phase === "uploading" && (
                <button
                  type="button"
                  onClick={handleCancelUpload}
                  className="inline-flex items-center gap-1 rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-crimsonCrit transition-colors hover:bg-crimsonCrit/20"
                >
                  <X className="h-3 w-3" aria-hidden="true" />
                  Cancel Upload
                </button>
              )}
            </div>
          </div>

          {phase !== "cancelled" && (
            <div
              role="progressbar"
              aria-label={phaseLabel}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={phase === "hashing" ? undefined : Math.round(clampedPercent)}
              className="h-2 w-full overflow-hidden rounded-sm border border-hairline bg-elevated"
            >
              {phase === "hashing" ? (
                <div className="h-full w-1/3 animate-pulse rounded-sm bg-cyanIntel/70" />
              ) : (
                <div
                  className={`h-full transition-[width] duration-150 ease-out ${
                    phase === "complete"
                      ? "bg-emeraldOk"
                      : phase === "processing"
                        ? "animate-pulse bg-cyanIntel"
                        : "bg-cyanIntel"
                  }`}
                  style={{ width: `${clampedPercent}%` }}
                />
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 font-mono text-[10px] tabular-nums text-slate-300">
            {phase === "hashing" && (
              <span>Hashing {file ? formatTransferBytes(file.size) : ""} locally via Web Crypto API</span>
            )}
            {phase === "uploading" && (
              <>
                <span>
                  {formatTransferBytes(loadedDisplayBytes)} / {formatTransferBytes(totalDisplayBytes)}
                </span>
                <span className="flex items-center gap-3 text-slate-400">
                  <span>Speed: <strong className="text-slate-200">{formatSpeed(progress?.bytesPerSecond ?? 0)}</strong></span>
                  <span>ETA: <strong className="text-slate-200">{formatEta(progress?.etaSeconds ?? null)}</strong></span>
                </span>
              </>
            )}
            {phase === "processing" && (
              <>
                <span>
                  {formatTransferBytes(totalDisplayBytes)} / {formatTransferBytes(totalDisplayBytes)} transferred
                </span>
                <span className="text-cyanIntel/90">
                  Computing server SHA-256 &amp; committing ledger entry…
                </span>
              </>
            )}
            {phase === "complete" && (
              <>
                <span>
                  {formatTransferBytes(totalDisplayBytes)} vaulted cleanly
                </span>
                <span className="text-emeraldOk">Redirecting to War Room…</span>
              </>
            )}
            {phase === "cancelled" && (
              <span className="text-amberWarn">
                Upload cancelled by operator. You can adjust fields or launch again.
              </span>
            )}
          </div>
        </div>
      )}

      <div className="grid gap-2.5 sm:grid-cols-2">
        <label className="block space-y-1">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Case Title
          </span>
          <input
            type="text"
            value={title}
            disabled={isBusy}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g., Utility KYC APK Complaint"
            className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyanIntel disabled:opacity-60"
          />
        </label>
        <label className="block space-y-1">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            {authenticated ? "Officer ID (JWT-Bound)" : "Officer ID"}
          </span>
          <input
            type="text"
            value={effectiveOfficerId}
            readOnly={authenticated}
            disabled={isBusy}
            onChange={(e) => setOfficerId(e.target.value)}
            className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 font-mono text-xs text-slate-100 read-only:border-emeraldOk/40 read-only:text-emeraldOk focus:border-cyanIntel disabled:opacity-60"
          />
        </label>
      </div>

      <div className="grid gap-2.5 sm:grid-cols-3">
        <label className="block space-y-1 sm:col-span-2">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Investigating Unit
          </span>
          <input
            type="text"
            value={unitName}
            disabled={isBusy}
            onChange={(e) => setUnitName(e.target.value)}
            className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyanIntel disabled:opacity-60"
          />
        </label>
        <label className="block space-y-1">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Priority
          </span>
          <select
            value={priority}
            disabled={isBusy}
            onChange={(e) => setPriority(e.target.value)}
            className="w-full rounded border border-hairline bg-obsidian px-2 py-1.5 font-mono text-xs uppercase text-slate-100 focus:border-cyanIntel disabled:opacity-60"
          >
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="normal">Normal</option>
          </select>
        </label>
      </div>

      <label className="block space-y-1">
        <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
          FIR / Complaint Summary (Optional)
        </span>
        <textarea
          rows={2}
          value={complaintText}
          disabled={isBusy}
          onChange={(e) => setComplaintText(e.target.value)}
          placeholder="Paste FIR reference, suspect phone, UPI ID, or UTR…"
          className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyanIntel disabled:opacity-60"
        />
      </label>

      {error && (
        <div
          role="alert"
          className="rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-3 py-2 text-xs text-crimsonCrit"
        >
          {error}
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="submit"
          disabled={isBusy || isHashing || !file}
          className="inline-flex items-center gap-2 rounded border border-cyanIntel/60 bg-cyanIntel/15 px-4 py-1.5 font-mono text-xs font-semibold uppercase tracking-wide text-cyanIntel transition-colors hover:bg-cyanIntel/25 disabled:cursor-not-allowed disabled:opacity-45"
        >
          {(isBusy || isHashing) && phase !== "complete" && (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          )}
          {phase === "complete" && (
            <CheckCircle2 className="h-3.5 w-3.5 text-emeraldOk" aria-hidden="true" />
          )}
          {isHashing
            ? "Computing SHA-256…"
            : phase === "uploading"
              ? `Uploading ${Math.round(clampedPercent)}%…`
              : phase === "processing"
                ? "Vaulting & hashing on server…"
                : phase === "complete"
                  ? "Vaulted — Opening War Room"
                  : "Vault & Launch Investigation"}
        </button>
      </div>
    </form>
  );
}
