"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { FileCode2, FileText, Image as ImageIcon, Loader2, ShieldCheck, Upload } from "lucide-react";

import { useAuth } from "@/components/auth/AuthContext";
import { api } from "@/lib/api";
import { computeSha256Hex, formatBytes } from "@/lib/utils";
import { HashPill } from "@/components/ui/HashPill";
import { useToast } from "@/components/ui/ToastProvider";

export function IntakeDropzone() {
  const router = useRouter();
  const { notify } = useToast();
  const { officer, authenticated } = useAuth();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [sha256, setSha256] = useState<string>("");
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [complaintText, setComplaintText] = useState("");
  const [officerId, setOfficerId] = useState("IO-CYBERDOME-01");
  const [unitName, setUnitName] = useState("Cyber Crime Police Station");
  const [priority, setPriority] = useState("high");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const effectiveOfficerId =
    authenticated && officer ? officer.ledger_actor_id : officerId.trim() || "operator_local";

  useEffect(() => {
    return () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  const handleFile = async (selected: File) => {
    setError(null);
    const ext = selected.name.split(".").pop()?.toLowerCase() ?? "";
    if (!["apk", "pdf", "png", "jpg", "jpeg", "webp"].includes(ext)) {
      setError(`Unsupported file extension ".${ext}". Allowed: .apk, .pdf, .png, .jpg, .jpeg, .webp`);
      return;
    }
    setFile(selected);
    setSha256("computing…");
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    if (["png", "jpg", "jpeg", "webp"].includes(ext)) {
      setPreviewUrl(URL.createObjectURL(selected));
    } else {
      setPreviewUrl(null);
    }
    const digest = await computeSha256Hex(selected);
    setSha256(digest);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError("Select or drop an APK, PDF, or screenshot image first.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("title", title.trim() || `Artifact: ${file.name}`);
      fd.append("complaint_text", complaintText.trim());
      fd.append("investigating_unit", unitName.trim() || "Cyber Crime Police Station");
      fd.append("priority", priority);
      fd.append("officer_id", effectiveOfficerId);
      fd.append("auto_run", "true");
      const res = await api.uploadArtifact(fd);
      notify({
        kind: "success",
        title: `Case ${res.case_id} vaulted`,
        description: `SHA-256 recorded at ledger seq #${res.ledger_seq}.`,
      });
      router.push(`/cases/${encodeURIComponent(res.case_id)}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Upload failed.";
      setError(msg);
      notify({ kind: "error", title: "Evidence intake failed", description: msg });
    } finally {
      setSubmitting(false);
    }
  };

  const isApk = file?.name.toLowerCase().endsWith(".apk");
  const isImg = Boolean(previewUrl);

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
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            inputRef.current?.click();
          }
        }}
        onClick={() => inputRef.current?.click()}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const dropped = e.dataTransfer.files?.[0];
          if (dropped) void handleFile(dropped);
        }}
        className={`flex min-h-[126px] cursor-pointer flex-col items-center justify-center rounded border border-dashed p-4 text-center transition-colors ${
          dragging
            ? "border-cyanIntel bg-cyanIntel/10"
            : "border-slate-700 bg-obsidian/80 hover:border-cyanIntel/60 hover:bg-obsidian"
        }`}
      >
        <input
          ref={inputRef}
          type="file"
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
                {formatBytes(file.size)} · Ready for read-only vault intake
              </div>
              <div className="flex items-center gap-2 pt-0.5">
                <ShieldCheck className="h-3.5 w-3.5 text-emeraldOk" aria-hidden="true" />
                <HashPill prefix="SHA-256" value={sha256} head={12} tail={8} />
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="grid gap-2.5 sm:grid-cols-2">
        <label className="block space-y-1">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Case Title
          </span>
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g., Utility KYC APK Complaint"
            className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyanIntel"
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
            onChange={(e) => setOfficerId(e.target.value)}
            className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 font-mono text-xs text-slate-100 read-only:border-emeraldOk/40 read-only:text-emeraldOk focus:border-cyanIntel"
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
            onChange={(e) => setUnitName(e.target.value)}
            className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyanIntel"
          />
        </label>
        <label className="block space-y-1">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Priority
          </span>
          <select
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
            className="w-full rounded border border-hairline bg-obsidian px-2 py-1.5 font-mono text-xs uppercase text-slate-100 focus:border-cyanIntel"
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
          onChange={(e) => setComplaintText(e.target.value)}
          placeholder="Paste FIR reference, suspect phone, UPI ID, or UTR…"
          className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyanIntel"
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
          disabled={submitting || !file}
          className="inline-flex items-center gap-2 rounded border border-cyanIntel/60 bg-cyanIntel/15 px-4 py-1.5 font-mono text-xs font-semibold uppercase tracking-wide text-cyanIntel transition-colors hover:bg-cyanIntel/25 disabled:cursor-not-allowed disabled:opacity-45"
        >
          {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
          Vault &amp; Launch Investigation
        </button>
      </div>
    </form>
  );
}
