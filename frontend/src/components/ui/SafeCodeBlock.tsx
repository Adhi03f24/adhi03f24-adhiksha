"use client";

import { ShieldAlert } from "lucide-react";

import { cn } from "@/lib/utils";

interface SafeCodeBlockProps {
  content: string;
  label?: string;
  tainted?: boolean;
  maxHeightClass?: string;
  className?: string;
}

/**
 * Escaped-only viewer for untrusted APK strings, DOM excerpts, JS bundles, and OCR text.
 * Strictly relies on React text escaping with zero dangerouslySetInnerHTML.
 */
export function SafeCodeBlock({
  content,
  label,
  tainted = false,
  maxHeightClass = "max-h-72",
  className,
}: SafeCodeBlockProps) {
  return (
    <div
      className={cn(
        "overflow-hidden rounded-md border",
        tainted ? "border-amberWarn/40 bg-obsidian" : "border-hairline bg-obsidian",
        className
      )}
    >
      {(label || tainted) && (
        <div className="flex items-center justify-between gap-2 border-b border-hairline bg-panel/80 px-3 py-1.5">
          <span className="font-mono text-[11px] font-medium text-slate-300">
            {label || "Escaped Artifact Content"}
          </span>
          {tainted && (
            <span className="inline-flex items-center gap-1 rounded border border-amberWarn/40 bg-amberWarn/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-amberWarn">
              <ShieldAlert className="h-3 w-3" aria-hidden="true" />
              Untrusted / Escaped
            </span>
          )}
        </div>
      )}
      <pre
        className={cn(
          "overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-[12px] leading-relaxed text-slate-200",
          maxHeightClass
        )}
      >
        {content || "(empty)"}
      </pre>
    </div>
  );
}
