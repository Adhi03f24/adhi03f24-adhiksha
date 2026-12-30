"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";

import { cn, truncateHash } from "@/lib/utils";

interface HashPillProps {
  value: string | null | undefined;
  prefix?: string;
  head?: number;
  tail?: number;
  className?: string;
}

export function HashPill({
  value,
  prefix,
  head = 8,
  tail = 6,
  className,
}: HashPillProps) {
  const [copied, setCopied] = useState(false);

  if (!value) {
    return (
      <span className="inline-flex items-center rounded border border-hairline bg-obsidian/70 px-2 py-0.5 font-mono text-[11px] text-slate-500">
        —
      </span>
    );
  }

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    } catch {
      // clipboard blocked in headless/insecure context
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      title={value}
      className={cn(
        "inline-flex items-center gap-1.5 rounded border border-hairline bg-obsidian/80 px-2 py-0.5 font-mono text-[11px] text-slate-300 transition-colors hover:border-cyanIntel/60 hover:text-cyanIntel",
        className
      )}
    >
      {prefix && <span className="text-slate-500">{prefix}</span>}
      <span className="tabular-nums">{truncateHash(value, head, tail)}</span>
      {copied ? (
        <Check className="h-3 w-3 shrink-0 text-emeraldOk" aria-hidden="true" />
      ) : (
        <Copy className="h-3 w-3 shrink-0 text-slate-500" aria-hidden="true" />
      )}
      <span className="sr-only">{copied ? "Copied hash" : "Copy full hash"}</span>
    </button>
  );
}
