"use client";

import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  FlaskConical,
  PauseCircle,
  Radio,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";

import { cn, humanizeLabel } from "@/lib/utils";

type ChipVariant = "cyan" | "emerald" | "amber" | "crimson" | "violet" | "slate";

const VARIANT_CLASSES: Record<ChipVariant, string> = {
  cyan: "border-cyanIntel/40 bg-cyanIntel/10 text-cyanIntel",
  emerald: "border-emeraldOk/40 bg-emeraldOk/10 text-emeraldOk",
  amber: "border-amberWarn/40 bg-amberWarn/10 text-amberWarn",
  crimson: "border-crimsonCrit/40 bg-crimsonCrit/10 text-crimsonCrit",
  violet: "border-violetSyn/40 bg-violetSyn/10 text-violetSyn",
  slate: "border-slate-600/60 bg-slate-800/80 text-slate-300",
};

export function StatusChip({
  status,
  size = "sm",
  className,
}: {
  status: string;
  size?: "xs" | "sm";
  className?: string;
}) {
  const key = status.toLowerCase();
  let variant: ChipVariant = "slate";
  let Icon = Clock;

  if (key === "completed" || key === "live" || key === "confirmed" || key === "valid") {
    variant = "emerald";
    Icon = key === "valid" ? ShieldCheck : CheckCircle2;
  } else if (key === "running" || key === "queued" || key === "high") {
    variant = "cyan";
    Icon = key === "running" ? Activity : Radio;
  } else if (key === "awaiting_approval") {
    variant = "amber";
    Icon = PauseCircle;
  } else if (
    key === "mock" ||
    key === "demo" ||
    key === "demo_fixture" ||
    key === "partial" ||
    key === "medium" ||
    key === "unconfigured"
  ) {
    variant = "amber";
    Icon = key.includes("demo") ? FlaskConical : AlertTriangle;
  } else if (key === "failed" || key === "critical" || key === "tampered") {
    variant = "crimson";
    Icon = key === "tampered" ? ShieldAlert : XCircle;
  } else if (key === "cancelled" || key === "unverified" || key === "low") {
    variant = "slate";
    Icon = Clock;
  } else if (key.startsWith("syndicate")) {
    variant = "violet";
    Icon = ShieldCheck;
  }

  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 whitespace-nowrap rounded border font-mono font-semibold uppercase tracking-wide",
        size === "xs" ? "px-1.5 py-0.5 text-[10px]" : "px-2 py-0.5 text-[11px]",
        VARIANT_CLASSES[variant],
        key === "awaiting_approval" && "animate-amber-pulse",
        className
      )}
    >
      <Icon
        className={cn(size === "xs" ? "h-2.5 w-2.5" : "h-3 w-3", key === "running" && "animate-pulse")}
        aria-hidden="true"
      />
      <span>{humanizeLabel(status)}</span>
    </span>
  );
}
