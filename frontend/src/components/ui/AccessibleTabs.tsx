"use client";

import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

export interface TabDefinition {
  id: string;
  label: string;
  badge?: string | number;
  icon?: ReactNode;
}

interface AccessibleTabsProps {
  tabs: TabDefinition[];
  activeId: string;
  onChange: (id: string) => void;
  ariaLabel: string;
  className?: string;
}

/**
 * Single-row scrollable WAI-ARIA tablist with border-underline indicator
 * compatible with Forced Colors Mode and keyboard ArrowLeft/ArrowRight navigation.
 */
export function AccessibleTabs({
  tabs,
  activeId,
  onChange,
  ariaLabel,
  className,
}: AccessibleTabsProps) {
  const handleKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key === "ArrowRight") {
      e.preventDefault();
      const next = tabs[(idx + 1) % tabs.length];
      onChange(next.id);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      const prev = tabs[(idx - 1 + tabs.length) % tabs.length];
      onChange(prev.id);
    } else if (e.key === "Home") {
      e.preventDefault();
      onChange(tabs[0].id);
    } else if (e.key === "End") {
      e.preventDefault();
      onChange(tabs[tabs.length - 1].id);
    }
  };

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={cn(
        "flex items-center gap-1 overflow-x-auto border-b border-hairline bg-panel/60 px-2",
        className
      )}
    >
      {tabs.map((tab, idx) => {
        const selected = tab.id === activeId;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            id={`tab-${tab.id}`}
            aria-selected={selected}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(tab.id)}
            onKeyDown={(e) => handleKeyDown(e, idx)}
            className={cn(
              "adhiksha-tab flex shrink-0 items-center gap-2 whitespace-nowrap px-3.5 py-2.5 text-sm font-medium transition-colors",
              selected ? "text-cyanIntel" : "text-slate-400 hover:text-slate-200"
            )}
          >
            {tab.icon}
            <span>{tab.label}</span>
            {tab.badge !== undefined && (
              <span
                className={cn(
                  "rounded px-1.5 py-0.5 font-mono text-[10px] tabular-nums",
                  selected
                    ? "bg-cyanIntel/15 text-cyanIntel"
                    : "bg-elevated text-slate-400"
                )}
              >
                {tab.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
