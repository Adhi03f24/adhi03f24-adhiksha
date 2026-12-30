import type { StylesheetStyle } from "cytoscape";

import type { NodeLabel } from "./types";

export interface NodeVisualSpec {
  shape: string;
  color: string;
  border: string;
  size: number;
  label: string;
}

// Distinct tactical shapes & colors for all 15 ontology node types (plan.md Section 12.2).
export const NODE_VISUALS: Record<NodeLabel, NodeVisualSpec> = {
  Case: { shape: "round-rectangle", color: "#0E7490", border: "#22D3EE", size: 46, label: "Case" },
  SyndicateCluster: {
    shape: "hexagon",
    color: "#5B21B6",
    border: "#A78BFA",
    size: 58,
    label: "Syndicate",
  },
  APK: { shape: "octagon", color: "#9F1239", border: "#F43F5E", size: 44, label: "APK" },
  SigningCert: {
    shape: "vee",
    color: "#78350F",
    border: "#F59E0B",
    size: 38,
    label: "Signing Cert",
  },
  URL: { shape: "ellipse", color: "#1E3A8A", border: "#60A5FA", size: 34, label: "URL" },
  Domain: { shape: "round-tag", color: "#1D4ED8", border: "#93C5FD", size: 36, label: "Domain" },
  IP: { shape: "rectangle", color: "#334155", border: "#94A3B8", size: 34, label: "IP" },
  SSLCert: { shape: "vee", color: "#065F46", border: "#34D399", size: 32, label: "SSL Cert" },
  FirebaseDB: {
    shape: "triangle",
    color: "#B45309",
    border: "#FBBF24",
    size: 40,
    label: "Firebase DB",
  },
  TelegramBot: {
    shape: "triangle",
    color: "#0284C7",
    border: "#38BDF8",
    size: 40,
    label: "Telegram Bot",
  },
  PhoneNumber: { shape: "ellipse", color: "#0F766E", border: "#2DD4BF", size: 34, label: "Phone" },
  UPI_ID: { shape: "diamond", color: "#BE123C", border: "#FB7185", size: 38, label: "UPI ID" },
  BankAccount: {
    shape: "diamond",
    color: "#047857",
    border: "#10B981",
    size: 46,
    label: "Bank Acct",
  },
  CryptoWallet: {
    shape: "diamond",
    color: "#6D28D9",
    border: "#C4B5FD",
    size: 38,
    label: "Crypto Wallet",
  },
  Alias: { shape: "barrel", color: "#9A3412", border: "#FB923C", size: 34, label: "Alias" },
};

export const EDGE_COLORS: Record<string, string> = {
  CONTAINS_IOC: "#475569",
  SIGNED_BY: "#F59E0B",
  COMMUNICATES_WITH: "#22D3EE",
  HOSTED_ON: "#60A5FA",
  SHARES_INFRA: "#F43F5E",
  TRANSFERS_TO: "#10B981",
  LINKED_TO_CASE: "#A78BFA",
};

export const CYTOSCAPE_STYLESHEET: StylesheetStyle[] = [
  {
    selector: "node",
    style: {
      "background-color": "data(bgColor)",
      "border-color": "data(borderColor)",
      "border-width": 2,
      shape: "data(shape)" as unknown as "ellipse",
      width: "data(size)",
      height: "data(size)",
      label: "data(shortLabel)",
      color: "#E2E8F0",
      "font-family": "JetBrains Mono, ui-monospace, monospace",
      "font-size": 10,
      "text-valign": "bottom",
      "text-margin-y": 6,
      "text-background-color": "#090D16",
      "text-background-opacity": 0.85,
      "text-background-padding": "2px",
      "text-background-shape": "roundrectangle",
      "text-max-width": "116px",
      "text-wrap": "ellipsis",
      "transition-property": "border-width, border-color, opacity",
      "transition-duration": 150,
    },
  },
  {
    selector: "node.opsec-top",
    style: {
      "border-color": "#F59E0B",
      "border-width": 4,
      "shadow-blur": 14,
      "shadow-color": "#F59E0B",
      "shadow-opacity": 0.7,
    } as Record<string, unknown>,
  },
  {
    selector: "node.supernode",
    style: {
      opacity: 0.45,
      "border-style": "dashed",
    },
  },
  {
    selector: "node:selected",
    style: {
      "border-color": "#FFFFFF",
      "border-width": 4,
    },
  },
  {
    selector: "edge",
    style: {
      width: "data(strokeWidth)",
      "line-color": "data(edgeColor)",
      "target-arrow-color": "data(edgeColor)",
      "target-arrow-shape": "triangle",
      "curve-style": "bezier",
      "arrow-scale": 0.8,
      label: "data(edgeLabel)",
      color: "#94A3B8",
      "font-size": 8,
      "font-family": "JetBrains Mono, ui-monospace, monospace",
      "text-rotation": "autorotate",
      "text-background-color": "#090D16",
      "text-background-opacity": 0.85,
      "text-background-padding": "1px",
      opacity: 0.82,
    },
  },
  {
    selector: ".dimmed",
    style: {
      opacity: 0.14,
    },
  },
  {
    selector: ".highlighted",
    style: {
      opacity: 1,
      "border-width": 4,
      "border-color": "#22D3EE",
      "line-color": "#F59E0B",
      "target-arrow-color": "#F59E0B",
      width: 3.5,
      "z-index": 999,
    },
  },
  {
    selector: "node.cluster-hull",
    style: {
      "background-color": "#A78BFA",
      "background-opacity": 0.08,
      "border-color": "#A78BFA",
      "border-width": 1.5,
      "border-style": "dashed",
      shape: "roundrectangle",
      label: "data(shortLabel)",
      color: "#DDD6FE",
      "font-size": 11,
      "font-weight": "bold",
      "text-valign": "top",
      "text-halign": "center",
      "text-margin-y": -6,
      padding: "24px",
    },
  },
];
