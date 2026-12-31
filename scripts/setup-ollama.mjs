#!/usr/bin/env node
/**
 * One-command local Ollama hardware detection & setup helper for ADHIKSHA.
 *
 * Usage:
 *   node scripts/setup-ollama.mjs            # Detect VRAM/RAM, pull model, update .env
 *   node scripts/setup-ollama.mjs --dry-run  # Preview detected hardware & planned changes only
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const DRY_RUN = process.argv.includes("--dry-run");
const REPO_ROOT = process.cwd();
const ENV_PATH = path.join(REPO_ROOT, ".env");
const ENV_EXAMPLE_PATH = path.join(REPO_ROOT, ".env.example");

function runCommand(cmd, args) {
  try {
    return execFileSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  } catch {
    return null;
  }
}

function selectModelForMemoryGb(memGb) {
  if (memGb >= 44) return "qwen2.5:32b";
  if (memGb >= 16) return "qwen2.5:14b";
  if (memGb >= 8) return "qwen2.5:7b";
  return "qwen2.5:3b";
}

function detectMemoryBudget() {
  const smiOut = runCommand("nvidia-smi", [
    "--query-gpu=memory.total",
    "--format=csv,noheader,nounits",
  ]);
  if (smiOut) {
    const firstLine = smiOut.split(/\r?\n/)[0]?.trim() ?? "";
    const mb = Number.parseFloat(firstLine);
    if (Number.isFinite(mb) && mb > 0) {
      const gb = mb / 1024;
      return { source: "nvidia-smi (GPU VRAM)", gb };
    }
  }
  const totalGb = os.totalmem() / (1024 ** 3);
  return { source: "os.totalmem() (system RAM fallback)", gb: totalGb };
}

function upsertEnvValue(content, key, value) {
  const regex = new RegExp(`^${key}=.*$`, "m");
  const line = `${key}=${value}`;
  if (regex.test(content)) {
    return content.replace(regex, line);
  }
  const sep = content.endsWith("\n") || content.length === 0 ? "" : "\n";
  return `${content}${sep}${line}\n`;
}

function main() {
  const ollamaVersion = runCommand("ollama", ["--version"]);
  const mem = detectMemoryBudget();
  const model = selectModelForMemoryGb(mem.gb);

  console.log("=== ADHIKSHA Local Ollama Setup ===");
  console.log(`Mode:            ${DRY_RUN ? "DRY RUN (no files modified, no pull executed)" : "APPLY"}`);
  console.log(`Ollama CLI:      ${ollamaVersion ?? "NOT FOUND (install from https://ollama.com/download)"}`);
  console.log(`Memory detected: ${mem.gb.toFixed(1)} GB via ${mem.source}`);
  console.log(`Selected model:  ${model}`);
  console.log(`Planned .env:    LLM_PROVIDER=ollama, OLLAMA_MODEL=${model}, LLM_MODEL=${model}`);

  if (DRY_RUN) {
    console.log("Dry run complete — no changes written.");
    return;
  }

  if (!ollamaVersion) {
    console.error("ERROR: Ollama CLI is not installed or not on PATH.");
    process.exit(1);
  }

  console.log(`Pulling ${model} via ollama pull ${model}...`);
  execFileSync("ollama", ["pull", model], { stdio: "inherit" });

  let envContent = "";
  if (fs.existsSync(ENV_PATH)) {
    envContent = fs.readFileSync(ENV_PATH, "utf8");
  } else if (fs.existsSync(ENV_EXAMPLE_PATH)) {
    envContent = fs.readFileSync(ENV_EXAMPLE_PATH, "utf8");
  }

  envContent = upsertEnvValue(envContent, "LLM_PROVIDER", "ollama");
  envContent = upsertEnvValue(envContent, "OLLAMA_MODEL", model);
  envContent = upsertEnvValue(envContent, "LLM_MODEL", model);
  fs.writeFileSync(ENV_PATH, envContent, "utf8");
  console.log(`Updated ${ENV_PATH} with LLM_PROVIDER=ollama and OLLAMA_MODEL=${model}.`);
}

main();
