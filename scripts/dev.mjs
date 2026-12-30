import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const IS_WIN = process.platform === "win32";

function loadDotEnv(filePath) {
  const vars = {};
  if (!fs.existsSync(filePath)) return vars;
  const raw = fs.readFileSync(filePath, "utf8");
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1);
    const hash = val.indexOf(" #");
    if (hash !== -1) val = val.slice(0, hash);
    val = val.trim().replace(/^["']|["']$/g, "");
    vars[key] = val;
  }
  return vars;
}

const dotEnv = loadDotEnv(path.join(ROOT, ".env"));
const env = { ...dotEnv, ...process.env };

const BACKEND_HOST = env.BACKEND_HOST || "127.0.0.1";
const BACKEND_PORT = env.BACKEND_PORT || "8000";
const FRONTEND_HOST = env.FRONTEND_HOST || "127.0.0.1";
const FRONTEND_PORT = env.FRONTEND_PORT || "3000";
const EXECUTION_MODE = (env.EXECUTION_MODE || "demo").toLowerCase();
const MCP_TRANSPORT = (env.MCP_TRANSPORT || "in_process").toLowerCase();
const STORAGE_ROOT = path.resolve(ROOT, env.STORAGE_ROOT || "storage");
const BACKEND_URL = `http://${BACKEND_HOST}:${BACKEND_PORT}`;
const FRONTEND_URL = `http://localhost:${FRONTEND_PORT}`;

const venvPython = IS_WIN
  ? path.join(ROOT, ".venv", "Scripts", "python.exe")
  : path.join(ROOT, ".venv", "bin", "python");
const PYTHON = fs.existsSync(venvPython) ? venvPython : IS_WIN ? "python" : "python3";

const children = [];
let shuttingDown = false;

function prefixStream(stream, label, colorCode, target) {
  let buffer = "";
  stream.on("data", (chunk) => {
    buffer += chunk.toString();
    const lines = buffer.split(/\r?\n/);
    buffer = lines.pop() ?? "";
    for (const line of lines) {
      if (!line) continue;
      target.write(`\x1b[${colorCode}m[${label}]\x1b[0m ${line}\n`);
    }
  });
  stream.on("end", () => {
    if (buffer) target.write(`\x1b[${colorCode}m[${label}]\x1b[0m ${buffer}\n`);
  });
}

function startProcess(label, cmd, args, cwd, extraEnv, colorCode) {
  const proc = spawn(cmd, args, {
    cwd,
    env: { ...env, ...extraEnv, PYTHONUNBUFFERED: "1" },
    stdio: ["ignore", "pipe", "pipe"],
    shell: false,
  });
  children.push(proc);
  prefixStream(proc.stdout, label, colorCode, process.stdout);
  prefixStream(proc.stderr, label, colorCode, process.stderr);
  proc.on("exit", (code, signal) => {
    if (!shuttingDown && code !== 0 && code !== null) {
      process.stderr.write(
        `\x1b[31m[${label}]\x1b[0m exited unexpectedly (code=${code}, signal=${signal ?? "none"})\n`
      );
    }
  });
  return proc;
}

function waitForPort(host, port, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const sock = net.createConnection({ host, port });
      sock.once("connect", () => {
        sock.destroy();
        resolve();
      });
      sock.once("error", () => {
        sock.destroy();
        if (Date.now() > deadline) {
          reject(new Error(`Timed out waiting for ${host}:${port}`));
        } else {
          setTimeout(attempt, 300);
        }
      });
    };
    attempt();
  });
}

function killTree(proc) {
  if (!proc || proc.exitCode !== null) return;
  if (IS_WIN) {
    spawn("taskkill", ["/pid", String(proc.pid), "/T", "/F"], {
      stdio: "ignore",
      shell: false,
    });
  } else {
    try {
      proc.kill("SIGTERM");
    } catch {
      // Ignore already exited processes.
    }
  }
}

function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`\nStopping ADHIKSHA services (${signal})...`);
  for (const proc of children.reverse()) {
    killTree(proc);
  }
  setTimeout(() => process.exit(0), 600);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

async function main() {
  console.log("=========================================================");
  console.log("  ADHIKSHA v1.0 — Unified Local Dev Launcher");
  console.log(`  Mode: ${EXECUTION_MODE} | MCP: ${MCP_TRANSPORT} | LLM: ${env.LLM_PROVIDER || "mock_deterministic"}`);
  console.log("=========================================================");

  const vaultMount = path.join(STORAGE_ROOT, "vault").replace(/\\/g, "/");
  fs.mkdirSync(path.join(STORAGE_ROOT, "vault"), { recursive: true });

  const useHttpMcp = MCP_TRANSPORT === "http" || EXECUTION_MODE === "live";
  const mcpServers = [
    { name: "mcp-apk-re", mod: "mcp_servers.mcp_apk_re.server", port: 8101, color: "35" },
    { name: "mcp-web-re", mod: "mcp_servers.mcp_web_re.server", port: 8102, color: "35" },
    { name: "mcp-osint-free", mod: "mcp_servers.mcp_osint_free.server", port: 8103, color: "35" },
    { name: "mcp-govt", mod: "mcp_servers.mcp_govt_adapters.server", port: 8104, color: "35" },
  ];

  const backendExtraEnv = {
    STORAGE_ROOT,
    MCP_SHARED_VAULT_MOUNT: vaultMount,
    CORS_ALLOWED_ORIGINS:
      env.CORS_ALLOWED_ORIGINS ||
      `http://localhost:${FRONTEND_PORT},http://127.0.0.1:${FRONTEND_PORT}`,
  };

  if (useHttpMcp) {
    console.log("Starting 4 FastMCP Streamable-HTTP workers (8101–8104)...");
    for (const s of mcpServers) {
      startProcess(
        s.name,
        PYTHON,
        ["-m", s.mod, "--transport", "streamable-http", "--host", "127.0.0.1", "--port", String(s.port)],
        ROOT,
        { STORAGE_ROOT, MCP_SHARED_VAULT_MOUNT: vaultMount },
        s.color
      );
    }
    await Promise.all(mcpServers.map((s) => waitForPort("127.0.0.1", s.port)));
    Object.assign(backendExtraEnv, {
      MCP_TRANSPORT: "http",
      MCP_APK_RE_URL: "http://127.0.0.1:8101/mcp",
      MCP_WEB_RE_URL: "http://127.0.0.1:8102/mcp",
      MCP_OSINT_FREE_URL: "http://127.0.0.1:8103/mcp",
      MCP_GOVT_ADAPTERS_URL: "http://127.0.0.1:8104/mcp",
    });
  }

  startProcess(
    "backend",
    PYTHON,
    ["-m", "uvicorn", "adhiksha.main:app", "--host", BACKEND_HOST, "--port", BACKEND_PORT],
    ROOT,
    backendExtraEnv,
    "36"
  );

  const nextBin = path.join(ROOT, "frontend", "node_modules", "next", "dist", "bin", "next");
  startProcess(
    "frontend",
    process.execPath,
    [nextBin, "dev", "-H", FRONTEND_HOST, "-p", FRONTEND_PORT],
    path.join(ROOT, "frontend"),
    {
      BACKEND_INTERNAL_URL: BACKEND_URL,
      NEXT_PUBLIC_WS_BASE_URL: `ws://localhost:${BACKEND_PORT}`,
      // Allow HttpOnly; SameSite=Strict cookies over plain http://localhost during local dev.
      // HTTPS production deployments keep ADHIKSHA_ENV=production to enforce Secure cookies.
      ADHIKSHA_ENV: env.FRONTEND_ADHIKSHA_ENV || "development",
    },
    "32"
  );

  await Promise.all([
    waitForPort(BACKEND_HOST, Number(BACKEND_PORT), 45000).catch(() => {}),
    waitForPort(FRONTEND_HOST, Number(FRONTEND_PORT), 45000).catch(() => {}),
  ]);

  console.log("---------------------------------------------------------");
  console.log(`  War Room UI : ${FRONTEND_URL}`);
  console.log(`  Backend API : ${BACKEND_URL}/api/v1/health`);
  console.log("  Press Ctrl+C to stop all services cleanly.");
  console.log("---------------------------------------------------------");
}

main().catch((err) => {
  console.error("Failed to start ADHIKSHA:", err);
  shutdown("ERROR");
});
