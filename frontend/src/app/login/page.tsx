"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { KeyRound, Loader2, ShieldCheck } from "lucide-react";

import { useAuth } from "@/components/auth/AuthContext";

export default function LoginPage() {
  const router = useRouter();
  const { refreshOfficer } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: username.trim(), password }),
      });
      const data = (await res.json().catch(() => ({}))) as { message?: string };
      if (!res.ok) {
        setError(data.message ?? "Invalid credentials.");
        return;
      }
      await refreshOfficer();
      router.push("/");
    } catch {
      setError("Authentication service unreachable.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto flex min-h-[70vh] max-w-md flex-col justify-center">
      <div className="rounded-lg border border-hairline bg-panel p-6">
        <div className="mb-5 flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded border border-cyanIntel/50 bg-cyanIntel/10 text-cyanIntel">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <h1 className="font-mono text-sm font-bold uppercase tracking-[0.14em] text-slate-100">
              Officer Sign-In
            </h1>
            <p className="text-xs text-slate-400">
              HttpOnly JWT session bound to the immutable audit ledger
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3.5">
          <label className="block space-y-1">
            <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Officer Username
            </span>
            <input
              type="text"
              required
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="e.g., admin_cyberdome"
              className="w-full rounded border border-hairline bg-obsidian px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyanIntel"
            />
          </label>
          <label className="block space-y-1">
            <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Password
            </span>
            <input
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded border border-hairline bg-obsidian px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyanIntel"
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

          <button
            type="submit"
            disabled={submitting}
            className="inline-flex w-full items-center justify-center gap-2 rounded border border-cyanIntel/60 bg-cyanIntel/15 px-4 py-2 font-mono text-xs font-semibold uppercase tracking-wider text-cyanIntel transition-colors hover:bg-cyanIntel/25 disabled:opacity-50"
          >
            {submitting ? (
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            ) : (
              <KeyRound className="h-4 w-4" aria-hidden="true" />
            )}
            Sign In to War Room
          </button>
        </form>

        <p className="mt-4 text-[11px] leading-relaxed text-slate-500">
          Sessions are stored in an <span className="font-mono text-slate-400">HttpOnly; SameSite=Strict</span> cookie.
          Local pilot accounts are provisioned via <span className="font-mono text-slate-400">LOCAL_OFFICER_BOOTSTRAP_*</span> or admin API; zero hardcoded credentials exist in source.
        </p>
      </div>
    </div>
  );
}
