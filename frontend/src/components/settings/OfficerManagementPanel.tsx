"use client";

import { useCallback, useEffect, useId, useRef, useState } from "react";
import {
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  RefreshCw,
  ShieldCheck,
  UserCheck,
  UserPlus,
  Users,
  UserX,
} from "lucide-react";

import { useAuth } from "@/components/auth/AuthContext";
import { useToast } from "@/components/ui/ToastProvider";
import { AdhikshaApiError, api } from "@/lib/api";
import type { OfficerAccount, OfficerRole } from "@/lib/types";
import { cn, formatUtcShort } from "@/lib/utils";

const ROLE_OPTIONS: Array<{ value: OfficerRole; label: string }> = [
  { value: "viewer", label: "Viewer" },
  { value: "investigator", label: "Investigator" },
  { value: "supervisor_approver", label: "Supervisor Approver" },
  { value: "admin", label: "Admin" },
];

export function OfficerManagementPanel() {
  const { officer: currentOfficer } = useAuth();
  const { notify } = useToast();
  const headingId = useId();
  const createFormTitleId = useId();
  const resetDialogTitleId = useId();
  const resetDialogRef = useRef<HTMLDialogElement | null>(null);

  const [officers, setOfficers] = useState<OfficerAccount[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busyUsername, setBusyUsername] = useState<string | null>(null);

  // Create Officer form state
  const [username, setUsername] = useState("");
  const [fullName, setFullName] = useState("");
  const [badgeId, setBadgeId] = useState("");
  const [unitName, setUnitName] = useState("Cyber Crime Police Station");
  const [role, setRole] = useState<OfficerRole>("investigator");
  const [password, setPassword] = useState("");
  const [showCreatePw, setShowCreatePw] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  // Reset Password modal state
  const [resetTarget, setResetTarget] = useState<OfficerAccount | null>(null);
  const [newPassword, setNewPassword] = useState("");
  const [showResetPw, setShowResetPw] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [resetError, setResetError] = useState<string | null>(null);

  const loadOfficers = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const res = await api.listOfficers();
      setOfficers(res.items);
    } catch (err) {
      const msg =
        err instanceof AdhikshaApiError
          ? `${err.errorCode}: ${err.message}`
          : "Unable to load officer accounts.";
      setLoadError(msg);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOfficers();
  }, [loadOfficers]);

  const handleCreate = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setCreateError(null);
    const cleanUser = username.trim().toLowerCase();
    if (cleanUser.length < 3) {
      setCreateError("Username must be at least 3 characters.");
      return;
    }
    if (password.length < 8) {
      setCreateError("Password must be at least 8 characters.");
      return;
    }
    setCreating(true);
    try {
      const res = await api.createOfficer({
        username: cleanUser,
        password,
        full_name: fullName.trim() || cleanUser,
        badge_id: badgeId.trim(),
        unit_name: unitName.trim() || "Cyber Crime Police Station",
        role,
      });
      setOfficers((prev) => [...prev, res.officer]);
      setUsername("");
      setFullName("");
      setBadgeId("");
      setPassword("");
      setRole("investigator");
      setShowCreatePw(false);
      notify({
        kind: "success",
        title: "Officer account created",
        description: `${res.officer.username} (${res.officer.role}) is now active.`,
      });
    } catch (err) {
      const msg =
        err instanceof AdhikshaApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to create officer account.";
      setCreateError(msg);
      notify({ kind: "error", title: "Create officer failed", description: msg });
    } finally {
      setCreating(false);
    }
  };

  const handleToggleActive = async (target: OfficerAccount) => {
    const nextState = !target.is_active;
    setBusyUsername(target.username);
    try {
      const res = await api.updateOfficer(target.username, { is_active: nextState });
      setOfficers((prev) =>
        prev.map((row) => (row.username === target.username ? res.officer : row))
      );
      notify({
        kind: nextState ? "success" : "warning",
        title: nextState ? "Account enabled" : "Account disabled",
        description: nextState
          ? `${res.officer.username} can sign in again.`
          : `${res.officer.username} disabled and active sessions revoked.`,
      });
    } catch (err) {
      const msg =
        err instanceof AdhikshaApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to update officer status.";
      notify({ kind: "error", title: "Status update failed", description: msg });
    } finally {
      setBusyUsername(null);
    }
  };

  const openResetDialog = (target: OfficerAccount) => {
    setResetTarget(target);
    setNewPassword("");
    setShowResetPw(false);
    setResetError(null);
    const dlg = resetDialogRef.current;
    if (dlg && !dlg.open) {
      dlg.showModal();
    }
  };

  const closeResetDialog = () => {
    const dlg = resetDialogRef.current;
    if (dlg && dlg.open) {
      dlg.close();
      dlg.returnValue = "";
    }
    setResetTarget(null);
    setNewPassword("");
    setResetError(null);
    setShowResetPw(false);
  };

  const handleResetPassword = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!resetTarget) return;
    setResetError(null);
    if (newPassword.length < 8) {
      setResetError("New password must be at least 8 characters.");
      return;
    }
    setResetting(true);
    try {
      await api.updateOfficer(resetTarget.username, { password: newPassword });
      const uname = resetTarget.username;
      closeResetDialog();
      notify({
        kind: "success",
        title: "Password reset",
        description: `Updated salted scrypt hash and revoked prior sessions for ${uname}.`,
      });
    } catch (err) {
      const msg =
        err instanceof AdhikshaApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to reset password.";
      setResetError(msg);
    } finally {
      setResetting(false);
    }
  };

  const currentUsername = (currentOfficer?.username ?? "").trim().toLowerCase();

  return (
    <section
      aria-labelledby={headingId}
      className="overflow-hidden rounded-md border border-hairline bg-panel"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-4 py-3">
        <div className="flex items-center gap-2">
          <Users className="h-4 w-4 text-emeraldOk" aria-hidden="true" />
          <h2 id={headingId} className="text-sm font-semibold text-slate-100">
            Officer Management
          </h2>
          <span className="inline-flex items-center gap-1 rounded border border-emeraldOk/40 bg-emeraldOk/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-emeraldOk">
            <ShieldCheck className="h-3 w-3" aria-hidden="true" />
            Admin Only
          </span>
        </div>
        <button
          type="button"
          onClick={() => void loadOfficers()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded border border-hairline bg-elevated px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider text-slate-300 transition-colors hover:border-cyanIntel/60 hover:text-cyanIntel disabled:opacity-50"
        >
          <RefreshCw className={cn("h-3 w-3", loading && "animate-spin")} aria-hidden="true" />
          Refresh
        </button>
      </div>

      <div className="space-y-4 p-4">
        {/* Live Officer Table */}
        <div
          tabIndex={0}
          role="region"
          aria-labelledby={headingId}
          className="overflow-x-auto rounded border border-hairline bg-obsidian/40"
        >
          <table className="w-full text-left text-xs">
            <thead className="border-b border-hairline bg-obsidian/90 font-mono text-[10px] uppercase tracking-wider text-slate-400">
              <tr>
                <th scope="col" className="px-3.5 py-2.5">Username</th>
                <th scope="col" className="px-3.5 py-2.5">Role</th>
                <th scope="col" className="px-3.5 py-2.5">Badge ID</th>
                <th scope="col" className="px-3.5 py-2.5">Full Name / Unit</th>
                <th scope="col" className="px-3.5 py-2.5">Status</th>
                <th scope="col" className="px-3.5 py-2.5">Created (UTC)</th>
                <th scope="col" className="px-3.5 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {loading && officers.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-6 text-center font-mono text-slate-500">
                    Loading officer accounts…
                  </td>
                </tr>
              ) : loadError ? (
                <tr>
                  <td colSpan={7} className="px-4 py-6 text-center font-mono text-crimsonCrit">
                    {loadError}
                  </td>
                </tr>
              ) : officers.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-6 text-center font-mono text-slate-500">
                    No local officer accounts registered yet. Create one below.
                  </td>
                </tr>
              ) : (
                officers.map((acct) => {
                  const isSelf = acct.username.trim().toLowerCase() === currentUsername;
                  const isBusy = busyUsername === acct.username;
                  return (
                    <tr key={acct.officer_id} className="hover:bg-elevated/40">
                      <th
                        scope="row"
                        className="whitespace-nowrap px-3.5 py-2.5 font-mono font-semibold text-slate-100"
                      >
                        {acct.username}
                        {isSelf && (
                          <span className="ml-2 rounded border border-cyanIntel/40 bg-cyanIntel/10 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-cyanIntel">
                            You
                          </span>
                        )}
                      </th>
                      <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px] text-cyanIntel">
                        {acct.role}
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px] text-slate-200">
                        {acct.badge_id}
                      </td>
                      <td className="px-3.5 py-2.5 text-slate-300">
                        <div className="font-medium text-slate-200">{acct.full_name}</div>
                        <div className="font-mono text-[10px] text-slate-500">{acct.unit_name}</div>
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-2.5">
                        <span
                          className={cn(
                            "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase",
                            acct.is_active
                              ? "border-emeraldOk/40 bg-emeraldOk/10 text-emeraldOk"
                              : "border-crimsonCrit/40 bg-crimsonCrit/10 text-crimsonCrit"
                          )}
                        >
                          {acct.is_active ? (
                            <UserCheck className="h-3 w-3" aria-hidden="true" />
                          ) : (
                            <UserX className="h-3 w-3" aria-hidden="true" />
                          )}
                          {acct.is_active ? "Active" : "Disabled"}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[10px] text-slate-400">
                        {formatUtcShort(acct.created_at_utc)}
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-2.5 text-right">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            disabled={isBusy || (isSelf && acct.is_active)}
                            title={
                              isSelf && acct.is_active
                                ? "Administrators cannot disable their own account"
                                : acct.is_active
                                  ? `Disable ${acct.username}`
                                  : `Enable ${acct.username}`
                            }
                            onClick={() => void handleToggleActive(acct)}
                            className={cn(
                              "inline-flex items-center gap-1 rounded border px-2 py-1 font-mono text-[10px] font-semibold uppercase transition-colors disabled:cursor-not-allowed disabled:opacity-45",
                              acct.is_active
                                ? "border-amberWarn/40 bg-amberWarn/10 text-amberWarn hover:bg-amberWarn/20"
                                : "border-emeraldOk/40 bg-emeraldOk/10 text-emeraldOk hover:bg-emeraldOk/20"
                            )}
                          >
                            {isBusy && <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />}
                            {acct.is_active ? "Disable" : "Enable"}
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => openResetDialog(acct)}
                            className="inline-flex items-center gap-1 rounded border border-hairline bg-elevated px-2 py-1 font-mono text-[10px] font-semibold uppercase text-slate-200 transition-colors hover:border-cyanIntel/60 hover:text-cyanIntel disabled:opacity-50"
                          >
                            <KeyRound className="h-3 w-3" aria-hidden="true" />
                            Reset PW
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Create Officer Form */}
        <form
          onSubmit={(e) => void handleCreate(e)}
          aria-labelledby={createFormTitleId}
          className="rounded border border-hairline bg-obsidian/60 p-4"
        >
          <div className="mb-3 flex items-center gap-2">
            <UserPlus className="h-4 w-4 text-cyanIntel" aria-hidden="true" />
            <h3 id={createFormTitleId} className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-100">
              Create Officer Account
            </h3>
          </div>

          <div className="grid gap-3 md:grid-cols-3">
            <div className="flex flex-col gap-1">
              <label
                htmlFor="officer-create-username"
                className="font-mono text-[10px] uppercase tracking-wider text-slate-400"
              >
                Username <span aria-hidden="true">*</span>
              </label>
              <input
                id="officer-create-username"
                name="username"
                type="text"
                required
                minLength={3}
                maxLength={80}
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value);
                  if (createError) setCreateError(null);
                }}
                placeholder="si_kerala_01"
                className="rounded border border-hairline bg-obsidian px-2.5 py-2 font-mono text-xs text-slate-100 focus:border-cyanIntel"
              />
            </div>

            <div className="flex flex-col gap-1">
              <label
                htmlFor="officer-create-fullname"
                className="font-mono text-[10px] uppercase tracking-wider text-slate-400"
              >
                Full Name <span aria-hidden="true">*</span>
              </label>
              <input
                id="officer-create-fullname"
                name="full_name"
                type="text"
                required
                maxLength={160}
                autoComplete="name"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="SI Priya Menon"
                className="rounded border border-hairline bg-obsidian px-2.5 py-2 text-xs text-slate-100 focus:border-cyanIntel"
              />
            </div>

            <div className="flex flex-col gap-1">
              <label
                htmlFor="officer-create-badge"
                className="font-mono text-[10px] uppercase tracking-wider text-slate-400"
              >
                Badge ID <span aria-hidden="true">*</span>
              </label>
              <input
                id="officer-create-badge"
                name="badge_id"
                type="text"
                required
                maxLength={80}
                autoComplete="off"
                autoCorrect="off"
                spellCheck={false}
                value={badgeId}
                onChange={(e) => setBadgeId(e.target.value)}
                placeholder="KL-CYB-104"
                className="rounded border border-hairline bg-obsidian px-2.5 py-2 font-mono text-xs text-slate-100 focus:border-cyanIntel"
              />
            </div>

            <div className="flex flex-col gap-1">
              <label
                htmlFor="officer-create-unit"
                className="font-mono text-[10px] uppercase tracking-wider text-slate-400"
              >
                Unit Name
              </label>
              <input
                id="officer-create-unit"
                name="unit_name"
                type="text"
                maxLength={200}
                value={unitName}
                onChange={(e) => setUnitName(e.target.value)}
                className="rounded border border-hairline bg-obsidian px-2.5 py-2 text-xs text-slate-100 focus:border-cyanIntel"
              />
            </div>

            <div className="flex flex-col gap-1">
              <label
                htmlFor="officer-create-role"
                className="font-mono text-[10px] uppercase tracking-wider text-slate-400"
              >
                Role <span aria-hidden="true">*</span>
              </label>
              <select
                id="officer-create-role"
                name="role"
                value={role}
                onChange={(e) => setRole(e.target.value as OfficerRole)}
                className="rounded border border-hairline bg-obsidian px-2.5 py-2 font-mono text-xs text-slate-100 focus:border-cyanIntel"
              >
                {ROLE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-col gap-1">
              <label
                htmlFor="officer-create-password"
                className="font-mono text-[10px] uppercase tracking-wider text-slate-400"
              >
                Initial Password (8+ chars) <span aria-hidden="true">*</span>
              </label>
              <div className="flex gap-1.5">
                <input
                  id="officer-create-password"
                  name="password"
                  type={showCreatePw ? "text" : "password"}
                  required
                  minLength={8}
                  maxLength={256}
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (createError) setCreateError(null);
                  }}
                  className="min-w-0 flex-1 rounded border border-hairline bg-obsidian px-2.5 py-2 font-mono text-xs text-slate-100 focus:border-cyanIntel"
                />
                <button
                  type="button"
                  aria-pressed={showCreatePw}
                  aria-label={showCreatePw ? "Hide password" : "Show password"}
                  onClick={() => setShowCreatePw((v) => !v)}
                  className="inline-flex items-center justify-center rounded border border-hairline bg-elevated px-2.5 text-slate-300 hover:border-cyanIntel/60 hover:text-cyanIntel"
                >
                  {showCreatePw ? (
                    <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>
          </div>

          {createError && (
            <div
              role="alert"
              className="mt-3 rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-3 py-2 font-mono text-xs text-crimsonCrit"
            >
              {createError}
            </div>
          )}

          <div className="mt-3 flex items-center justify-between gap-3">
            <p className="font-mono text-[10px] text-slate-500">
              Passwords are stored exclusively as salted scrypt hashes.
            </p>
            <button
              type="submit"
              disabled={creating}
              className="inline-flex items-center gap-1.5 rounded border border-cyanIntel/60 bg-cyanIntel/15 px-3.5 py-1.5 font-mono text-xs font-semibold uppercase tracking-wider text-cyanIntel transition-colors hover:bg-cyanIntel/25 disabled:opacity-50"
            >
              {creating ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              Create Officer
            </button>
          </div>
        </form>
      </div>

      {/* Native modal <dialog> for password resets */}
      <dialog
        ref={resetDialogRef}
        aria-labelledby={resetDialogTitleId}
        onClose={() => {
          if (resetDialogRef.current) resetDialogRef.current.returnValue = "";
          setResetTarget(null);
          setNewPassword("");
          setResetError(null);
          setShowResetPw(false);
        }}
        className="w-full max-w-md rounded-md border border-hairline bg-panel p-0 text-slate-100 shadow-2xl"
      >
        <div className="border-b border-hairline px-5 py-3.5">
          <h1 id={resetDialogTitleId} className="font-mono text-sm font-semibold uppercase tracking-wider text-slate-100">
            Reset Password
          </h1>
          <p className="mt-0.5 font-mono text-[11px] text-slate-400">
            Officer: <span className="text-cyanIntel">{resetTarget?.username ?? "—"}</span>
          </p>
        </div>

        <form onSubmit={(e) => void handleResetPassword(e)} className="space-y-3.5 p-5">
          <div className="flex flex-col gap-1">
            <label
              htmlFor="officer-reset-password"
              className="font-mono text-[10px] uppercase tracking-wider text-slate-400"
            >
              New Password (8+ characters) <span aria-hidden="true">*</span>
            </label>
            <div className="flex gap-1.5">
              <input
                id="officer-reset-password"
                name="password"
                type={showResetPw ? "text" : "password"}
                required
                minLength={8}
                maxLength={256}
                autoFocus
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => {
                  setNewPassword(e.target.value);
                  if (resetError) setResetError(null);
                }}
                className="min-w-0 flex-1 rounded border border-hairline bg-obsidian px-2.5 py-2 font-mono text-xs text-slate-100 focus:border-cyanIntel"
              />
              <button
                type="button"
                aria-pressed={showResetPw}
                aria-label={showResetPw ? "Hide new password" : "Show new password"}
                onClick={() => setShowResetPw((v) => !v)}
                className="inline-flex items-center justify-center rounded border border-hairline bg-elevated px-2.5 text-slate-300 hover:border-cyanIntel/60 hover:text-cyanIntel"
              >
                {showResetPw ? (
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
            <p className="font-mono text-[10px] text-slate-500">
              Existing JWT sessions and queued WebSocket tickets for this officer will be revoked immediately.
            </p>
          </div>

          {resetError && (
            <div
              role="alert"
              className="rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-3 py-2 font-mono text-xs text-crimsonCrit"
            >
              {resetError}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={closeResetDialog}
              className="rounded border border-hairline bg-elevated px-3 py-1.5 font-mono text-xs uppercase text-slate-300 hover:text-slate-100"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={resetting}
              className="inline-flex items-center gap-1.5 rounded border border-cyanIntel/60 bg-cyanIntel/15 px-3 py-1.5 font-mono text-xs font-semibold uppercase text-cyanIntel hover:bg-cyanIntel/25 disabled:opacity-50"
            >
              {resetting && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
              Update Password
            </button>
          </div>
        </form>
      </dialog>
    </section>
  );
}
