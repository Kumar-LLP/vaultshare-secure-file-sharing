import { useCallback, useEffect, useState, type FormEvent } from "react";
import { KeyRound, Laptop, LogOut, ShieldCheck } from "lucide-react";
import { ApiError, apiRequest, type SessionItem } from "../api/client";
import { useAuth } from "../contexts/AuthContext";
import { formatDate } from "../lib/format";

export function SettingsPage() {
  const { user, refreshUser, setUser } = useAuth();
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const [qrSvg, setQrSvg] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  const reportError = (error: unknown) => {
    setErr(error instanceof ApiError ? error.message : "Could not complete the request. Try again.");
  };

  const loadSessions = useCallback(async () => {
    setSessions(await apiRequest<SessionItem[]>("/api/v1/auth/sessions"));
  }, []);

  useEffect(() => {
    void loadSessions().catch(reportError);
  }, [loadSessions]);

  const onChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      const res = await apiRequest<{ message: string }>("/api/v1/auth/change-password", {
        method: "POST",
        body: { current_password: curPw, new_password: newPw },
      });
      setMsg(res.message);
      setCurPw("");
      setNewPw("");
      await loadSessions();
    } catch (e2) {
      setErr(e2 instanceof ApiError ? e2.message : "Password change failed.");
    }
  };

  const start2fa = async () => {
    setErr(null);
    const res = await apiRequest<{ secret: string; qr_svg: string }>("/api/v1/auth/2fa/setup", {
      method: "POST",
      body: {},
    });
    setSecret(res.secret);
    setQrSvg(res.qr_svg);
  };

  const confirm2fa = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      const res = await apiRequest<{ recovery_codes: string[] }>("/api/v1/auth/2fa/confirm", {
        method: "POST",
        body: { code: totpCode },
      });
      setRecoveryCodes(res.recovery_codes);
      setQrSvg(null);
      setTotpCode("");
      await refreshUser();
    } catch (e2) {
      setErr(e2 instanceof ApiError ? e2.message : "Invalid code.");
    }
  };

  const revokeSession = async (id: string) => {
    await apiRequest(`/api/v1/auth/sessions/${id}`, { method: "DELETE" });
    await loadSessions();
  };

  const logoutAll = async () => {
    await apiRequest("/api/v1/auth/logout-all", { method: "POST" });
    setUser(null);
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <h1 className="text-2xl font-bold tracking-tight">Account & Security Settings</h1>
      {err && <div className="rounded-xl bg-red-500/10 p-3 text-xs text-red-500">{err}</div>}
      {msg && <div className="rounded-xl bg-emerald-500/10 p-3 text-xs text-emerald-600">{msg}</div>}

      {/* Change password */}
      <section className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3 text-xs">
        <div className="font-semibold flex items-center gap-2 text-sm">
          <KeyRound className="h-4 w-4 text-emerald-500" /> Change Password
        </div>
        <form onSubmit={onChangePassword} className="grid sm:grid-cols-2 gap-3">
          <input
            type="password"
            placeholder="Current password"
            value={curPw}
            onChange={(e) => setCurPw(e.target.value)}
            required
            className="rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
          />
          <input
            type="password"
            placeholder="New password (min 12 chars)"
            value={newPw}
            onChange={(e) => setNewPw(e.target.value)}
            required
            minLength={12}
            className="rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
          />
          <button type="submit" className="sm:col-span-2 rounded-xl bg-emerald-600 py-2 font-semibold text-white">
            Update Password (Signs out other devices)
          </button>
        </form>
      </section>

      {/* TOTP 2FA */}
      <section className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3 text-xs">
        <div className="flex items-center justify-between">
          <div className="font-semibold flex items-center gap-2 text-sm">
            <ShieldCheck className="h-4 w-4 text-emerald-500" /> Two-Factor Authentication (TOTP)
          </div>
          <span
            className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold ${
              user?.totp_enabled
                ? "bg-emerald-500/15 text-emerald-600"
                : "bg-amber-500/15 text-amber-600"
            }`}
          >
            {user?.totp_enabled ? "Enabled" : "Not Enabled"}
          </span>
        </div>

        {!user?.totp_enabled && !qrSvg && (
          <button
            type="button"
            onClick={() => void start2fa().catch(reportError)}
            className="rounded-xl bg-emerald-600 px-4 py-2 font-semibold text-white"
          >
            Enable 2FA
          </button>
        )}

        {qrSvg && (
          <form onSubmit={confirm2fa} className="space-y-3">
            <div
              className="w-44 h-44 rounded-xl bg-white p-2 [&>svg]:w-full [&>svg]:h-full"
              dangerouslySetInnerHTML={{ __html: qrSvg }}
            />
            <div className="font-mono text-[11px] bg-slate-100 dark:bg-slate-950 rounded-lg px-3 py-2 break-all">
              {secret}
            </div>
            <div className="flex gap-2">
              <input
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="6-digit code"
                required
                className="flex-1 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
              />
              <button type="submit" className="rounded-xl bg-emerald-600 px-4 py-2 font-semibold text-white">
                Confirm
              </button>
            </div>
          </form>
        )}

        {recoveryCodes && (
          <div className="space-y-2">
            <div className="text-amber-600 dark:text-amber-400 font-medium">
              Save these single-use recovery codes now:
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 rounded-xl bg-slate-50 dark:bg-slate-950 p-3 font-mono text-[11px]">
              {recoveryCodes.map((c) => <div key={c}>{c}</div>)}
            </div>
          </div>
        )}
      </section>

      {/* Active Sessions */}
      <section className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3 text-xs">
        <div className="flex items-center justify-between">
          <div className="font-semibold flex items-center gap-2 text-sm">
            <Laptop className="h-4 w-4 text-emerald-500" /> Active Sessions
          </div>
          <button
            type="button"
            onClick={() => void logoutAll().catch(reportError)}
            className="inline-flex items-center gap-1 rounded-xl border border-red-300 dark:border-red-500/40 px-3 py-1.5 text-red-600 dark:text-red-400 font-semibold hover:bg-red-500/10"
          >
            <LogOut className="h-3.5 w-3.5" /> Log out all devices
          </button>
        </div>

        <div className="divide-y divide-slate-100 dark:divide-slate-800">
          {sessions.map((s) => (
            <div key={s.id} className="flex items-center justify-between py-2.5 gap-3">
              <div className="min-w-0">
                <div className="font-medium truncate">
                  {s.user_agent || "Unknown browser"}{" "}
                  {s.is_current && (
                    <span className="ml-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-600">
                      Current
                    </span>
                  )}
                </div>
                <div className="text-[11px] text-slate-500">
                  IP {s.ip_address || "—"} • Active {formatDate(s.last_active_at)}
                </div>
              </div>
              {!s.is_current && (
                <button
                  type="button"
                  onClick={() => void revokeSession(s.id).catch(reportError)}
                  className="text-red-500 hover:underline shrink-0"
                >
                  Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
