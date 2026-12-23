import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Download, ShieldCheck } from "lucide-react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  ApiError,
  apiRequest,
  type AuditLogItem,
  type SecurityAlertItem,
  type ShareLinkItem,
  type User,
  type UserRole,
} from "../api/client";
import { useAuth } from "../contexts/AuthContext";
import { formatBytes, formatDate } from "../lib/format";

interface DashboardStats {
  total_users: number;
  active_users: number;
  total_files: number;
  total_storage_bytes: number;
  active_links: number;
  failed_logins_24h: number;
  downloads_24h: number;
  open_alerts: number;
  roles_breakdown: Record<string, number>;
}

export function AdminPage() {
  const { user: currentUser } = useAuth();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [links, setLinks] = useState<ShareLinkItem[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlertItem[]>([]);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [s, u, l, a] = await Promise.all([
        apiRequest<DashboardStats>("/api/v1/admin/dashboard"),
        apiRequest<User[]>("/api/v1/admin/users"),
        apiRequest<ShareLinkItem[]>("/api/v1/admin/links"),
        apiRequest<SecurityAlertItem[]>("/api/v1/admin/alerts"),
      ]);
      setStats(s);
      setUsers(u);
      setLinks(l);
      setAlerts(a);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "Failed to load admin data.");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const updateUser = async (id: string, body: Record<string, unknown>) => {
    setErr(null);
    try {
      await apiRequest(`/api/v1/admin/users/${id}`, { method: "PATCH", body });
      await load();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "Update failed.");
    }
  };

  const disableLink = async (id: string) => {
    await apiRequest(`/api/v1/admin/links/${id}/disable`, { method: "POST" });
    await load();
  };

  const resolveAlert = async (id: string) => {
    await apiRequest(`/api/v1/admin/alerts/${id}/resolve`, { method: "POST" });
    await load();
  };

  const roleChart = stats
    ? Object.entries(stats.roles_breakdown).map(([role, count]) => ({ role, count }))
    : [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Admin Dashboard</h1>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Privacy by design: Admins manage accounts, quotas, and links — private file contents remain inaccessible by default.
        </p>
      </div>

      {err && <div className="rounded-xl bg-red-500/10 p-3 text-xs text-red-500">{err}</div>}

      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {[
            ["Users", `${stats.active_users} / ${stats.total_users}`],
            ["Storage Used", formatBytes(stats.total_storage_bytes)],
            ["Downloads (24h)", stats.downloads_24h],
            ["Failed Logins (24h)", stats.failed_logins_24h],
            ["Encrypted Files", stats.total_files],
            ["Active Links", stats.active_links],
            ["Open Alerts", stats.open_alerts],
          ].map(([label, val]) => (
            <div key={String(label)} className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
              <div className="text-[11px] text-slate-500 dark:text-slate-400">{label}</div>
              <div className="mt-1 text-xl font-bold">{val}</div>
            </div>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="text-xs font-semibold mb-3">Users by Role</div>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={roleChart}>
                <XAxis dataKey="role" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="count" fill="#10b981" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="text-xs font-semibold mb-3">Security Alerts</div>
          <div className="space-y-2 max-h-48 overflow-y-auto text-xs">
            {alerts.length === 0 ? (
              <p className="text-slate-400">No security alerts triggered.</p>
            ) : (
              alerts.map((a) => (
                <div key={a.id} className="flex items-start justify-between gap-2 rounded-xl bg-slate-50 dark:bg-slate-950 p-2.5">
                  <div>
                    <div className="font-semibold flex items-center gap-1.5">
                      <AlertTriangle className={`h-3.5 w-3.5 ${a.severity === "critical" || a.severity === "high" ? "text-red-500" : "text-amber-500"}`} />
                      {a.kind}
                    </div>
                    <div className="text-slate-500">{a.summary}</div>
                  </div>
                  {!a.resolved_at ? (
                    <button type="button" onClick={() => void resolveAlert(a.id)} className="text-emerald-600 hover:underline shrink-0">
                      Resolve
                    </button>
                  ) : (
                    <span className="text-[10px] text-slate-400 shrink-0">Resolved</span>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* User Management */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold">User Management</div>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase text-slate-500">
            <tr>
              <th className="px-4 py-2.5">User</th>
              <th className="px-4 py-2.5">Role</th>
              <th className="px-4 py-2.5">Storage</th>
              <th className="px-4 py-2.5">2FA</th>
              <th className="px-4 py-2.5">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {users.map((u) => {
              const isSelf = u.id === currentUser?.id;
              return (
                <tr key={u.id}>
                  <td className="px-4 py-2.5">
                    <div className="font-medium">{u.full_name}</div>
                    <div className="text-[11px] text-slate-500">{u.email}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    <select
                      disabled={isSelf}
                      value={u.role}
                      onChange={(e) => void updateUser(u.id, { role: e.target.value as UserRole })}
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1 text-xs disabled:opacity-50"
                    >
                      {["admin", "manager", "user", "viewer", "auditor"].map((r) => (
                        <option key={r} value={r}>{r}</option>
                      ))}
                    </select>
                  </td>
                  <td className="px-4 py-2.5 text-slate-500">
                    {formatBytes(u.storage_used_bytes)} / {formatBytes(u.storage_quota_bytes)}
                  </td>
                  <td className="px-4 py-2.5">{u.totp_enabled ? "Enabled" : "Off"}</td>
                  <td className="px-4 py-2.5">
                    <button
                      disabled={isSelf}
                      type="button"
                      onClick={() => void updateUser(u.id, { is_active: !u.is_active })}
                      className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold disabled:opacity-50 ${
                        u.is_active ? "bg-emerald-500/15 text-emerald-600" : "bg-red-500/15 text-red-500"
                      }`}
                    >
                      {u.is_active ? "Active" : "Disabled"}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Links Metadata Moderation */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold">Active Links (Metadata Only)</div>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase text-slate-500">
            <tr>
              <th className="px-4 py-2.5">Owner</th>
              <th className="px-4 py-2.5">Downloads</th>
              <th className="px-4 py-2.5">Expires</th>
              <th className="px-4 py-2.5 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {links.map((l) => (
              <tr key={l.id}>
                <td className="px-4 py-2.5">{l.owner_email}</td>
                <td className="px-4 py-2.5">{l.download_count} / {l.max_downloads ?? "∞"}</td>
                <td className="px-4 py-2.5 text-slate-500">{formatDate(l.expires_at)}</td>
                <td className="px-4 py-2.5 text-right">
                  {!l.is_revoked ? (
                    <button type="button" onClick={() => void disableLink(l.id)} className="text-red-500 hover:underline">
                      Disable
                    </button>
                  ) : (
                    <span className="text-slate-400">Disabled</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function AuditLogsPage() {
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [action, setAction] = useState("");
  const [result, setResult] = useState("");
  const [actorEmail, setActorEmail] = useState("");
  const [chainStatus, setChainStatus] = useState<{ valid: boolean; checked: number; reason?: string } | null>(null);

  const load = useCallback(async () => {
    const p = new URLSearchParams({ limit: "150" });
    if (action) p.set("action", action);
    if (result) p.set("result", result);
    if (actorEmail) p.set("actor_email", actorEmail);
    setLogs(await apiRequest<AuditLogItem[]>(`/api/v1/audit/logs?${p.toString()}`));
  }, [action, result, actorEmail]);

  useEffect(() => {
    void load();
  }, [load]);

  const verifyChain = async () => {
    setChainStatus(await apiRequest("/api/v1/audit/verify"));
  };

  const exportCsv = () => {
    const p = new URLSearchParams();
    if (action) p.set("action", action);
    if (result) p.set("result", result);
    if (actorEmail) p.set("actor_email", actorEmail);
    window.location.href = `/api/v1/audit/export?${p.toString()}`;
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Tamper-Evident Audit Logs</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Every entry is linked by a SHA-256 hash chain to detect modification or deletion.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void verifyChain()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white"
          >
            <ShieldCheck className="h-4 w-4" /> Verify Hash Chain
          </button>
          <button
            type="button"
            onClick={exportCsv}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-semibold"
          >
            <Download className="h-4 w-4" /> Export CSV
          </button>
        </div>
      </div>

      {chainStatus && (
        <div
          className={`flex items-center gap-2 rounded-xl border px-4 py-3 text-xs ${
            chainStatus.valid
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
              : "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400"
          }`}
        >
          <CheckCircle2 className="h-4 w-4" />
          {chainStatus.valid
            ? `Hash chain VALID — ${chainStatus.checked} log entries cryptographically verified.`
            : `Hash chain BROKEN: ${chainStatus.reason}`}
        </div>
      )}

      <div className="flex flex-wrap gap-2 text-xs">
        <input
          placeholder="Filter action (e.g. file.download)"
          value={action}
          onChange={(e) => setAction(e.target.value)}
          className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
        />
        <input
          placeholder="Actor email"
          value={actorEmail}
          onChange={(e) => setActorEmail(e.target.value)}
          className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
        />
        <select
          value={result}
          onChange={(e) => setResult(e.target.value)}
          className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2"
        >
          <option value="">All results</option>
          <option value="success">success</option>
          <option value="denied">denied</option>
          <option value="error">error</option>
        </select>
      </div>

      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase text-slate-500">
            <tr>
              <th className="px-3 py-2.5">#</th>
              <th className="px-3 py-2.5">When</th>
              <th className="px-3 py-2.5">Actor</th>
              <th className="px-3 py-2.5">Action</th>
              <th className="px-3 py-2.5">Result</th>
              <th className="px-3 py-2.5">IP</th>
              <th className="px-3 py-2.5">Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono text-[11px]">
            {logs.map((r) => (
              <tr key={r.seq}>
                <td className="px-3 py-2">{r.seq}</td>
                <td className="px-3 py-2 font-sans whitespace-nowrap text-slate-500">{formatDate(r.created_at)}</td>
                <td className="px-3 py-2 font-sans">{r.actor_email || "anonymous"}</td>
                <td className="px-3 py-2">{r.action}</td>
                <td className="px-3 py-2">
                  <span className={`font-sans rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                    r.result === "success"
                      ? "bg-emerald-500/15 text-emerald-600"
                      : r.result === "denied"
                      ? "bg-amber-500/15 text-amber-600"
                      : "bg-red-500/15 text-red-500"
                  }`}>
                    {r.result}
                  </span>
                </td>
                <td className="px-3 py-2 text-slate-500">{r.ip_address || "—"}</td>
                <td className="px-3 py-2 text-slate-400">{r.entry_hash.slice(0, 12)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
