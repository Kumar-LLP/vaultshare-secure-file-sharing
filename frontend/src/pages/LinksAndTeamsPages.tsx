import { Modal } from "../components/Modal";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Ban, Plus, Trash2, Users } from "lucide-react";
import { ApiError, apiRequest, type DirectoryUser, type ShareLinkItem, type TeamItem } from "../api/client";
import { useAuth } from "../contexts/AuthContext";
import { formatDate } from "../lib/format";

export function MyLinksPage() {
  const [links, setLinks] = useState<ShareLinkItem[]>([]);
  const [err, setErr] = useState<string | null>(null);

  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("All links");
  const [pending, setPending] = useState<ShareLinkItem | null>(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      setErr(null);
      setLinks(await apiRequest<ShareLinkItem[]>("/api/v1/links"));
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "Failed to load links.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const onRevoke = async () => {
    if (!pending || busy) return;
    setBusy(true);
    setErr(null);
    try {
      await apiRequest(`/api/v1/links/${pending.id}`, { method: "DELETE" });
      setLinks(prev => prev.map(link => link.id === pending.id ? { ...link, is_revoked: true } : link));
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "Could not revoke the link. Refresh to check its status.");
    } finally {
      setBusy(false);
      setPending(null);
    }
  };

  const active = (l: ShareLinkItem) => !l.is_revoked && !l.is_expired && !l.is_exhausted && !l.is_unavailable;
  const groups: Record<string, (link: ShareLinkItem) => boolean> = {
    "All links": () => true,
    Active: active,
    "Token only": l => active(l) && !l.has_password && !l.allowed_email,
    "Expires in 24h": l => active(l) && Date.parse(l.expires_at) <= Date.now() + 86400000,
    Inactive: l => !active(l),
  };
  const visible = links.filter(groups[filter]).filter(link =>
    [link.filename, link.label, link.allowed_email].join(" ").toLowerCase().includes(query.trim().toLowerCase())
  );

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">My Temporary Links</h1>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Review who can download your files. Anyone with a token-only link can use it while it remains active.
        </p>
      </div>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
        {Object.entries(groups).map(([name, matches]) => (
          <button key={name} aria-pressed={filter === name} onClick={() => setFilter(name)}
            className="rounded-2xl border border-slate-200 dark:border-slate-800 px-4 py-3 text-left text-xs hover:border-emerald-500 aria-pressed:border-emerald-500 aria-pressed:bg-emerald-500/10">
            {name}
            <span className="block mt-1 text-2xl font-semibold tabular-nums">{loading ? "..." : links.filter(matches).length}</span>
          </button>
        ))}
      </div>
      <div className="flex gap-3">
        <input type="search" aria-label="Search links" placeholder="Search files, labels or recipients"
          value={query} onChange={e => setQuery(e.target.value)}
          className="min-w-0 flex-1 rounded-xl border border-slate-300 dark:border-slate-700 bg-transparent p-3 text-sm" />
        <button className="px-3 text-sm font-medium" disabled={busy || loading} onClick={() => { setLoading(true); void load(); }}>Refresh</button>
      </div>
      <Modal open={!!pending} title="Revoke this link?" onClose={() => { if (!busy) setPending(null); }}>
        <p className="text-sm break-words">Recipients will lose access to <strong>{pending?.filename}</strong> through this link. This cannot be undone.</p>
        <div className="mt-5 flex justify-end gap-4 text-sm">
          <button disabled={busy} onClick={() => setPending(null)}>Cancel</button>
          <button disabled={busy} onClick={() => void onRevoke()} className="rounded-xl bg-red-600 text-white px-4 py-2">{busy ? "Revoking..." : "Revoke link"}</button>
        </div>
      </Modal>
      {err && <div role="alert" className="rounded-xl bg-red-500/10 p-3 text-xs text-red-500">{err}</div>}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500">
            <tr>
              <th className="px-4 py-3">File / Label</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Downloads</th>
              <th className="px-4 py-3">Protections</th>
              <th className="px-4 py-3">Expires</th>
              <th className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {visible.length === 0 ? (
              <tr><td colSpan={6} className="px-4 py-10 text-center text-slate-400">{loading ? "Loading links..." : err ? "Refresh to try again." : links.length ? "No matching links." : "Create a temporary link from My Files."}</td></tr>
            ) : (
              visible.map((l) => {
                const inactive = !active(l);
                const badge = l.is_revoked
                  ? "Revoked"
                  : l.is_expired
                  ? "Expired"
                  : l.is_exhausted
                  ? "Limit reached"
                  : l.is_unavailable ? "Unavailable" : "Active";
                return (
                  <tr key={l.id}>
                    <td className="px-4 py-3">
                      <div className="font-medium">{l.filename}</div>
                      {l.label && <div className="text-[11px] text-slate-500">{l.label}</div>}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          inactive
                            ? "bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400"
                            : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                        }`}
                      >
                        {badge}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      {l.download_count} / {l.max_downloads ?? "∞"}
                      {l.last_accessed_at && <div className="mt-1 text-[11px] text-slate-500">Last used {formatDate(l.last_accessed_at)}</div>}
                    </td>
                    <td className="px-4 py-3 text-slate-500">
                      {[l.has_password && "Password", l.allowed_email && `Email (${l.allowed_email})`]
                        .filter(Boolean)
                        .join(" • ") || "Token only"}
                    </td>
                    <td className="px-4 py-3 text-slate-500 whitespace-nowrap">{formatDate(l.expires_at)}</td>
                    <td className="px-4 py-3 text-right">
                      {!l.is_revoked && (
                        <button
                          type="button"
                          onClick={() => setPending(l)} disabled={busy || loading}
                          className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-red-500 hover:bg-red-500/10"
                        >
                          <Ban className="h-3.5 w-3.5" /> Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

interface TeamMemberRow {
  user_id: string;
  email: string;
  full_name: string;
  user_role: string;
  member_role: string;
}

export function TeamsPage() {
  const { user } = useAuth();
  const [teams, setTeams] = useState<TeamItem[]>([]);
  const [selected, setSelected] = useState<TeamItem | null>(null);
  const [members, setMembers] = useState<TeamMemberRow[]>([]);
  const [directory, setDirectory] = useState<DirectoryUser[]>([]);
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [addUserId, setAddUserId] = useState("");
  const [err, setErr] = useState<string | null>(null);

  const canManage = user && (user.role === "admin" || user.role === "manager");

  const loadTeams = useCallback(async () => {
    try {
      const [t, d] = await Promise.all([
        apiRequest<TeamItem[]>("/api/v1/teams"),
        apiRequest<DirectoryUser[]>("/api/v1/users/directory"),
      ]);
      setTeams(t);
      setDirectory(d);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "Failed to load teams.");
    }
  }, []);

  useEffect(() => {
    void loadTeams();
  }, [loadTeams]);

  const openTeam = async (t: TeamItem) => {
    setSelected(t);
    setMembers(await apiRequest<TeamMemberRow[]>(`/api/v1/teams/${t.id}/members`));
  };

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      await apiRequest("/api/v1/teams", { method: "POST", body: { name, description: desc || undefined } });
      setName("");
      setDesc("");
      await loadTeams();
    } catch (e2) {
      setErr(e2 instanceof ApiError ? e2.message : "Could not create team.");
    }
  };

  const onAddMember = async (e: FormEvent) => {
    e.preventDefault();
    if (!selected || !addUserId) return;
    setErr(null);
    try {
      await apiRequest(`/api/v1/teams/${selected.id}/members`, {
        method: "POST",
        body: { user_id: addUserId, member_role: "member" },
      });
      setAddUserId("");
      await openTeam(selected);
    } catch (e2) {
      setErr(e2 instanceof ApiError ? e2.message : "Could not add member.");
    }
  };

  const onRemoveMember = async (uid: string) => {
    if (!selected) return;
    await apiRequest(`/api/v1/teams/${selected.id}/members/${uid}`, { method: "DELETE" });
    await openTeam(selected);
  };

  return (
    <div className="space-y-5">
      <h1 className="text-2xl font-bold tracking-tight">Teams</h1>
      {err && <div className="rounded-xl bg-red-500/10 p-3 text-xs text-red-500">{err}</div>}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="space-y-3">
          {canManage && (
            <form onSubmit={onCreate} className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-2.5 text-xs">
              <div className="font-semibold flex items-center gap-1.5"><Plus className="h-4 w-4" /> New Team</div>
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Team name" required className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2" />
              <input value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="Description (optional)" className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2" />
              <button type="submit" className="w-full rounded-xl bg-emerald-600 py-2 font-semibold text-white">Create Team</button>
            </form>
          )}

          <div className="space-y-2">
            {teams.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => void openTeam(t)}
                className={`w-full text-left rounded-xl border p-3.5 text-xs transition-colors ${
                  selected?.id === t.id
                    ? "border-emerald-500 bg-emerald-500/10"
                    : "border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800"
                }`}
              >
                <div className="font-semibold flex items-center gap-2"><Users className="h-4 w-4 text-emerald-500" /> {t.name}</div>
                <div className="text-slate-500 mt-0.5">{t.description || `Role: ${t.my_role}`}</div>
              </button>
            ))}
          </div>
        </div>

        <div className="lg:col-span-2 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 text-xs">
          {!selected ? (
            <p className="text-slate-400">Select a team to view members.</p>
          ) : (
            <div className="space-y-4">
              <div className="font-bold text-base">{selected.name} — Members</div>
              {canManage && (
                <form onSubmit={onAddMember} className="flex gap-2">
                  <select
                    value={addUserId}
                    onChange={(e) => setAddUserId(e.target.value)}
                    required
                    className="flex-1 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
                  >
                    <option value="">Select user to add...</option>
                    {directory.map((u) => (
                      <option key={u.id} value={u.id}>{u.email} ({u.role})</option>
                    ))}
                  </select>
                  <button type="submit" className="rounded-xl bg-emerald-600 px-4 py-2 font-semibold text-white">Add</button>
                </form>
              )}
              <div className="divide-y divide-slate-100 dark:divide-slate-800">
                {members.map((m) => (
                  <div key={m.user_id} className="flex items-center justify-between py-2.5">
                    <div>
                      <div className="font-medium">{m.full_name} ({m.email})</div>
                      <div className="text-[11px] text-slate-500">Team role: {m.member_role} • System role: {m.user_role}</div>
                    </div>
                    {canManage && m.user_id !== user?.id && (
                      <button type="button" onClick={() => void onRemoveMember(m.user_id)} className="text-red-500 hover:bg-red-500/10 rounded-lg p-1.5">
                        <Trash2 className="h-4 w-4" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
