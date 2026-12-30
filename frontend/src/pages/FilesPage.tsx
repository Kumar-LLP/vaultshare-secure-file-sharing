import { Link } from "react-router-dom";
import { verifiedDownload } from "../lib/download";
import { useCallback, useEffect, useMemo, useRef, useState, type DragEvent, type FormEvent } from "react";
import {
  Check,
  Copy,
  Download,
  FileText,
  FolderPlus,
  History,
  Link2,
  Lock,
  RotateCcw,
  Search,
  Share2,
  ShieldAlert,
  Trash2,
  Upload,
} from "lucide-react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import {
  ApiError,
  apiRequest,
  uploadStreamWithProgress,
  type DirectoryUser,
  type FileDetail,
  type FileItem,
  type FolderItem,
  type SharePermissionItem,
  type TeamItem,
} from "../api/client";
import { Modal } from "../components/Modal";
import { useAuth } from "../contexts/AuthContext";
import { encryptFileInBrowser } from "../crypto/e2ee";
import { cn, formatBytes, formatDate } from "../lib/format";

const CHART_COLORS = ["#10b981", "#3b82f6", "#8b5cf6", "#f59e0b", "#ef4444", "#64748b"];

interface StorageStats {
  used_bytes: number;
  quota_bytes: number;
  categories: { name: string; bytes: number }[];
}

export function FilesPage({ scope }: { scope: "mine" | "shared" | "trash" }) {
  const { user, refreshUser } = useAuth();
  const [files, setFiles] = useState<FileItem[]>([]);
  const [folders, setFolders] = useState<FolderItem[]>([]);
  const [selectedFolder, setSelectedFolder] = useState<string | null>(null);
  const [storage, setStorage] = useState<StorageStats | null>(null);
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<"updated_at" | "name" | "size" | "created_at">("updated_at");
  const [order, setOrder] = useState<"asc" | "desc">("desc");
  const [mimeFilter, setMimeFilter] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Drag & drop + upload progress + optional E2EE
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [useE2ee, setUseE2ee] = useState(false);
  const [e2eeSavedKey, setE2eeSavedKey] = useState<{ filename: string; key: string; iv: string } | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Modals
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [folderName, setFolderName] = useState("");
  const [shareTarget, setShareTarget] = useState<FileItem | null>(null);
  const [linkTarget, setLinkTarget] = useState<FileItem | null>(null);
  const [versionTarget, setVersionTarget] = useState<FileDetail | null>(null);

  const loadAll = useCallback(async () => {
    setError(null);
    const params = new URLSearchParams({ scope, sort, order });
    if (query.trim()) params.set("q", query.trim());
    if (mimeFilter) params.set("mime_filter", mimeFilter);
    if (scope === "mine" && selectedFolder) params.set("folder_id", selectedFolder);

    try {
      const fList = await apiRequest<FileItem[]>(`/api/v1/files?${params.toString()}`);
      setFiles(fList);
      if (scope === "mine") {
        const [flds, st] = await Promise.all([
          apiRequest<FolderItem[]>("/api/v1/folders"),
          apiRequest<StorageStats>("/api/v1/files/storage-usage"),
        ]);
        setFolders(flds);
        setStorage(st);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load files.");
    }
  }, [scope, sort, order, query, mimeFilter, selectedFolder]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const performUpload = async (file: File, replaceFileId?: string) => {
    setError(null);
    setNotice(null);
    setUploading(true);
    setProgress(0);
    try {
      let body: Blob | ArrayBuffer = file;
      let isE2ee = false;
      let e2eeMeta: Record<string, string> | undefined;
      let savedKey: { filename: string; key: string; iv: string } | null = null;

      if (useE2ee && !replaceFileId) {
        if (file.name.toLowerCase().endsWith(".enc")) {
          throw new Error("This file already ends in .enc. Use Decrypt .enc file or choose the original document.");
        }
        const enc = await encryptFileInBrowser(file);
        body = enc.ciphertext;
        isE2ee = true;
        e2eeMeta = enc.metadata;
        savedKey = { filename: file.name, key: enc.keyBase64Url, iv: enc.ivBase64Url };
      }

      const init = await apiRequest<{ upload_id: string; stream_url: string }>("/api/v1/files/init", {
        method: "POST",
        body: {
          filename: file.name,
          declared_size: isE2ee ? (body as ArrayBuffer).byteLength : file.size,
          folder_id: scope === "mine" ? selectedFolder : null,
          replace_file_id: replaceFileId || null,
          is_e2ee: isE2ee,
          e2ee_metadata: e2eeMeta,
        },
      });

      const res = await uploadStreamWithProgress(init.stream_url, body, setProgress);
      if (savedKey) {
        setE2eeSavedKey(savedKey);
      } else {
        setNotice(`Uploaded & encrypted '${res.filename}' (v${res.version_number}, scan: ${res.scan_status}).`);
      }
      await loadAll();
      await refreshUser();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed.");
    } finally {
      setUploading(false);
      setProgress(0);
    }
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const f = e.dataTransfer.files?.[0];
    if (f && !uploading) void performUpload(f);
  };

  const onCreateFolder = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest("/api/v1/folders", { method: "POST", body: { name: folderName } });
      setFolderName("");
      setNewFolderOpen(false);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create folder.");
    }
  };

  const onDownload = async (file: FileItem, version?: number) => {
    setError(null);
    const url = version
      ? `/api/v1/files/${file.id}/download?version=${version}`
      : `/api/v1/files/${file.id}/download`;
    try {
      const res = await fetch(url, { credentials: "include" });
      if (!res.ok) {
        let msg = `Download failed (HTTP ${res.status})`;
        try {
          const d = await res.json();
          if (d?.detail) msg = d.detail;
        } catch {
          // ignore
        }
        throw new Error(msg);
      }
      const { blob } = await verifiedDownload(res);
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = file.is_e2ee ? `${file.filename}.enc` : file.filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(objUrl);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed.");
    }
  };

  const onTrashOrDelete = async (file: FileItem, permanent = false) => {
    if (permanent && !window.confirm(`Permanently delete "${file.filename}" and all its versions?`)) return;
    try {
      const res = await apiRequest<{ message: string }>(
        `/api/v1/files/${file.id}${permanent ? "?permanent=true" : ""}`,
        { method: "DELETE" }
      );
      setNotice(res.message);
      await loadAll();
      await refreshUser();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Delete failed.");
    }
  };

  const onRestore = async (file: FileItem) => {
    try {
      const res = await apiRequest<{ message: string }>(`/api/v1/files/${file.id}/restore`, {
        method: "POST",
      });
      setNotice(res.message);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Restore failed.");
    }
  };

  const onEmptyTrash = async () => {
    if (!window.confirm("Permanently delete every file in Trash, including files hidden by filters?")) return;
    try {
      const res = await apiRequest<{ message: string }>("/api/v1/files/trash/empty", {
        method: "DELETE",
      });
      setNotice(res.message);
      await loadAll();
      await refreshUser();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not empty trash.");
    }
  };

  const openVersions = async (file: FileItem) => {
    try {
      const detail = await apiRequest<FileDetail>(`/api/v1/files/${file.id}`);
      setVersionTarget(detail);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load versions.");
    }
  };

  const title = scope === "mine" ? "My Files" : scope === "shared" ? "Shared with Me" : "Trash";
  const canUpload = scope === "mine" && user && user.role !== "viewer" && user.role !== "auditor";

  const chartData = useMemo(
    () => (storage?.categories || []).map((c) => ({ name: c.name, value: c.bytes })),
    [storage]
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{title}</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {scope === "mine"
              ? "Standard uploads are scanned and encrypted. Browser-encrypted uploads skip scanning."
              : scope === "shared"
              ? "Files explicitly shared with you or your teams."
              : "Deleted files are automatically purged after the retention period."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {scope !== "trash" && <Link className="text-xs font-semibold underline" to="/decrypt">Decrypt .enc file</Link>}
          {scope === "mine" && (
            <button
              type="button"
              onClick={() => setNewFolderOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-semibold hover:bg-slate-50 dark:hover:bg-slate-800"
            >
              <FolderPlus className="h-4 w-4" /> New Folder
            </button>
          )}
          {scope === "trash" && files.length > 0 && (
            <button
              type="button"
              onClick={() => void onEmptyTrash()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-red-600 hover:bg-red-500 px-3.5 py-2 text-xs font-semibold text-white"
            >
              <Trash2 className="h-4 w-4" /> Empty Trash
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-600 dark:text-red-400">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-700 dark:text-emerald-300">
          {notice}
        </div>
      )}

      {/* Upload Dropzone + Storage Chart */}
      {canUpload && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
            className={cn(
              "lg:col-span-2 rounded-2xl border-2 border-dashed p-6 transition-colors flex flex-col justify-center",
              dragging
                ? "border-emerald-500 bg-emerald-500/10"
                : "border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900/60"
            )}
          >
            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void performUpload(f);
                e.target.value = "";
              }}
            />
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="flex items-start gap-3">
                <div className="rounded-xl bg-emerald-500/15 p-3 text-emerald-600 dark:text-emerald-400">
                  <Upload className="h-5 w-5" />
                </div>
                <div>
                  <div className="text-sm font-semibold">Drag & drop a file to encrypt and upload</div>
                  <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    PDF, images, Office, TXT, CSV, JSON, MD, ZIP, MP3/MP4 • Max 50 MB
                  </div>
                  <label className="mt-2.5 inline-flex items-center gap-2 text-xs cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={useE2ee}
                      onChange={(e) => setUseE2ee(e.target.checked)}
                      className="rounded accent-emerald-600"
                    />
                    <span className="inline-flex items-center gap-1 font-medium">
                      <Lock className="h-3 w-3 text-amber-500" /> Browser E2EE Mode (advanced)
                    </span>
                  </label>
                  {useE2ee && (
                    <div className="mt-1.5 flex items-start gap-1.5 text-[11px] text-amber-600 dark:text-amber-400">
                      <ShieldAlert className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                      <span>
                        Server only sees ciphertext: ClamAV cannot scan E2EE uploads, and losing the exported key means permanent data loss.
                      </span>
                    </div>
                  )}
                </div>
              </div>
              <button
                type="button"
                disabled={uploading}
                onClick={() => fileInputRef.current?.click()}
                className="shrink-0 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2.5 text-xs font-semibold text-white"
              >
                {uploading ? `Uploading ${progress}%…` : "Choose File"}
              </button>
            </div>
            {uploading && (
              <div className="mt-4 h-2 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div
                  className="h-full bg-emerald-500 transition-all duration-150"
                  style={{ width: `${progress}%` }}
                />
              </div>
            )}
          </div>

          <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex flex-col">
            <div className="text-xs font-semibold text-slate-600 dark:text-slate-300 mb-2">
              Storage including versions and trash
            </div>
            {chartData.length === 0 ? (
              <div className="flex-1 flex items-center justify-center text-xs text-slate-400">
                No files uploaded yet.
              </div>
            ) : (
              <div className="h-36">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={chartData} dataKey="value" nameKey="name" innerRadius={35} outerRadius={58} paddingAngle={2}>
                      {chartData.map((_, i) => (
                        <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip formatter={(v) => formatBytes(Number(v ?? 0))} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            )}
            <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
              {chartData.map((d, i) => (
                <span key={d.name} className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full" style={{ backgroundColor: CHART_COLORS[i % CHART_COLORS.length] }} />
                  {d.name}: {formatBytes(d.value)}
                </span>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Folder pills + search/sort/filter bar */}
      <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-center justify-between">
        <div className="flex items-center gap-2 overflow-x-auto pb-1">
          {scope === "mine" && (
            <>
              <button
                type="button"
                onClick={() => setSelectedFolder(null)}
                className={cn(
                  "rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap",
                  selectedFolder === null
                    ? "bg-emerald-600 text-white"
                    : "bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                )}
              >
                All Files
              </button>
              {folders.map((fld) => (
                <button
                  key={fld.id}
                  type="button"
                  onClick={() => setSelectedFolder(fld.id)}
                  className={cn(
                    "rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap",
                    selectedFolder === fld.id
                      ? "bg-emerald-600 text-white"
                      : "bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700"
                  )}
                >
                  {fld.name}
                </button>
              ))}
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="h-3.5 w-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="search"
              placeholder="Search files..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 pl-8 pr-3 py-1.5 text-xs outline-none focus:border-emerald-500"
            />
          </div>
          <select
            aria-label="Filter by type"
            value={mimeFilter}
            onChange={(e) => setMimeFilter(e.target.value)}
            className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
          >
            <option value="">All types</option>
            <option value="pdf">PDF</option>
            <option value="image/">Images</option>
            <option value="text/">Text</option>
            <option value="zip">Archives</option>
          </select>
          <select
            aria-label="Sort files"
            value={`${sort}:${order}`}
            onChange={(e) => {
              const [s, o] = e.target.value.split(":") as [typeof sort, typeof order];
              setSort(s);
              setOrder(o);
            }}
            className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
          >
            <option value="updated_at:desc">Newest first</option>
            <option value="updated_at:asc">Oldest first</option>
            <option value="name:asc">Name (A-Z)</option>
            <option value="size:desc">Largest first</option>
          </select>
        </div>
      </div>

      {/* File Table */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <tr>
              <th className="px-4 py-3">Name</th>
              {scope === "shared" && <th className="px-4 py-3">Owner</th>}
              <th className="px-4 py-3">Size</th>
              <th className="px-4 py-3">Updated</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {files.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-10 text-center text-slate-400">
                  No files here yet.
                </td>
              </tr>
            ) : (
              files.map((f) => (
                <tr key={f.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="px-4 py-3 font-medium">
                    <div className="flex items-center gap-2">
                      <FileText className="h-4 w-4 text-emerald-500 shrink-0" />
                      <span className="truncate max-w-xs" title={f.filename}>{f.filename}</span>
                      {f.is_e2ee && (
                        <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-600 dark:text-amber-400">
                          E2EE
                        </span>
                      )}
                    </div>
                  </td>
                  {scope === "shared" && <td className="px-4 py-3 text-slate-500">{f.owner_email}</td>}
                  <td className="px-4 py-3 text-slate-500 whitespace-nowrap">{formatBytes(f.size_bytes)}</td>
                  <td className="px-4 py-3 text-slate-500 whitespace-nowrap">{formatDate(f.updated_at)}</td>
                  <td className="px-4 py-3">
                    <div className="flex items-center justify-end gap-1">
                      {scope !== "trash" ? (
                        <>
                          {f.permissions.can_download && (
                            <button
                              type="button"
                              title="Download"
                              onClick={() => void onDownload(f)}
                              className="rounded-lg p-1.5 hover:bg-slate-200/70 dark:hover:bg-slate-700"
                            >
                              <Download className="h-4 w-4" />
                            </button>
                          )}
                          <button
                            type="button"
                            title="Versions"
                            onClick={() => void openVersions(f)}
                            className="rounded-lg p-1.5 hover:bg-slate-200/70 dark:hover:bg-slate-700"
                          >
                            <History className="h-4 w-4" />
                          </button>
                          {f.permissions.can_share && (
                            <>
                              <button
                                type="button"
                                title="Share with user/team"
                                onClick={() => setShareTarget(f)}
                                className="rounded-lg p-1.5 hover:bg-slate-200/70 dark:hover:bg-slate-700"
                              >
                                <Share2 className="h-4 w-4" />
                              </button>
                              <button
                                type="button"
                                hidden={!f.permissions.can_download}
                                title="Create temporary link"
                                onClick={() => setLinkTarget(f)}
                                className="rounded-lg p-1.5 hover:bg-slate-200/70 dark:hover:bg-slate-700"
                              >
                                <Link2 className="h-4 w-4" />
                              </button>
                            </>
                          )}
                          {f.permissions.can_delete && (
                            <button
                              type="button"
                              title="Move to trash"
                              onClick={() => void onTrashOrDelete(f, false)}
                              className="rounded-lg p-1.5 text-red-500 hover:bg-red-500/10"
                            >
                              <Trash2 className="h-4 w-4" />
                            </button>
                          )}
                        </>
                      ) : (
                        <>
                          <button
                            type="button"
                            title="Restore"
                            onClick={() => void onRestore(f)}
                            className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-emerald-600 hover:bg-emerald-500/10"
                          >
                            <RotateCcw className="h-3.5 w-3.5" /> Restore
                          </button>
                          <button
                            type="button"
                            title="Delete permanently"
                            onClick={() => void onTrashOrDelete(f, true)}
                            className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-red-600 hover:bg-red-500/10"
                          >
                            <Trash2 className="h-3.5 w-3.5" /> Delete
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* New Folder Modal */}
      <Modal open={newFolderOpen} onClose={() => setNewFolderOpen(false)} title="Create Folder">
        <form onSubmit={onCreateFolder} className="space-y-4">
          <input
            value={folderName}
            onChange={(e) => setFolderName(e.target.value)}
            placeholder="Folder name"
            required
            autoFocus
            className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm"
          />
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setNewFolderOpen(false)} className="rounded-xl border border-slate-300 dark:border-slate-700 px-4 py-2 text-xs font-medium">
              Cancel
            </button>
            <button type="submit" className="rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white">
              Create
            </button>
          </div>
        </form>
      </Modal>

      {/* E2EE One-time Key Display Modal */}
      <Modal
        open={Boolean(e2eeSavedKey)}
        onClose={() => setE2eeSavedKey(null)}
        title="Save Your Browser E2EE Key"
      >
        {e2eeSavedKey && (
          <div className="space-y-3 text-xs">
            <p className="text-amber-600 dark:text-amber-400">
              VaultShare NEVER receives this key. Save it safely — if lost, your file cannot be decrypted!
            </p>
            <div className="rounded-xl bg-slate-100 dark:bg-slate-950 p-3 font-mono break-all space-y-2">
              <div><strong>File:</strong> {e2eeSavedKey.filename}</div>
              <div><strong>Key:</strong> {e2eeSavedKey.key}</div>
              <div><strong>IV:</strong> {e2eeSavedKey.iv}</div>
            </div>
            <button
              type="button"
              onClick={() => setE2eeSavedKey(null)}
              className="w-full rounded-xl bg-emerald-600 py-2.5 font-semibold text-white"
            >
              I saved this key
            </button>
          </div>
        )}
      </Modal>

      {shareTarget && (
        <ShareModal file={shareTarget} onClose={() => setShareTarget(null)} />
      )}
      {linkTarget && (
        <CreateLinkModal file={linkTarget} onClose={() => setLinkTarget(null)} />
      )}
      {versionTarget && (
        <VersionsModal
          file={versionTarget}
          onClose={() => setVersionTarget(null)}
          onDownload={(v) => void onDownload(versionTarget, v)}
          onUploadNewVersion={async (f) => {
            await performUpload(f, versionTarget.id);
            setVersionTarget(null);
          }}
        />
      )}
    </div>
  );
}

function ShareModal({ file, onClose }: { file: FileItem; onClose: () => void }) {
  const [shares, setShares] = useState<SharePermissionItem[]>([]);
  const [users, setUsers] = useState<DirectoryUser[]>([]);
  const [teams, setTeams] = useState<TeamItem[]>([]);
  const [subjectType, setSubjectType] = useState<"user" | "team">("user");
  const [subjectId, setSubjectId] = useState("");
  const [canDownload, setCanDownload] = useState(file.permissions.can_download);
  const [canEdit, setCanEdit] = useState(false);
  const [canShare, setCanShare] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [s, u, t] = await Promise.all([
        apiRequest<SharePermissionItem[]>(`/api/v1/files/${file.id}/shares`),
        apiRequest<DirectoryUser[]>("/api/v1/users/directory"),
        apiRequest<TeamItem[]>("/api/v1/teams"),
      ]);
      setShares(s);
      setUsers(u);
      setTeams(t);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "Failed to load shares.");
    }
  }, [file.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const onShare = async (e: FormEvent) => {
    e.preventDefault();
    if (!subjectId) return;
    setErr(null);
    try {
      await apiRequest(`/api/v1/files/${file.id}/shares`, {
        method: "POST",
        body: {
          subject_type: subjectType,
          subject_id: subjectId,
          can_view: true,
          can_download: canDownload,
          can_edit: canEdit,
          can_share: canShare,
        },
      });
      setSubjectId("");
      await load();
    } catch (e2) {
      setErr(e2 instanceof ApiError ? e2.message : "Share failed.");
    }
  };

  const onRevoke = async (permId: string) => {
    setErr(null);
    try {
      await apiRequest(`/api/v1/files/${file.id}/shares/${permId}`, { method: "DELETE" });
      await load();
    } catch (error) {
      setErr(error instanceof ApiError ? error.message : "Could not revoke access.");
    }
  };

  return (
    <Modal open onClose={onClose} title={`Share "${file.filename}"`}>
      <div className="space-y-4 text-xs">
        {err && <div className="rounded-lg bg-red-500/10 p-2.5 text-red-500">{err}</div>}
        <form onSubmit={onShare} className="space-y-3">
          <div className="flex gap-2">
            <select
              value={subjectType}
              onChange={(e) => {
                setSubjectType(e.target.value as "user" | "team");
                setSubjectId("");
              }}
              className="rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
            >
              <option value="user">User</option>
              <option value="team">Team</option>
            </select>
            <select
              aria-label="Recipient"
              value={subjectId}
              onChange={(e) => setSubjectId(e.target.value)}
              required
              className="min-w-0 flex-1 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
            >
              <option value="">Select {subjectType}...</option>
              {subjectType === "user"
                ? users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.email} ({u.role})
                    </option>
                  ))
                : teams.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
            </select>
          </div>
          <div className="flex flex-wrap gap-4">
            <label className="inline-flex items-center gap-1.5">
              <input type="checkbox" disabled={!file.permissions.can_download} checked={canDownload} onChange={(e) => setCanDownload(e.target.checked)} /> Download
            </label>
            <label className="inline-flex items-center gap-1.5">
              <input type="checkbox" disabled={!file.permissions.can_edit} checked={canEdit} onChange={(e) => setCanEdit(e.target.checked)} /> Edit
            </label>
            <label className="inline-flex items-center gap-1.5">
              <input type="checkbox" checked={canShare} onChange={(e) => setCanShare(e.target.checked)} /> Share
            </label>
          </div>
          <button type="submit" className="w-full rounded-xl bg-emerald-600 py-2 font-semibold text-white">
            Grant Access
          </button>
        </form>

        <div className="border-t border-slate-200 dark:border-slate-800 pt-3 space-y-2">
          <div className="font-semibold text-slate-600 dark:text-slate-300">Current Access</div>
          {shares.length === 0 ? (
            <p className="text-slate-400">Private — not shared with anyone.</p>
          ) : (
            shares.map((s) => (
              <div key={s.id} className="flex items-center justify-between rounded-xl bg-slate-50 dark:bg-slate-950 px-3 py-2">
                <div>
                  <div className="font-medium">{s.subject_label} <span className="text-slate-400">({s.subject_type})</span></div>
                  <div className="text-[10px] text-slate-500">
                    {[s.can_view && "view", s.can_download && "download", s.can_edit && "edit", s.can_share && "share"]
                      .filter(Boolean)
                      .join(", ")}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void onRevoke(s.id)}
                  className="text-red-500 hover:underline font-medium"
                >
                  Revoke
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    </Modal>
  );
}

function CreateLinkModal({ file, onClose }: { file: FileItem; onClose: () => void }) {
  const [preset, setPreset] = useState<"10m" | "1h" | "1d" | "7d" | "custom">("1h");
  const [customMinutes, setCustomMinutes] = useState(120);
  const [maxDownloads, setMaxDownloads] = useState<string>("1");
  const [password, setPassword] = useState("");
  const [allowedEmail, setAllowedEmail] = useState("");
  const [label, setLabel] = useState("");
  const [created, setCreated] = useState<{ url: string; qr_svg: string; expires_at: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      const res = await apiRequest<{ url: string; qr_svg: string; expires_at: string }>("/api/v1/links", {
        method: "POST",
        body: {
          file_id: file.id,
          label: label || undefined,
          preset,
          expires_in_minutes: preset === "custom" ? customMinutes : undefined,
          max_downloads: maxDownloads ? Number(maxDownloads) : undefined,
          password: password || undefined,
          allowed_email: allowedEmail || undefined,
        },
      });
      setCreated(res);
    } catch (e2) {
      setErr(e2 instanceof ApiError ? e2.message : "Could not create link.");
    }
  };

  const onCopy = async () => {
    if (!created) return;
    await navigator.clipboard.writeText(created.url);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <Modal open onClose={onClose} title={`Temporary Link for "${file.filename}"`}>
      {created ? (
        <div className="space-y-4 text-xs text-center">
          <div className="rounded-xl bg-amber-500/10 border border-amber-500/30 p-3 text-amber-700 dark:text-amber-300 text-left">
            Copy this link now — VaultShare stores only its SHA-256 hash and cannot display it again.
          </div>
          <div
            className="mx-auto w-44 h-44 rounded-xl bg-white p-2 [&>svg]:w-full [&>svg]:h-full"
            dangerouslySetInnerHTML={{ __html: created.qr_svg }}
          />
          <div className="flex items-center gap-2">
            <input
              readOnly
              value={created.url}
              className="flex-1 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 font-mono text-[11px]"
            />
            <button
              type="button"
              onClick={() => void onCopy()}
              className="inline-flex items-center gap-1 rounded-xl bg-emerald-600 px-3 py-2 text-white font-semibold"
            >
              {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <div className="text-slate-500">Expires {formatDate(created.expires_at)}</div>
        </div>
      ) : (
        <form onSubmit={onCreate} className="space-y-3 text-xs">
          {err && <div className="rounded-lg bg-red-500/10 p-2.5 text-red-500">{err}</div>}
          <div>
            <label className="block font-medium mb-1">Label (optional)</label>
            <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. Client review copy" className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-medium mb-1">Expiry</label>
              <select
                value={preset}
                onChange={(e) => setPreset(e.target.value as typeof preset)}
                className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
              >
                <option value="10m">10 minutes</option>
                <option value="1h">1 hour</option>
                <option value="1d">1 day</option>
                <option value="7d">7 days</option>
                <option value="custom">Custom (minutes)</option>
              </select>
            </div>
            <div>
              <label className="block font-medium mb-1">Max downloads</label>
              <input
                type="number"
                min="1"
                placeholder="Unlimited"
                value={maxDownloads}
                onChange={(e) => setMaxDownloads(e.target.value)}
                className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
              />
            </div>
          </div>
          {preset === "custom" && (
            <div>
              <label className="block font-medium mb-1">Custom minutes (max 30 days)</label>
              <input
                type="number"
                min="1"
                max={30 * 24 * 60}
                value={customMinutes}
                onChange={(e) => setCustomMinutes(Number(e.target.value))}
                className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
              />
            </div>
          )}
          <div>
            <label className="block font-medium mb-1">Link password (optional)</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Min 4 chars"
              className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
            />
          </div>
          <div>
            <label className="block font-medium mb-1">Allowed recipient email (optional OTP)</label>
            <input
              type="email"
              value={allowedEmail}
              onChange={(e) => setAllowedEmail(e.target.value)}
              placeholder="guest@company.com"
              className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2"
            />
          </div>
          <button type="submit" className="w-full rounded-xl bg-emerald-600 py-2.5 font-semibold text-white">
            Generate Temporary Link & QR Code
          </button>
        </form>
      )}
    </Modal>
  );
}

function VersionsModal({
  file,
  onClose,
  onDownload,
  onUploadNewVersion,
}: {
  file: FileDetail;
  onClose: () => void;
  onDownload: (version: number) => void;
  onUploadNewVersion: (f: File) => Promise<void>;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  return (
    <Modal open onClose={onClose} title={`Versions — ${file.filename}`}>
      <div className="space-y-4 text-xs">
        {file.is_e2ee && <p>Upload encrypted revisions as separate files. Keep each key and IV with the matching revision.</p>}
        {file.permissions.can_edit && !file.is_e2ee && (
          <div>
            <input
              ref={inputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void onUploadNewVersion(f);
              }}
            />
            <button
              type="button"
              onClick={() => inputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-3.5 py-2 font-semibold text-white"
            >
              <Upload className="h-3.5 w-3.5" /> Upload New Version
            </button>
          </div>
        )}
        <div className="space-y-2">
          {file.versions.map((v) => (
            <div key={v.id} className="flex items-center justify-between rounded-xl bg-slate-50 dark:bg-slate-950 p-3">
              <div>
                <div className="font-semibold">
                  v{v.version_number} • {formatBytes(v.size_bytes)}
                </div>
                <div className="text-[10px] text-slate-500 font-mono">
                  SHA-256: {v.sha256_digest.slice(0, 20)}… • scan: {v.scan_status}
                </div>
                <div className="text-[10px] text-slate-400">{formatDate(v.created_at)}</div>
              </div>
              {file.permissions.can_download && (
                <button
                  type="button"
                  onClick={() => onDownload(v.version_number)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1 hover:bg-slate-200 dark:hover:bg-slate-800"
                >
                  Download
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </Modal>
  );
}
