import { verifiedDownload } from "../lib/download";
import { useEffect, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";
import { AlertCircle, Clock, Download, FileKey2, Lock, Mail, ShieldCheck } from "lucide-react";
import { ApiError, apiRequest } from "../api/client";
import { ThemeToggle } from "../components/ThemeToggle";
import { formatBytes, formatDate } from "../lib/format";

interface PublicLinkInfo {
  filename: string;
  size_bytes: number;
  mime_type: string;
  is_e2ee: boolean;
  expires_at: string;
  remaining_downloads: number | null;
  requires_password: boolean;
  requires_email_otp: boolean;
}

export function PublicLinkPage() {
  const { token } = useParams<{ token: string }>();
  const [info, setInfo] = useState<PublicLinkInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const [password, setPassword] = useState("");
  const [email, setEmail] = useState("");
  const [otp, setOtp] = useState("");
  const [otpSent, setOtpSent] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [downloadedMsg, setDownloadedMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!token) return;
    apiRequest<PublicLinkInfo>(`/api/v1/public/links/${encodeURIComponent(token)}`)
      .then(setInfo)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Link unavailable."))
      .finally(() => setLoading(false));
  }, [token]);

  const sendOtp = async () => {
    if (!token || !email) return;
    setError(null);
    try {
      await apiRequest(`/api/v1/public/links/${encodeURIComponent(token)}/request-otp`, {
        method: "POST",
        body: { email },
      });
      setOtpSent(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not send verification code.");
    }
  };

  const onDownload = async (e: FormEvent) => {
    e.preventDefault();
    if (!token || !info) return;
    setDownloading(true);
    setError(null);
    setDownloadedMsg(null);
    try {
      const res = await fetch(`/api/v1/public/links/${encodeURIComponent(token)}/download`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          password: password || undefined,
          email_otp: otp || undefined,
        }),
      });
      if (!res.ok) {
        let msg = `Download failed (HTTP ${res.status})`;
        try {
          const data = await res.json();
          if (data?.detail) msg = data.detail;
        } catch {
          // ignore
        }
        throw new Error(msg);
      }

      const { blob, sha } = await verifiedDownload(res);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = info.is_e2ee ? `${info.filename}.enc` : info.filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);

      setPassword("");
      setOtp("");
      setDownloadedMsg(`Integrity verified (SHA-256: ${sha.slice(0, 16)}...). Download started.`);
      if (info.remaining_downloads !== null) {
        setInfo({ ...info, remaining_downloads: Math.max(0, info.remaining_downloads - 1) });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download failed.");
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-4 bg-gradient-to-br from-slate-100 via-white to-emerald-50/40 dark:from-slate-950 dark:via-slate-900 dark:to-slate-950">
      <div className="absolute top-4 right-4">
        <ThemeToggle />
      </div>
      <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-7 shadow-xl">
        <div className="flex items-center gap-3 mb-5">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
            <FileKey2 className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight">VaultShare Secure Link</h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">Encrypted temporary download</p>
          </div>
        </div>

        {loading && <p className="text-sm text-slate-500">Checking link...</p>}

        {error && (
          <div className="mb-4 flex items-start gap-2 rounded-xl bg-red-500/10 border border-red-500/30 p-3 text-xs text-red-600 dark:text-red-400">
            <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {downloadedMsg && (
          <div className="mb-4 flex items-start gap-2 rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-3 text-xs text-emerald-700 dark:text-emerald-300">
            <ShieldCheck className="h-4 w-4 shrink-0 mt-0.5" />
            <span>{downloadedMsg}</span>
          </div>
        )}

        {info && (
          <form onSubmit={onDownload} className="space-y-4">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4 space-y-2">
              <div className="text-sm font-semibold break-all">{info.filename}</div>
              <div className="flex flex-wrap items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
                <span>{formatBytes(info.size_bytes)}</span>
                <span className="inline-flex items-center gap-1">
                  <Clock className="h-3.5 w-3.5" /> Expires {formatDate(info.expires_at)}
                </span>
              </div>
              {info.remaining_downloads !== null && (
                <div className="text-xs font-medium text-amber-600 dark:text-amber-400">
                  {info.remaining_downloads} download(s) remaining
                </div>
              )}
              {info.is_e2ee && (
                <div className="text-[11px] text-amber-600 dark:text-amber-400">
                  Download the encrypted file, then <Link className="underline" to="/decrypt" target="_blank" rel="noreferrer">decrypt it locally</Link> with the sender’s key and IV.
                </div>
              )}
            </div>

            {info.requires_password && (
              <div>
                <label className="flex items-center gap-1.5 text-xs font-medium mb-1">
                  <Lock className="h-3.5 w-3.5" /> Link Password
                </label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm outline-none focus:border-emerald-500"
                />
              </div>
            )}

            {info.requires_email_otp && (
              <div className="space-y-2">
                <label className="flex items-center gap-1.5 text-xs font-medium">
                  <Mail className="h-3.5 w-3.5" /> Recipient Email Verification
                </label>
                <div className="flex gap-2">
                  <input
                    type="email"
                    placeholder="you@example.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="flex-1 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                  <button
                    type="button"
                    onClick={() => void sendOtp()}
                    className="rounded-xl border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Send code
                  </button>
                </div>
                {otpSent && (
                  <p className="text-[11px] text-emerald-600 dark:text-emerald-400">
                    If authorized, a 6-digit code was sent to your inbox.
                  </p>
                )}
                <input
                  type="text"
                  inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6}
                  placeholder="6-digit email code"
                  value={otp}
                  onChange={(e) => setOtp(e.target.value)}
                  required
                  className="w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={downloading || info.remaining_downloads === 0}
              className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2.5 text-sm font-semibold text-white transition-colors"
            >
              <Download className="h-4 w-4" />
              {downloading ? "Verifying & Downloading..." : "Download Securely"}
            </button>
          </form>
        )}
        {!info && !loading && <Link className="text-sm underline" to="/decrypt">Decrypt an existing download</Link>}
      </div>
    </div>
  );
}
