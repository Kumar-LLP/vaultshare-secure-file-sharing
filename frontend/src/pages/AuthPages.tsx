import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { AlertCircle, CheckCircle2, FileKey2, Lock, ShieldCheck } from "lucide-react";
import { ApiError, apiRequest, type User } from "../api/client";
import { useAuth } from "../contexts/AuthContext";
import { ThemeToggle } from "../components/ThemeToggle";

function AuthCard({ title, subtitle, children }: { title: string; subtitle: string; children: React.ReactNode }) {
  return (
    <div className="min-h-screen flex flex-col items-center justify-center p-4 bg-gradient-to-br from-slate-100 via-white to-emerald-50/40 dark:from-slate-950 dark:via-slate-900 dark:to-slate-950">
      <div className="absolute top-4 right-4">
        <ThemeToggle />
      </div>
      <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/90 p-7 shadow-xl backdrop-blur">
        <div className="flex items-center gap-3 mb-6">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
            <FileKey2 className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight">{title}</h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">{subtitle}</p>
          </div>
        </div>
        {children}
      </div>
      <p className="mt-4 flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
        <Lock className="h-3 w-3" /> Protected with Argon2id, Tink AES-256-GCM, and HTTPS
      </p>
    </div>
  );
}

const inputCls =
  "w-full rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20";
const btnPrimary =
  "w-full rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 px-4 py-2.5 text-sm font-semibold text-white transition-colors";

function tokenFromInput(value: string, path: string) {
  const raw = value.trim();
  if (!raw.includes("://")) return raw;
  const link = new URL(raw);
  if (link.origin !== location.origin || link.pathname !== path || !link.searchParams.get("token")) {
    throw new ApiError("Use the link for this VaultShare site or paste just the code.", 400);
  }
  return link.searchParams.get("token")!;
}

function InboxHelp() {
  if (location.hostname !== "localhost") return null;
  return (
    <p className="text-xs leading-5 text-slate-600 dark:text-slate-300">
      Local delivery uses <a className="underline text-emerald-600" href="http://127.0.0.1:8025" target="_blank" rel="noreferrer">Mailpit</a>.
      {" "}Copy the link or token from the newest message and paste it here.
    </p>
  );
}

function ResendVerification() {
  const [address, setAddress] = useState("");
  const [sending, setSending] = useState(false);
  const [notice, setNotice] = useState("");
  async function resend(e: FormEvent) {
    e.preventDefault();
    setSending(true);
    try {
      const result = await apiRequest<{message: string}>("/api/v1/auth/resend-verification", {
        method: "POST", body: {email: address},
      });
      setNotice(result.message);
    } catch (err) {
      setNotice(err instanceof ApiError ? err.message : "Could not request email. Please try again.");
    } finally {
      setSending(false);
    }
  }
  return (
    <details className="mt-5 border-t border-slate-200 pt-4 text-sm dark:border-slate-700">
      <summary className="cursor-pointer font-medium">Need a new verification email?</summary>
      <form className="mt-3 space-y-3" onSubmit={resend}>
        <input type="email" autoComplete="email" aria-label="Account email" placeholder="Account email"
          className={inputCls} value={address} onChange={e => setAddress(e.target.value)} required />
        <button disabled={sending} className={btnPrimary}>{sending ? "Sending..." : "Resend verification"}</button>
        <p role="status" className="text-xs">{notice}</p>
      </form>
    </details>
  );
}

export function LoginPage() {
  const navigate = useNavigate();
  const { setUser } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [retryAt, setRetryAt] = useState(0);
  const [remaining, setRemaining] = useState(0);
  useEffect(() => {
    if (!retryAt) return;
    const timer = window.setInterval(() => {
      const seconds = Math.max(0, Math.ceil((retryAt - Date.now()) / 1000));
      setRemaining(seconds);
      if (!seconds) {
        setRetryAt(0);
        if (loading || remaining) return;
    setError(null);
      }
    }, 500);
    return () => window.clearInterval(timer);
  }, [retryAt]);

  // MFA challenge states
  const [challengeToken, setChallengeToken] = useState<string | null>(null);
  const [mfaMode, setMfaMode] = useState<"verify" | "setup" | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [setupQr, setSetupQr] = useState<string | null>(null);
  const [setupSecret, setSetupSecret] = useState<string | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [pendingUser, setPendingUser] = useState<User | null>(null);

  const goHome = (u: User) => {
    setUser(u);
    if (u.role === "auditor") navigate("/audit");
    else if (u.role === "viewer") navigate("/shared");
    else navigate("/files");
  };

  const onLogin = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<{
        status: string;
        user?: User;
        challenge_token?: string;
        message?: string;
      }>("/api/v1/auth/login", {
        method: "POST",
        body: { email, password },
      });

      if (res.status === "authenticated" && res.user) {
        goHome(res.user);
      } else if (res.status === "mfa_required" && res.challenge_token) {
        setChallengeToken(res.challenge_token);
        setMfaMode("verify");
      } else if (res.status === "mfa_setup_required" && res.challenge_token) {
        setChallengeToken(res.challenge_token);
        setMfaMode("setup");
        const s = await apiRequest<{ secret: string; qr_svg: string }>("/api/v1/auth/2fa/setup", {
          method: "POST",
          body: { challenge_token: res.challenge_token },
        });
        setSetupQr(s.qr_svg);
        setSetupSecret(s.secret);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 429 && err.retryAfter > 0) {
        setRemaining(err.retryAfter);
        setRetryAt(Date.now() + err.retryAfter * 1000);
      }
      setError(err instanceof ApiError ? err.message : "Sign in failed.");
    } finally {
      setLoading(false);
    }
  };

  const onVerifyMfa = async (e: FormEvent) => {
    e.preventDefault();
    if (!challengeToken) return;
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<{ user: User }>("/api/v1/auth/2fa/verify", {
        method: "POST",
        body: { challenge_token: challengeToken, code: mfaCode },
      });
      goHome(res.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Invalid code.");
    } finally {
      setLoading(false);
    }
  };

  const onConfirmAdminSetup = async (e: FormEvent) => {
    e.preventDefault();
    if (!challengeToken) return;
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<{ recovery_codes: string[]; user: User }>(
        "/api/v1/auth/2fa/confirm",
        {
          method: "POST",
          body: { challenge_token: challengeToken, code: mfaCode },
        }
      );
      setRecoveryCodes(res.recovery_codes);
      setPendingUser(res.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Invalid code.");
    } finally {
      setLoading(false);
    }
  };

  if (recoveryCodes && pendingUser) {
    return (
      <AuthCard title="Save Your Recovery Codes" subtitle="Shown only once — store safely">
        <p className="text-xs text-slate-600 dark:text-slate-400 mb-4">
          Each code can be used once if you lose your authenticator app.
        </p>
        <div className="grid grid-cols-2 gap-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs mb-4">
          {recoveryCodes.map((c) => (
            <div key={c} className="text-center py-1 rounded bg-white dark:bg-slate-900">
              {c}
            </div>
          ))}
        </div>
        <button type="button" onClick={() => goHome(pendingUser)} className={btnPrimary}>
          I saved them — Continue to VaultShare
        </button>
      </AuthCard>
    );
  }

  if (mfaMode === "setup") {
    return (
      <AuthCard title="Set Up Required 2FA" subtitle="Mandatory for administrator accounts">
        {error && (
          <div className="mb-4 flex items-center gap-2 rounded-xl bg-red-500/10 border border-red-500/30 p-3 text-xs text-red-600 dark:text-red-400">
            <AlertCircle className="h-4 w-4 shrink-0" /> {error}
          </div>
        )}
        <p className="text-xs text-slate-600 dark:text-slate-400 mb-3">
          Scan this QR code with Google Authenticator, Authy, or 1Password, then enter the 6-digit code.
        </p>
        {setupQr && (
          <div
            className="mx-auto mb-3 w-48 h-48 rounded-xl bg-white p-2 flex items-center justify-center [&>svg]:w-full [&>svg]:h-full"
            dangerouslySetInnerHTML={{ __html: setupQr }}
          />
        )}
        {setupSecret && (
          <div className="mb-4 rounded-lg bg-slate-100 dark:bg-slate-950 px-3 py-2 text-center font-mono text-xs break-all">
            {setupSecret}
          </div>
        )}
        <form onSubmit={onConfirmAdminSetup} className="space-y-3">
          <input
            type="text"
            inputMode="numeric"
            placeholder="6-digit code"
            value={mfaCode}
            onChange={(e) => setMfaCode(e.target.value)}
            required
            className={inputCls}
            autoFocus
          />
          <button type="submit" disabled={loading} className={btnPrimary}>
            {loading ? "Verifying..." : "Enable 2FA & Sign In"}
          </button>
        </form>
      </AuthCard>
    );
  }

  if (mfaMode === "verify") {
    return (
      <AuthCard title="Two-Factor Verification" subtitle="Enter authenticator or recovery code">
        {error && (
          <div className="mb-4 flex items-center gap-2 rounded-xl bg-red-500/10 border border-red-500/30 p-3 text-xs text-red-600 dark:text-red-400">
            <AlertCircle className="h-4 w-4 shrink-0" /> {error}
          </div>
        )}
        <form onSubmit={onVerifyMfa} className="space-y-4">
          <div>
            <label className="block text-xs font-medium mb-1">6-digit code or recovery code</label>
            <input
              type="text"
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
              placeholder="123456 or XXXXX-XXXXX"
              required
              autoFocus
              className={inputCls}
            />
          </div>
          <button type="submit" disabled={loading} className={btnPrimary}>
            {loading ? "Verifying..." : "Verify & Sign In"}
          </button>
          <button
            type="button"
            onClick={() => {
              setMfaMode(null);
              setChallengeToken(null);
              setMfaCode("");
            }}
            className="w-full text-xs text-slate-500 hover:underline"
          >
            Back to sign in
          </button>
        </form>
      </AuthCard>
    );
  }

  return (
    <AuthCard title="Sign in to VaultShare" subtitle="Encrypted file sharing workspace">
      {error && (
        <div className="mb-4 flex items-center gap-2 rounded-xl bg-red-500/10 border border-red-500/30 p-3 text-xs text-red-600 dark:text-red-400">
          <AlertCircle className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}
      <form onSubmit={onLogin} className="space-y-4">
        <div>
          <label htmlFor="login-email" className="block text-xs font-medium mb-1">
            Email address
          </label>
          <input
            id="login-email"
            type="email"
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
            className={inputCls}
          />
        </div>
        <div>
          <div className="flex items-center justify-between mb-1">
            <label htmlFor="login-password" className="block text-xs font-medium">
              Password
            </label>
            <Link to="/forgot-password" className="text-xs text-emerald-600 dark:text-emerald-400 hover:underline">
              Forgot password?
            </Link>
          </div>
          <input
            id="login-password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            className={inputCls}
          />
        </div>
        <button type="submit" disabled={loading || remaining > 0} className={btnPrimary}>
          {remaining ? `Retry in ${Math.floor(remaining / 60)}:${String(remaining % 60).padStart(2, "0")}` : loading ? "Signing in..." : "Sign in"}
        </button>
      </form>
      <Link to="/verify-email" className="mt-4 block text-center text-sm font-medium text-emerald-600 dark:text-emerald-400">
        Verify email or request a new link
      </Link>
      <p className="mt-5 text-center text-xs text-slate-500 dark:text-slate-400">
        New to VaultShare?{" "}
        <Link to="/register" className="font-semibold text-emerald-600 dark:text-emerald-400 hover:underline">
          Create an account
        </Link>
      </p>
    </AuthCard>
  );
}

export function RegisterPage() {
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setMsg(null);
    setLoading(true);
    try {
      const res = await apiRequest<{ message: string }>("/api/v1/auth/register", {
        method: "POST",
        body: { full_name: fullName, email, password },
      });
      setMsg(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Registration failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthCard title="Create your account" subtitle="Minimum 12-character unique passphrase">
      {error && (
        <div className="mb-4 flex items-center gap-2 rounded-xl bg-red-500/10 border border-red-500/30 p-3 text-xs text-red-600 dark:text-red-400">
          <AlertCircle className="h-4 w-4 shrink-0" /> {error}
        </div>
      )}
      {msg ? (
        <div className="space-y-4">
          <div className="flex items-start gap-2 rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-3 text-xs text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
            <span>{msg}</span>
          </div>
          <Link to="/verify-email" className={`${btnPrimary} block text-center`}>Verify email</Link>
          <Link to="/login" className="block text-center text-sm">
            Return to Sign In
          </Link>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="space-y-4">
          <div>
            <label htmlFor="reg-name" className="block text-xs font-medium mb-1">Full name</label>
            <input id="reg-name" value={fullName} onChange={(e) => setFullName(e.target.value)} required className={inputCls} />
          </div>
          <div>
            <label htmlFor="reg-email" className="block text-xs font-medium mb-1">Email address</label>
            <input id="reg-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required className={inputCls} />
          </div>
          <div>
            <label htmlFor="reg-pw" className="block text-xs font-medium mb-1">Password (min 12 chars)</label>
            <input id="reg-pw" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} className={inputCls} />
          </div>
          <button type="submit" disabled={loading} className={btnPrimary}>
            {loading ? "Creating account..." : "Create Account"}
          </button>
        </form>
      )}
      <p className="mt-5 text-center text-xs text-slate-500 dark:text-slate-400">
        Already have an account?{" "}
        <Link to="/login" className="font-semibold text-emerald-600 dark:text-emerald-400 hover:underline">
          Sign in
        </Link>
      </p>
    </AuthCard>
  );
}

export function VerifyEmailPage() {
  const [params] = useSearchParams();
  const [token, setToken] = useState(params.get("token") || "");
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const onVerify = async (e: FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ message: string }>("/api/v1/auth/verify-email", {
        method: "POST",
        body: { token: tokenFromInput(token, "/verify-email") },
      });
      setMsg(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Verification failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthCard title="Verify Email" subtitle="Confirm your email address to activate your vault">
      {error && (
        <div className="mb-4 rounded-xl bg-red-500/10 border border-red-500/30 p-3 text-xs text-red-600 dark:text-red-400">
          {error}
        </div>
      )}
      {msg ? (
        <div className="space-y-4">
          <div className="flex items-center gap-2 rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-3 text-xs text-emerald-700 dark:text-emerald-300">
            <ShieldCheck className="h-4 w-4" /> {msg}
          </div>
          <Link to="/login" className={`${btnPrimary} block text-center`}>
            Sign in now
          </Link>
        </div>
      ) : (
        <form onSubmit={onVerify} className="space-y-4">
          <InboxHelp />
          <input
            value={token}
            onChange={(e) => setToken(e.target.value)}
            type="password" autoComplete="off" aria-label="Verification link or token" placeholder="Paste verification link or token"
            required
            className={inputCls}
          />
          <button type="submit" disabled={loading} className={btnPrimary}>
            {loading ? "Verifying..." : "Verify Email"}
          </button>
        </form>
      )}
      {!msg && <ResendVerification />}
      {!msg && <Link to="/login" className="block text-center mt-5 text-sm">Back to sign in</Link>}
    </AuthCard>
  );
}

export function ForgotPasswordPage() {
  const [error, setError] = useState("");
  const [email, setEmail] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await apiRequest<{ message: string }>("/api/v1/auth/forgot-password", {
        method: "POST",
        body: { email },
      });
      setMsg(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not request reset. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthCard title="Reset Password" subtitle="We'll send a single-use 30-minute reset link">
      {msg ? (
        <div className="space-y-4">
          <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-3 text-xs text-emerald-700 dark:text-emerald-300">
            {msg}
          </div>
          <Link to="/reset-password" className="block text-center text-sm">Enter reset link or token</Link>
          <Link to="/login" className={`${btnPrimary} block text-center`}>Back to Sign In</Link>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="space-y-4">
          {error && <p role="alert" className="text-sm text-red-500">{error}</p>}
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Account email" required className={inputCls} />
          <button type="submit" disabled={loading} className={btnPrimary}>
            {loading ? "Sending..." : "Send Reset Link"}
          </button>
        </form>
      )}
    </AuthCard>
  );
}

export function ResetPasswordPage() {
  const [params] = useSearchParams();
  const [token, setToken] = useState(params.get("token") || "");
  const [newPassword, setNewPassword] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<{ message: string }>("/api/v1/auth/reset-password", {
        method: "POST",
        body: { token: tokenFromInput(token, "/reset-password"), new_password: newPassword },
      });
      setMsg(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Reset failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthCard title="Set New Password" subtitle="Choose a strong 12+ character passphrase">
      {error && (
        <div className="mb-4 rounded-xl bg-red-500/10 border border-red-500/30 p-3 text-xs text-red-600 dark:text-red-400">
          {error}
        </div>
      )}
      {msg ? (
        <div className="space-y-4">
          <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-3 text-xs text-emerald-700 dark:text-emerald-300">
            {msg}
          </div>
          <Link to="/login" className={`${btnPrimary} block text-center`}>Sign In</Link>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="space-y-4">
          <InboxHelp />
          <input type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} placeholder="Reset link or token" required className={inputCls} />
          <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder="New password (min 12 chars)" required minLength={12} className={inputCls} />
          <button type="submit" disabled={loading} className={btnPrimary}>
            {loading ? "Updating..." : "Reset Password"}
          </button>
        </form>
      )}
    </AuthCard>
  );
}
