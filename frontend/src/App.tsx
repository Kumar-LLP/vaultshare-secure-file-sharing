import { useEffect, useState } from "react";
import { ShieldCheck, CheckCircle2, AlertTriangle, RefreshCw } from "lucide-react";

interface DeepHealth {
  status: string;
  checks: Record<string, string>;
}

export default function App() {
  const [health, setHealth] = useState<DeepHealth | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadHealth = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/v1/health/deep", { credentials: "include" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data: DeepHealth = await res.json();
      setHealth(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reach API");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadHealth();
  }, []);

  return (
    <main className="min-h-screen flex items-center justify-center p-6 bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950">
      <section className="w-full max-w-xl rounded-2xl border border-slate-800 bg-slate-900/80 p-8 shadow-2xl backdrop-blur">
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-emerald-500/15 text-emerald-400">
              <ShieldCheck className="w-7 h-7" />
            </div>
            <div>
              <h1 className="text-xl font-semibold tracking-tight">VaultShare</h1>
              <p className="text-sm text-slate-400">Secure File Sharing System — Phase 2</p>
            </div>
          </div>
          <button
            onClick={() => void loadHealth()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>

        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
            API check failed: {error}
          </div>
        )}

        {health && (
          <div className="space-y-3">
            <div className="flex items-center justify-between rounded-xl bg-slate-800/60 px-4 py-3">
              <span className="text-sm font-medium text-slate-300">Overall Status</span>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold ${
                  health.status === "ok"
                    ? "bg-emerald-500/20 text-emerald-300"
                    : "bg-amber-500/20 text-amber-300"
                }`}
              >
                {health.status === "ok" ? (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                ) : (
                  <AlertTriangle className="w-3.5 h-3.5" />
                )}
                {health.status.toUpperCase()}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {Object.entries(health.checks).map(([key, value]) => {
                const ok = value === "ok";
                return (
                  <div
                    key={key}
                    className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-sm"
                  >
                    <span className="capitalize text-slate-300">{key.replace("_", " ")}</span>
                    <span className={ok ? "text-emerald-400 font-medium" : "text-amber-400 font-medium"}>
                      {value}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </section>
    </main>
  );
}
