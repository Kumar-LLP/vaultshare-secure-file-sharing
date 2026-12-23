import { useEffect, useState, type ReactNode } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import {
  Bell,
  FileKey2,
  FolderOpen,
  Link2,
  LogOut,
  Menu,
  ScrollText,
  Settings,
  Shield,
  Trash2,
  Users,
  X,
} from "lucide-react";
import { apiRequest, type NotificationItem } from "../api/client";
import { useAuth } from "../contexts/AuthContext";
import { cn, formatBytes, formatDate } from "../lib/format";
import { ThemeToggle } from "./ThemeToggle";

interface NavEntry {
  to: string;
  label: string;
  icon: typeof FolderOpen;
  show: boolean;
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [notifs, setNotifs] = useState<NotificationItem[]>([]);

  useEffect(() => {
    if (!user) return;
    apiRequest<NotificationItem[]>("/api/v1/notifications")
      .then(setNotifs)
      .catch(() => {});
  }, [user]);

  if (!user) return null;

  const isAuditor = user.role === "auditor";
  const isAdmin = user.role === "admin";
  const isViewer = user.role === "viewer";

  const navItems: NavEntry[] = [
    { to: "/files", label: "My Files", icon: FolderOpen, show: !isAuditor && !isViewer },
    { to: "/shared", label: "Shared with Me", icon: Users, show: !isAuditor },
    { to: "/links", label: "My Links", icon: Link2, show: !isAuditor && !isViewer },
    { to: "/trash", label: "Trash", icon: Trash2, show: !isAuditor && !isViewer },
    { to: "/teams", label: "Teams", icon: Users, show: !isAuditor },
    { to: "/admin", label: "Admin", icon: Shield, show: isAdmin },
    { to: "/audit", label: "Audit Logs", icon: ScrollText, show: isAdmin || isAuditor },
    { to: "/settings", label: "Settings", icon: Settings, show: true },
  ].filter((n) => n.show);

  const unreadCount = notifs.filter((n) => !n.is_read).length;
  const quotaPct =
    user.storage_quota_bytes > 0
      ? Math.min(100, Math.round((user.storage_used_bytes / user.storage_quota_bytes) * 100))
      : 0;

  const markAllRead = async () => {
    try {
      await apiRequest("/api/v1/notifications/read-all", { method: "POST" });
      setNotifs((prev) => prev.map((n) => ({ ...n, is_read: true })));
    } catch {
      // ignore
    }
  };

  const handleLogout = async () => {
    await logout();
    navigate("/login");
  };

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/50 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 w-64 flex flex-col border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 transition-transform lg:static lg:translate-x-0",
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        )}
      >
        <div className="flex items-center justify-between px-5 h-16 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
              <FileKey2 className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-tight">VaultShare</div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Zero-Plaintext Vault</div>
            </div>
          </div>
          <button
            type="button"
            className="lg:hidden rounded-lg p-1 text-slate-500"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors",
                    isActive
                      ? "bg-emerald-500/12 text-emerald-700 dark:text-emerald-300"
                      : "text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                {item.label}
              </NavLink>
            );
          })}
        </nav>

        {!isAuditor && (
          <div className="p-4 border-t border-slate-200 dark:border-slate-800">
            <div className="flex items-center justify-between text-xs mb-1.5">
              <span className="text-slate-500 dark:text-slate-400">Storage Used</span>
              <span className="font-medium">{quotaPct}%</span>
            </div>
            <div className="h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
              <div
                className={cn(
                  "h-full rounded-full transition-all",
                  quotaPct > 85 ? "bg-red-500" : quotaPct > 65 ? "bg-amber-500" : "bg-emerald-500"
                )}
                style={{ width: `${quotaPct}%` }}
              />
            </div>
            <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
              {formatBytes(user.storage_used_bytes)} of {formatBytes(user.storage_quota_bytes)}
            </div>
          </div>
        )}
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 bg-white/85 dark:bg-slate-900/85 px-4 lg:px-6 backdrop-blur">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden rounded-lg p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Menu className="h-5 w-5" />
            </button>
            <span className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-700 dark:text-emerald-300 uppercase tracking-wide">
              {user.role}
            </span>
          </div>

          <div className="flex items-center gap-2 sm:gap-3 relative">
            <ThemeToggle />

            {/* Notifications */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNotifOpen((o) => !o)}
                aria-label="Notifications"
                className="relative inline-flex h-9 w-9 items-center justify-center rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800/80 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700"
              >
                <Bell className="h-4 w-4" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1 -right-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-500 px-1 text-[10px] font-bold text-white">
                    {unreadCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden z-50">
                  <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800">
                    <span className="text-sm font-semibold">Notifications</span>
                    {unreadCount > 0 && (
                      <button
                        type="button"
                        onClick={() => void markAllRead()}
                        className="text-xs text-emerald-600 dark:text-emerald-400 hover:underline"
                      >
                        Mark all read
                      </button>
                    )}
                  </div>
                  <div className="max-h-72 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
                    {notifs.length === 0 ? (
                      <p className="p-4 text-xs text-slate-500 text-center">No notifications yet.</p>
                    ) : (
                      notifs.map((n) => (
                        <div
                          key={n.id}
                          className={cn(
                            "px-4 py-3 text-xs",
                            !n.is_read && "bg-emerald-500/5"
                          )}
                        >
                          <div className="font-semibold text-slate-800 dark:text-slate-100">{n.title}</div>
                          <div className="mt-0.5 text-slate-600 dark:text-slate-400">{n.message}</div>
                          <div className="mt-1 text-[10px] text-slate-400">{formatDate(n.created_at)}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            <div className="hidden md:flex flex-col text-right leading-tight">
              <span className="text-xs font-semibold">{user.full_name}</span>
              <span className="text-[11px] text-slate-500 dark:text-slate-400">{user.email}</span>
            </div>

            <button
              type="button"
              onClick={() => void handleLogout()}
              title="Sign out"
              className="inline-flex h-9 items-center gap-1.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800/80 px-3 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-red-50 hover:text-red-600 hover:border-red-200 dark:hover:bg-red-500/10 dark:hover:text-red-400 dark:hover:border-red-500/30 transition-colors"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-7xl w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
