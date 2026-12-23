import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import type { ReactNode } from "react";
import { AppShell } from "./components/AppShell";
import { AuthProvider, useAuth } from "./contexts/AuthContext";
import { AdminPage, AuditLogsPage } from "./pages/AdminAndAuditPages";
import {
  ForgotPasswordPage,
  LoginPage,
  RegisterPage,
  ResetPasswordPage,
  VerifyEmailPage,
} from "./pages/AuthPages";
import { FilesPage } from "./pages/FilesPage";
import { MyLinksPage, TeamsPage } from "./pages/LinksAndTeamsPages";
import { PublicLinkPage } from "./pages/PublicLinkPage";
import { SettingsPage } from "./pages/SettingsPage";

function Protected({ children, roles }: { children: ReactNode; roles?: string[] }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center text-sm text-slate-500">
        Loading VaultShare...
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  if (roles && !roles.includes(user.role)) {
    return <Navigate to={user.role === "auditor" ? "/audit" : "/shared"} replace />;
  }
  return <AppShell>{children}</AppShell>;
}

function DefaultRedirect() {
  const { user, loading } = useAuth();
  if (loading) return null;
  if (!user) return <Navigate to="/login" replace />;
  if (user.role === "auditor") return <Navigate to="/audit" replace />;
  if (user.role === "viewer") return <Navigate to="/shared" replace />;
  return <Navigate to="/files" replace />;
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/verify-email" element={<VerifyEmailPage />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
          <Route path="/reset-password" element={<ResetPasswordPage />} />
          <Route path="/s/:token" element={<PublicLinkPage />} />

          <Route path="/files" element={<Protected roles={["admin", "manager", "user"]}><FilesPage scope="mine" /></Protected>} />
          <Route path="/shared" element={<Protected roles={["admin", "manager", "user", "viewer"]}><FilesPage scope="shared" /></Protected>} />
          <Route path="/trash" element={<Protected roles={["admin", "manager", "user"]}><FilesPage scope="trash" /></Protected>} />
          <Route path="/links" element={<Protected roles={["admin", "manager", "user"]}><MyLinksPage /></Protected>} />
          <Route path="/teams" element={<Protected roles={["admin", "manager", "user", "viewer"]}><TeamsPage /></Protected>} />
          <Route path="/admin" element={<Protected roles={["admin"]}><AdminPage /></Protected>} />
          <Route path="/audit" element={<Protected roles={["admin", "auditor"]}><AuditLogsPage /></Protected>} />
          <Route path="/settings" element={<Protected><SettingsPage /></Protected>} />

          <Route path="*" element={<DefaultRedirect />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
