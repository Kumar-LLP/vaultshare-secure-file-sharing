/**
 * Typed API client for VaultShare.
 * - Uses HttpOnly session cookies (`credentials: "include"`).
 * - Automatically sends the CSRF double-submit header (`X-CSRF-Token`) on
 *   all state-changing requests (POST, PUT, PATCH, DELETE).
 */

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number, readonly retryAfter = 0) {
    super(message);
    this.status = status;
  }
}

export function getCsrfToken(): string {
  const match = document.cookie.match(/(?:^|;\s*)vs_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : "";
}

interface RequestOpts {
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
}

export async function apiRequest<T>(path: string, opts: RequestOpts = {}): Promise<T> {
  const method = (opts.method || "GET").toUpperCase();
  const headers: Record<string, string> = { ...(opts.headers || {}) };

  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const csrf = getCsrfToken();
    if (csrf) headers["X-CSRF-Token"] = csrf;
  }

  let body: BodyInit | undefined;
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }

  const res = await fetch(path, {
    method,
    headers,
    body,
    credentials: "include",
  });

  if (!res.ok) {
    let detail = `Request failed (HTTP ${res.status})`;
    try {
      const data = await res.json();
      if (typeof data?.detail === "string") detail = data.detail;
      else if (Array.isArray(data?.detail) && data.detail[0]?.msg) detail = data.detail[0].msg;
    } catch {
      // ignore non-JSON body
    }
    throw new ApiError(detail, res.status, Number(res.headers.get("Retry-After")) || 0);
  }

  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    return (await res.json()) as T;
  }
  return (await res.text()) as unknown as T;
}

/**
 * Stream raw file bytes with real upload progress via XMLHttpRequest.
 * Plaintext never touches a multipart temp file on the server.
 */
export function uploadStreamWithProgress(
  streamUrl: string,
  payload: Blob | ArrayBuffer,
  onProgress: (percent: number) => void
): Promise<UploadResult> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", streamUrl, true);
    xhr.withCredentials = true;
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    const csrf = getCsrfToken();
    if (csrf) xhr.setRequestHeader("X-CSRF-Token", csrf);

    xhr.upload.onprogress = (evt) => {
      if (evt.lengthComputable && evt.total > 0) {
        onProgress(Math.min(99, Math.round((evt.loaded / evt.total) * 100)));
      }
    };

    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        onProgress(100);
        try {
          resolve(JSON.parse(xhr.responseText));
        } catch {
          reject(new ApiError("Unexpected response from upload endpoint.", xhr.status));
        }
      } else {
        let msg = `Upload failed (HTTP ${xhr.status})`;
        try {
          const data = JSON.parse(xhr.responseText);
          if (typeof data?.detail === "string") msg = data.detail;
        } catch {
          // ignore
        }
        reject(new ApiError(msg, xhr.status));
      }
    };

    xhr.onerror = () => reject(new ApiError("Network error during upload.", 0));
    xhr.send(payload);
  });
}

// ---- Shared TypeScript DTOs ----

export type UserRole = "admin" | "manager" | "user" | "viewer" | "auditor";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  email_verified_at: string | null;
  storage_quota_bytes: number;
  storage_used_bytes: number;
  totp_enabled: boolean;
  created_at: string;
}

export interface SessionItem {
  id: string;
  user_agent: string | null;
  ip_address: string | null;
  created_at: string;
  last_active_at: string;
  expires_at: string;
  is_current: boolean;
}

export interface FolderItem {
  id: string;
  name: string;
  parent_id: string | null;
  created_at: string;
}

export interface FilePermissions {
  can_view: boolean;
  can_download: boolean;
  can_edit: boolean;
  can_share: boolean;
  can_delete: boolean;
}

export interface FileItem {
  id: string;
  filename: string;
  owner_id: string;
  owner_email: string;
  folder_id: string | null;
  team_id: string | null;
  mime_type: string;
  size_bytes: number;
  is_e2ee: boolean;
  e2ee_metadata: { iv?: string; alg?: string; origMime?: string } | null;
  trashed_at: string | null;
  purge_after: string | null;
  created_at: string;
  updated_at: string;
  permissions: FilePermissions;
}

export interface FileVersionItem {
  id: string;
  version_number: number;
  size_bytes: number;
  sha256_digest: string;
  scan_status: string;
  created_at: string;
}

export interface FileDetail extends FileItem {
  versions: FileVersionItem[];
}

export interface UploadResult {
  id: string;
  filename: string;
  mime_type: string;
  size_bytes: number;
  sha256_digest: string;
  version_number: number;
  scan_status: string;
  is_e2ee: boolean;
}

export interface SharePermissionItem {
  id: string;
  subject_type: "user" | "team";
  subject_id: string;
  subject_label: string;
  can_view: boolean;
  can_download: boolean;
  can_edit: boolean;
  can_share: boolean;
  expires_at: string | null;
  created_at: string;
}

export interface ShareLinkItem {
  id: string;
  file_id: string;
  filename?: string;
  owner_email?: string;
  label: string | null;
  expires_at: string;
  is_expired: boolean;
  is_revoked: boolean;
  is_exhausted?: boolean;
  is_unavailable?: boolean;
  download_count: number;
  max_downloads: number | null;
  has_password: boolean;
  allowed_email: string | null;
  last_accessed_at?: string | null;
  created_at: string;
}

export interface NotificationItem {
  id: string;
  kind: string;
  title: string;
  message: string;
  is_read: boolean;
  created_at: string;
}

export interface AuditLogItem {
  seq: number;
  created_at: string;
  actor_email: string | null;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  ip_address: string | null;
  result: string;
  details: Record<string, unknown> | null;
  entry_hash: string;
  prev_hash: string;
}

export interface SecurityAlertItem {
  id: string;
  severity: string;
  kind: string;
  summary: string;
  details: Record<string, unknown> | null;
  resolved_at: string | null;
  created_at: string;
}

export interface TeamItem {
  id: string;
  name: string;
  description: string | null;
  my_role: string;
  created_at: string;
}

export interface DirectoryUser {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
}
