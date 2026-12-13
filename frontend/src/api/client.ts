const API_BASE = "/api";

export interface User {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
}

export interface Project {
  id: string;
  owner_id: string;
  name: string;
  description: string;
  default_language: string;
  retain_source: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
}

export interface UnifiedFinding {
  id: string;
  source: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: "tool_confirmed" | "multi_source" | "llm_only";
  cwe: string | null;
  file: string;
  line_start: number;
  line_end: number;
  fingerprint: string;
  explanation: string;
}

export interface ReviewResponse {
  review_id: string;
  filename: string;
  language: string;
  code_sha256: string;
  findings: UnifiedFinding[];
  total_findings: number;
  scanners_run: string[];
  scanner_errors: string[];
}

export interface SandboxRunResult {
  passed: boolean;
  exit_code: number;
  duration_ms: number;
  stdout: string;
  stderr: string;
  timed_out: boolean;
  isolation_mode: "docker" | "subprocess_restricted";
}

export interface DashboardMetrics {
  total_projects: number;
  total_reviews: number;
  total_lines: number;
  total_findings: number;
  failed_scans: number;
  severity_counts: Record<string, number>;
  category_counts: Record<string, number>;
  languages: { language: string; count: number }[];
}

export interface ScannerHealth {
  name: string;
  languages: string;
  available: boolean;
  status: "installed" | "not_installed";
}

export interface AgentChatResponse {
  agent: string;
  answer: string;
  line_reference: string | null;
  suggested_fix: string | null;
  validation_status: string;
  llm_used: boolean;
}

export interface ReviewHistoryItem {
  id: string;
  filename: string;
  language: string;
  line_count: number;
  total_findings: number;
  scanner_errors_count: number;
  created_at: string;
}

export interface CodeStructure {
  language: string;
  total_lines: number;
  non_empty_lines: number;
  imports: { name: string; line: number }[];
  classes: { name: string; line_start: number; line_end: number }[];
  functions: { name: string; line_start: number; line_end: number; branches: number }[];
}

async function tryRefresh(): Promise<string | null> {
  const refreshToken = localStorage.getItem("refresh_token");
  if (!refreshToken) return null;
  const res = await fetch(`${API_BASE}/auth/refresh`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
  if (!res.ok) {
    localStorage.removeItem("access_token");
    localStorage.removeItem("refresh_token");
    return null;
  }
  const tokens = (await res.json()) as TokenResponse;
  localStorage.setItem("access_token", tokens.access_token);
  localStorage.setItem("refresh_token", tokens.refresh_token);
  return tokens.access_token;
}

async function request<T>(path: string, options: RequestInit = {}, retry = true): Promise<T> {
  const token = localStorage.getItem("access_token");
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (res.status === 401 && retry && !path.startsWith("/auth/")) {
    const newToken = await tryRefresh();
    if (newToken) {
      return request<T>(path, options, false);
    }
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || body.error || `HTTP ${res.status}`);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export const api = {
  register: (email: string, password: string, full_name: string) =>
    request<User>("/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, password, full_name }),
    }),
  login: (email: string, password: string) =>
    request<TokenResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  guestLogin: () => request<TokenResponse>("/auth/guest", { method: "POST" }),
  me: () => request<User>("/auth/me"),
  listProjects: () => request<Project[]>("/projects"),
  createProject: (name: string, default_language: string, description = "") =>
    request<Project>("/projects", {
      method: "POST",
      body: JSON.stringify({ name, default_language, description }),
    }),
  deleteProject: (id: string) =>
    request<void>(`/projects/${id}`, { method: "DELETE" }),
  runReview: (filename: string, language: string, code: string, project_id?: string) =>
    request<ReviewResponse>("/reviews", {
      method: "POST",
      body: JSON.stringify({ filename, language, code, project_id }),
    }),
  runSandboxTests: (code: string, tests: string, timeout_seconds = 15) =>
    request<SandboxRunResult>("/sandbox/run-tests", {
      method: "POST",
      body: JSON.stringify({ code, tests, timeout_seconds }),
    }),
  runSandboxCode: (language: string, code: string, stdin: string, timeout_seconds = 10) =>
    request<SandboxRunResult>("/sandbox/run-code", {
      method: "POST",
      body: JSON.stringify({ language, code, stdin, timeout_seconds }),
    }),
  getMetrics: () => request<DashboardMetrics>("/dashboard/metrics"),
  getScanners: () => request<ScannerHealth[]>("/dashboard/scanners"),
  getHistory: () => request<ReviewHistoryItem[]>("/reviews/history"),
  deleteHistoryItem: (id: string) =>
    request<void>(`/reviews/history/${id}`, { method: "DELETE" }),
  getStructure: (language: string, code: string) =>
    request<CodeStructure>("/reviews/structure", {
      method: "POST",
      body: JSON.stringify({ language, code }),
    }),
  agentChat: (
    question: string,
    language: string,
    filename: string,
    code: string,
    finding: UnifiedFinding | null
  ) =>
    request<AgentChatResponse>("/agents/chat", {
      method: "POST",
      body: JSON.stringify({ question, language, filename, code, finding }),
    }),
};
