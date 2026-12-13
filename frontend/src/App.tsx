import { ChangeEvent, DragEvent, FormEvent, useEffect, useRef, useState } from "react";
import Editor, { Monaco } from "@monaco-editor/react";
import type * as monacoEditor from "monaco-editor";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  AgentChatResponse,
  api,
  CodeStructure,
  DashboardMetrics,
  Project,
  ReviewHistoryItem,
  ReviewResponse,
  SandboxRunResult,
  ScannerHealth,
  UnifiedFinding,
  User,
} from "./api/client";

const SAMPLE_PYTHON = `import os
import subprocess

def run_command(user_input: str) -> None:
    subprocess.run(user_input, shell=True)
`;

const LANG_TO_FILENAME: Record<string, string> = {
  python: "sample.py",
  java: "Main.java",
  c: "main.c",
  cpp: "main.cpp",
  typescript: "main.ts",
  javascript: "main.js",
  go: "main.go",
  php: "main.php",
  csharp: "Program.cs",
  kotlin: "Main.kt",
  rust: "main.rs",
  ruby: "main.rb",
  swift: "main.swift",
  dart: "main.dart",
  sql: "query.sql",
  html: "index.html",
  css: "styles.css",
  shell: "script.sh",
};

const LANG_STARTER_CODE: Record<string, string> = {
  python: SAMPLE_PYTHON,
  java: `public class Main {\n    public static void main(String[] args) {\n        System.out.println("Hello from Java");\n    }\n}\n`,
  c: `#include <stdio.h>\n\nint main(void) {\n    printf("Hello from C\\n");\n    return 0;\n}\n`,
  cpp: `#include <iostream>\n\nint main() {\n    std::cout << "Hello from C++" << std::endl;\n    return 0;\n}\n`,
  typescript: `function greet(name: string): string {\n  return \`Hello, \${name}\`;\n}\n\nconsole.log(greet("TypeScript"));\n`,
  javascript: `function greet(name) {\n  return \`Hello, \${name}\`;\n}\n\nconsole.log(greet("JavaScript"));\n`,
  go: `package main\n\nimport "fmt"\n\nfunc main() {\n\tfmt.Println("Hello from Go")\n}\n`,
  php: `<?php\nfunction greet(string $name): string {\n    return "Hello, " . $name;\n}\necho greet("PHP") . "\\n";\n`,
  csharp: `using System;\n\nclass Program {\n    static void Main() {\n        Console.WriteLine("Hello from C#");\n    }\n}\n`,
  kotlin: `fun main() {\n    println("Hello from Kotlin")\n}\n`,
  rust: `fn main() {\n    println!("Hello from Rust");\n}\n`,
  ruby: `def greet(name)\n  "Hello, #{name}"\nend\n\nputs greet("Ruby")\n`,
  swift: `import Foundation\n\nprint("Hello from Swift")\n`,
  dart: `void main() {\n  print('Hello from Dart');\n}\n`,
  sql: `SELECT id, email\nFROM users\nWHERE is_active = TRUE;\n`,
  html: `<!doctype html>\n<html lang="en">\n  <body>\n    <h1>Hello SENTINEL AI</h1>\n  </body>\n</html>\n`,
  css: `body {\n  background-color: #0f172a;\n  color: #f8fafc;\n}\n`,
  shell: `#!/usr/bin/env bash\nset -euo pipefail\necho "Hello from Shell"\n`,
};

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [scanners, setScanners] = useState<ScannerHealth[]>([]);
  const [history, setHistory] = useState<ReviewHistoryItem[]>([]);
  const [structure, setStructure] = useState<CodeStructure | null>(null);
  const [tab, setTab] = useState<
    "overview" | "reviewer" | "visualization" | "projects" | "scanners" | "history"
  >("overview");
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [projName, setProjName] = useState("");
  const [projLang, setProjLang] = useState("python");
  const [filename, setFilename] = useState("sample.py");
  const [language, setLanguage] = useState("python");
  const [code, setCode] = useState(SAMPLE_PYTHON);
  const [review, setReview] = useState<ReviewResponse | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<UnifiedFinding | null>(null);
  const [chatInput, setChatInput] = useState("");
  const [chatHistory, setChatHistory] = useState<
    { role: "user" | "agent"; agent?: string; text: string }[]
  >([]);
  const [chatLoading, setChatLoading] = useState(false);
  const [stdinText, setStdinText] = useState("");
  const [runResult, setRunResult] = useState<SandboxRunResult | null>(null);
  const [runningCode, setRunningCode] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const editorRef = useRef<monacoEditor.editor.IStandaloneCodeEditor | null>(null);
  const monacoRef = useRef<Monaco | null>(null);

  useEffect(() => {
    const editor = editorRef.current;
    const monaco = monacoRef.current;
    if (!editor || !monaco) return;
    const model = editor.getModel();
    if (!model) return;
    const markers: monacoEditor.editor.IMarkerData[] = (review?.findings ?? []).map((f) => ({
      severity:
        f.severity === "critical" || f.severity === "high"
          ? monaco.MarkerSeverity.Error
          : f.severity === "medium"
            ? monaco.MarkerSeverity.Warning
            : monaco.MarkerSeverity.Info,
      message: `[${f.source}] ${f.explanation}`,
      startLineNumber: Math.max(1, f.line_start),
      startColumn: 1,
      endLineNumber: Math.max(1, f.line_end),
      endColumn: 1000,
    }));
    monaco.editor.setModelMarkers(model, "sentinel", markers);
  }, [review, code]);

  const loadSession = async () => {
    const token = localStorage.getItem("access_token");
    if (!token) {
      setLoading(false);
      return;
    }
    try {
      const me = await api.me();
      setUser(me);
      const [list, m, s, h] = await Promise.all([
        api.listProjects(),
        api.getMetrics(),
        api.getScanners(),
        api.getHistory(),
      ]);
      setProjects(list);
      setMetrics(m);
      setScanners(s);
      setHistory(h);
    } catch {
      localStorage.removeItem("access_token");
      localStorage.removeItem("refresh_token");
      setUser(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadSession();
  }, []);

  const handleAuth = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      if (mode === "register") {
        await api.register(email, password, fullName);
      }
      const tokens = await api.login(email, password);
      localStorage.setItem("access_token", tokens.access_token);
      localStorage.setItem("refresh_token", tokens.refresh_token);
      await loadSession();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    }
  };

  const handleCreateProject = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const created = await api.createProject(projName, projLang);
      setProjects((prev) => [created, ...prev]);
      setProjName("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create project");
    }
  };

  const refreshDashboard = async () => {
    const [m, h] = await Promise.all([api.getMetrics(), api.getHistory()]);
    setMetrics(m);
    setHistory(h);
  };

  const handleRunCode = async () => {
    setError(null);
    setRunningCode(true);
    try {
      const res = await api.runSandboxCode(language, code, stdinText);
      setRunResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Execution failed");
    } finally {
      setRunningCode(false);
    }
  };

  const handleAnalyze = async () => {
    setError(null);
    setAnalyzing(true);
    try {
      const [res, struct] = await Promise.all([
        api.runReview(filename, language, code, projects[0]?.id),
        api.getStructure(language, code),
      ]);
      setReview(res);
      setStructure(struct);
      setSelectedFinding(res.findings[0] ?? null);
      setChatHistory([]);
      await refreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analysis failed");
    } finally {
      setAnalyzing(false);
    }
  };

  const sendAgentMessage = async (question: string) => {
    if (!question.trim()) return;
    setChatHistory((prev) => [...prev, { role: "user", text: question }]);
    setChatInput("");
    setChatLoading(true);
    try {
      const res: AgentChatResponse = await api.agentChat(
        question,
        language,
        filename,
        code,
        selectedFinding
      );
      setChatHistory((prev) => [
        ...prev,
        { role: "agent", agent: res.agent, text: res.answer },
      ]);
    } catch (err) {
      setChatHistory((prev) => [
        ...prev,
        {
          role: "agent",
          agent: "System",
          text: err instanceof Error ? err.message : "Agent request failed",
        },
      ]);
    } finally {
      setChatLoading(false);
    }
  };

  const handleFileUpload = async (file: File) => {
    const text = await file.text();
    setFilename(file.name);
    setCode(text);
    if (file.name.endsWith(".py")) setLanguage("python");
    else if (file.name.endsWith(".ts") || file.name.endsWith(".tsx")) setLanguage("typescript");
    else if (file.name.endsWith(".js") || file.name.endsWith(".jsx")) setLanguage("javascript");
  };

  const onFileInput = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void handleFileUpload(file);
  };

  const onDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (file) void handleFileUpload(file);
  };

  const handleLogout = () => {
    localStorage.removeItem("access_token");
    localStorage.removeItem("refresh_token");
    setUser(null);
    setProjects([]);
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-300 flex items-center justify-center">
        Loading SENTINEL AI...
      </div>
    );
  }

  if (!user) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
        <div className="max-w-md w-full rounded-xl border border-slate-800 bg-slate-900 p-8 shadow-xl">
          <div className="flex items-center justify-between mb-2">
            <h1 className="text-2xl font-bold text-white">SENTINEL AI</h1>
            <span className="text-xs font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              Phase 2
            </span>
          </div>
          <p className="text-xs text-slate-400 mb-6">
            Write Better Code. Detect Bugs Earlier. Ship With Confidence.
          </p>

          <div className="flex gap-2 mb-6">
            <button
              type="button"
              onClick={() => setMode("login")}
              className={`flex-1 py-2 rounded-lg text-sm font-medium ${
                mode === "login" ? "bg-emerald-600 text-white" : "bg-slate-800 text-slate-300"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => setMode("register")}
              className={`flex-1 py-2 rounded-lg text-sm font-medium ${
                mode === "register" ? "bg-emerald-600 text-white" : "bg-slate-800 text-slate-300"
              }`}
            >
              Register
            </button>
          </div>

          {error && (
            <div className="mb-4 rounded-lg bg-rose-500/10 border border-rose-500/30 px-3 py-2 text-sm text-rose-300">
              {error}
            </div>
          )}

          <form onSubmit={handleAuth} className="space-y-4">
            {mode === "register" && (
              <div>
                <label className="block text-xs text-slate-400 mb-1">Full Name</label>
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-sm text-white"
                  placeholder="Ada Lovelace"
                />
              </div>
            )}
            <div>
              <label className="block text-xs text-slate-400 mb-1">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-sm text-white"
                placeholder="dev@company.com"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Password</label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-sm text-white"
                placeholder="••••••••"
              />
            </div>
            <button
              type="submit"
              className="w-full py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-sm"
            >
              {mode === "login" ? "Sign In" : "Create Account"}
            </button>
          </form>

          <div className="mt-4 pt-4 border-t border-slate-800">
            <button
              type="button"
              onClick={async () => {
                setError(null);
                try {
                  const tokens = await api.guestLogin();
                  localStorage.setItem("access_token", tokens.access_token);
                  localStorage.setItem("refresh_token", tokens.refresh_token);
                  await loadSession();
                } catch (err) {
                  setError(err instanceof Error ? err.message : "Guest login failed");
                }
              }}
              className="w-full py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium text-sm"
            >
              Continue as Guest
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex">
      <aside className="w-60 border-r border-slate-800 bg-slate-900/60 p-4 flex flex-col justify-between">
        <div>
          <div className="mb-6">
            <div className="text-lg font-bold text-white">SENTINEL AI</div>
            <div className="text-xs text-emerald-400 font-mono">Phase 2 · Analysis Core</div>
          </div>
          <nav className="space-y-1">
            {(
              [
                ["overview", "Overview"],
                ["reviewer", "AI Code Reviewer"],
                ["visualization", "Code Visualization"],
                ["projects", `Projects (${projects.length})`],
                ["scanners", "Scanner Health"],
                ["history", `Scan History (${history.length})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setTab(key)}
                className={`w-full text-left px-3 py-2 rounded-lg text-sm ${
                  tab === key
                    ? "bg-emerald-600/20 text-emerald-300 border border-emerald-500/30"
                    : "text-slate-300 hover:bg-slate-800"
                }`}
              >
                {label}
              </button>
            ))}
          </nav>
        </div>
        <div className="border-t border-slate-800 pt-4">
          <div className="text-xs text-slate-400 truncate mb-2">{user.email}</div>
          <button
            type="button"
            onClick={handleLogout}
            className="w-full px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
          >
            Sign Out
          </button>
        </div>
      </aside>

      <main className="flex-1 p-6 overflow-auto">
        {error && (
          <div className="mb-4 rounded-lg bg-rose-500/10 border border-rose-500/30 px-3 py-2 text-sm text-rose-300">
            {error}
          </div>
        )}

        {tab === "overview" ? (
          <div className="space-y-6">
            <h2 className="text-xl font-bold text-white">Overview Dashboard</h2>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              {[
                ["Projects", metrics?.total_projects ?? 0],
                ["Reviews Run", metrics?.total_reviews ?? 0],
                ["Lines Analyzed", metrics?.total_lines ?? 0],
                ["Total Findings", metrics?.total_findings ?? 0],
              ].map(([label, val]) => (
                <div
                  key={String(label)}
                  className="rounded-xl border border-slate-800 bg-slate-900 p-4"
                >
                  <div className="text-xs text-slate-400">{label}</div>
                  <div className="text-2xl font-bold text-emerald-400 mt-1">{val}</div>
                </div>
              ))}
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
              <h3 className="text-sm font-semibold text-white mb-4">Findings by Severity</h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={Object.entries(metrics?.severity_counts ?? {}).map(([name, count]) => ({
                      name,
                      count,
                    }))}
                  >
                    <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                    <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#10b981" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        ) : tab === "visualization" ? (
          <div className="space-y-6">
            <div className="flex items-center justify-between">
              <h2 className="text-xl font-bold text-white">Code & Bug Visualization</h2>
              <button
                type="button"
                onClick={async () => {
                  const struct = await api.getStructure(language, code);
                  setStructure(struct);
                }}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white"
              >
                Refresh Structure
              </button>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              {[
                ["Total Lines", structure?.total_lines ?? code.split("\n").length],
                ["Imports / Includes", structure?.imports.length ?? 0],
                ["Classes / Structs", structure?.classes.length ?? 0],
                ["Functions / Methods", structure?.functions.length ?? 0],
              ].map(([label, val]) => (
                <div
                  key={String(label)}
                  className="rounded-xl border border-slate-800 bg-slate-900 p-4"
                >
                  <div className="text-xs text-slate-400">{label}</div>
                  <div className="text-2xl font-bold text-cyan-400 mt-1">{val}</div>
                </div>
              ))}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
                <h3 className="text-sm font-semibold text-white mb-3">
                  Current File Findings by Category
                </h3>
                <div className="h-52">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={["bug", "security", "quality", "unused"].map((cat) => ({
                        category: cat,
                        count: (review?.findings ?? []).filter((f) => f.category === cat).length,
                      }))}
                    >
                      <XAxis dataKey="category" stroke="#94a3b8" fontSize={12} />
                      <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                      <Tooltip />
                      <Bar dataKey="count" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
                <h3 className="text-sm font-semibold text-white">Code Components & Bug Map</h3>
                <div className="space-y-2 max-h-52 overflow-y-auto text-xs">
                  {(structure?.classes ?? []).map((c, idx) => (
                    <div
                      key={`c-${idx}`}
                      className="rounded border border-slate-800 bg-slate-950 p-2 flex justify-between"
                    >
                      <span className="font-mono text-purple-300">class {c.name}</span>
                      <span className="text-slate-400">
                        L{c.line_start}–L{c.line_end}
                      </span>
                    </div>
                  ))}
                  {(structure?.functions ?? []).map((fn, idx) => {
                    const bugsInside = (review?.findings ?? []).filter(
                      (f) => f.line_start >= fn.line_start && f.line_start <= fn.line_end
                    ).length;
                    return (
                      <div
                        key={`f-${idx}`}
                        className="rounded border border-slate-800 bg-slate-950 p-2 flex justify-between items-center"
                      >
                        <span className="font-mono text-emerald-300">
                          {fn.name}() · branches: {fn.branches}
                        </span>
                        <span className="text-slate-400">
                          L{fn.line_start}–L{fn.line_end} ·{" "}
                          <span className={bugsInside > 0 ? "text-rose-400" : "text-emerald-400"}>
                            {bugsInside} bugs
                          </span>
                        </span>
                      </div>
                    );
                  })}
                  {(structure?.imports ?? []).map((imp, idx) => (
                    <div
                      key={`i-${idx}`}
                      className="rounded border border-slate-800 bg-slate-950 p-2 flex justify-between"
                    >
                      <span className="font-mono text-slate-300">import {imp.name}</span>
                      <span className="text-slate-500">L{imp.line}</span>
                    </div>
                  ))}
                  {!structure && (
                    <div className="text-slate-400">
                      Click "Refresh Structure" or run Static Analysis to inspect code components.
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        ) : tab === "scanners" ? (
          <div className="space-y-4">
            <h2 className="text-xl font-bold text-white">Scanner Health Monitor</h2>
            <div className="grid gap-3 md:grid-cols-2">
              {scanners.map((s) => (
                <div
                  key={s.name}
                  className="rounded-xl border border-slate-800 bg-slate-900 p-4 flex items-center justify-between"
                >
                  <div>
                    <div className="font-mono text-sm text-white">{s.name}</div>
                    <div className="text-xs text-slate-400">{s.languages}</div>
                  </div>
                  <span
                    className={`text-xs font-mono px-2.5 py-1 rounded-full ${
                      s.available
                        ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                        : "bg-amber-500/10 text-amber-400 border border-amber-500/20"
                    }`}
                  >
                    {s.status}
                  </span>
                </div>
              ))}
            </div>
          </div>
        ) : tab === "history" ? (
          <div className="space-y-4">
            <h2 className="text-xl font-bold text-white">Scan History</h2>
            {history.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-900 p-6 text-sm text-slate-400">
                No scans recorded yet. Run an analysis in AI Code Reviewer.
              </div>
            ) : (
              <div className="space-y-2">
                {history.map((h) => (
                  <div
                    key={h.id}
                    className="rounded-xl border border-slate-800 bg-slate-900 p-4 flex items-center justify-between text-sm"
                  >
                    <div>
                      <div className="font-mono text-white">{h.filename}</div>
                      <div className="text-xs text-slate-400">
                        {h.language} · {h.line_count} lines · {new Date(h.created_at).toLocaleString()}
                      </div>
                    </div>
                    <div className="flex items-center gap-3">
                      <span className="text-xs font-mono text-emerald-400">
                        {h.total_findings} findings
                      </span>
                      <button
                        type="button"
                        onClick={async () => {
                          await api.deleteHistoryItem(h.id);
                          setHistory((prev) => prev.filter((item) => item.id !== h.id));
                          await refreshDashboard();
                        }}
                        className="text-xs text-rose-400 hover:text-rose-300"
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : tab === "reviewer" ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <input
                  type="text"
                  value={filename}
                  onChange={(e) => setFilename(e.target.value)}
                  className="rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-sm font-mono text-white"
                />
                <select
                  value={language}
                  onChange={(e) => {
                    const nextLang = e.target.value;
                    setLanguage(nextLang);
                    setFilename(LANG_TO_FILENAME[nextLang] ?? `main.${nextLang}`);
                    const isStarter =
                      !code.trim() || Object.values(LANG_STARTER_CODE).includes(code);
                    if (isStarter && LANG_STARTER_CODE[nextLang]) {
                      setCode(LANG_STARTER_CODE[nextLang]);
                    }
                  }}
                  className="rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-sm text-white"
                >
                  <option value="python">Python</option>
                  <option value="java">Java</option>
                  <option value="c">C</option>
                  <option value="cpp">C++</option>
                  <option value="typescript">TypeScript</option>
                  <option value="javascript">JavaScript</option>
                  <option value="go">Go</option>
                  <option value="php">PHP</option>
                  <option value="csharp">C#</option>
                  <option value="kotlin">Kotlin</option>
                  <option value="rust">Rust</option>
                  <option value="ruby">Ruby</option>
                  <option value="swift">Swift</option>
                  <option value="dart">Dart</option>
                  <option value="sql">SQL</option>
                  <option value="html">HTML</option>
                  <option value="css">CSS</option>
                  <option value="shell">Shell</option>
                </select>
                <label className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer">
                  Upload File
                  <input type="file" className="hidden" onChange={onFileInput} />
                </label>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleRunCode}
                  disabled={runningCode}
                  className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-sm font-medium text-white"
                >
                  {runningCode ? "Running..." : "Run Code"}
                </button>
                <button
                  type="button"
                  onClick={handleAnalyze}
                  disabled={analyzing}
                  className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-sm font-medium text-white"
                >
                  {analyzing ? "Analyzing..." : "Run Static Analysis"}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div
                onDragOver={(e) => e.preventDefault()}
                onDrop={onDrop}
                className="lg:col-span-2 rounded-xl border border-slate-800 overflow-hidden"
              >
                <Editor
                  height="380px"
                  language={language}
                  theme="vs-dark"
                  value={code}
                  onMount={(editor, monaco) => {
                    editorRef.current = editor;
                    monacoRef.current = monaco;
                  }}
                  onChange={(val) => setCode(val ?? "")}
                  options={{ minimap: { enabled: false }, fontSize: 13 }}
                />
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 flex flex-col h-[380px]">
                <div className="flex items-center justify-between border-b border-slate-800 pb-2 mb-2">
                  <div className="text-sm font-semibold text-white">AI Bug Assistant</div>
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">
                    Multi-Agent
                  </span>
                </div>
                {selectedFinding ? (
                  <div className="text-xs bg-slate-950 border border-slate-800 rounded p-2 mb-2 text-slate-300">
                    <span className="font-mono text-emerald-400">
                      {selectedFinding.file}:{selectedFinding.line_start}
                    </span>{" "}
                    · {selectedFinding.severity} · {selectedFinding.source}
                  </div>
                ) : (
                  <div className="text-xs text-slate-400 mb-2">
                    Run analysis and click any finding to inspect it with the AI agent.
                  </div>
                )}
                <div className="flex flex-wrap gap-1 mb-2">
                  <button
                    type="button"
                    disabled={chatLoading}
                    onClick={() =>
                      void sendAgentMessage(
                        "Find all bugs, syntax errors, and security issues in my code with exact line numbers, explain why each happens, and provide the complete corrected bug-free code."
                      )
                    }
                    className="text-[11px] px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-medium"
                  >
                    Find Bugs & Fix Code
                  </button>
                  {[
                    "Why is this bug happening?",
                    "How can I fix this?",
                    "Is this a security risk?",
                  ].map((q) => (
                    <button
                      key={q}
                      type="button"
                      onClick={() => void sendAgentMessage(q)}
                      className="text-[11px] px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
                    >
                      {q}
                    </button>
                  ))}
                </div>
                <div className="flex-1 overflow-y-auto space-y-2 text-xs pr-1">
                  {chatHistory.map((m, idx) => (
                    <div
                      key={idx}
                      className={`rounded-lg p-2 whitespace-pre-wrap ${
                        m.role === "user"
                          ? "bg-emerald-600/20 text-emerald-100 ml-4"
                          : "bg-slate-950 border border-slate-800 text-slate-200 mr-2"
                      }`}
                    >
                      {m.agent && (
                        <div className="text-[10px] font-mono text-cyan-400 mb-1">{m.agent}</div>
                      )}
                      {m.text}
                      {m.role === "agent" && /```[\s\S]*?```/.test(m.text) && (
                        <div className="mt-2">
                          <button
                            type="button"
                            onClick={() => {
                              const match = m.text.match(/```(?:\w+)?\n([\s\S]*?)```/);
                              if (match?.[1]) setCode(match[1].trimEnd());
                            }}
                            className="text-[11px] px-2 py-1 rounded bg-emerald-600/30 hover:bg-emerald-600/50 text-emerald-200 border border-emerald-500/30"
                          >
                            Apply Code to Editor
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                  {chatLoading && <div className="text-slate-400">Thinking...</div>}
                </div>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void sendAgentMessage(chatInput);
                  }}
                  className="mt-2 flex gap-2"
                >
                  <input
                    type="text"
                    value={chatInput}
                    onChange={(e) => setChatInput(e.target.value)}
                    placeholder="Ask about the selected bug..."
                    className="flex-1 rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-xs text-white"
                  />
                  <button
                    type="submit"
                    disabled={chatLoading}
                    className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs text-white"
                  >
                    Ask
                  </button>
                </form>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
                <div className="text-xs font-semibold text-slate-300 mb-2">
                  Standard Input (stdin)
                </div>
                <textarea
                  rows={4}
                  value={stdinText}
                  onChange={(e) => setStdinText(e.target.value)}
                  placeholder="Enter input for your program (e.g. lines read by input() / Scanner)..."
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs font-mono text-white"
                />
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-semibold text-slate-300">
                    Program Output (stdout / stderr)
                  </span>
                  {runResult && (
                    <span
                      className={`text-[11px] font-mono ${
                        runResult.passed ? "text-emerald-400" : "text-rose-400"
                      }`}
                    >
                      exit {runResult.exit_code} · {runResult.duration_ms}ms
                    </span>
                  )}
                </div>
                <pre className="rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs font-mono text-slate-200 min-h-[88px] max-h-40 overflow-auto whitespace-pre-wrap">
                  {runResult
                    ? [runResult.stdout, runResult.stderr].filter(Boolean).join("\n") ||
                      "(no output)"
                    : "Click 'Run Code' to execute in the sandbox."}
                </pre>
              </div>
            </div>

            {review && (
              <div className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-white">
                    Findings ({review.total_findings})
                  </h2>
                  <span className="text-xs font-mono text-slate-400">
                    SHA-256: {review.code_sha256.slice(0, 12)}...
                  </span>
                </div>
                {review.scanner_errors.length > 0 && (
                  <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-300 space-y-1">
                    <div className="font-semibold">Scanner Warnings / Errors:</div>
                    {review.scanner_errors.map((err, i) => (
                      <div key={i}>{err}</div>
                    ))}
                  </div>
                )}
                {review.findings.length === 0 ? (
                  review.scanner_errors.length === 0 ? (
                    <div className="text-sm text-emerald-400">No issues detected.</div>
                  ) : (
                    <div className="text-sm text-amber-400">
                      Analysis incomplete due to scanner errors above.
                    </div>
                  )
                ) : (
                  <div className="space-y-2">
                    {review.findings.map((f) => (
                      <div
                        key={f.id}
                        onClick={() => {
                          setSelectedFinding(f);
                          editorRef.current?.revealLineInCenter(f.line_start);
                          editorRef.current?.setPosition({ lineNumber: f.line_start, column: 1 });
                        }}
                        className={`rounded-lg border p-3 text-sm cursor-pointer ${
                          selectedFinding?.id === f.id
                            ? "border-emerald-500 bg-slate-900"
                            : "border-slate-800 bg-slate-950 hover:border-slate-700"
                        }`}
                      >
                        <div className="flex items-center gap-2 mb-1">
                          <span className="px-2 py-0.5 rounded text-xs font-mono bg-amber-500/10 text-amber-300 border border-amber-500/20">
                            {f.severity}
                          </span>
                          <span className="px-2 py-0.5 rounded text-xs font-mono bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">
                            {f.source} · {f.confidence}
                          </span>
                          {f.cwe && (
                            <span className="px-2 py-0.5 rounded text-xs font-mono bg-rose-500/10 text-rose-300 border border-rose-500/20">
                              {f.cwe}
                            </span>
                          )}
                          <span className="text-xs font-mono text-slate-400 ml-auto">
                            {f.file}:{f.line_start}
                          </span>
                        </div>
                        <div className="text-slate-200">{f.explanation}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        ) : (
          <div className="max-w-3xl space-y-4">
            <form
              onSubmit={handleCreateProject}
              className="rounded-xl border border-slate-800 bg-slate-900 p-4 flex flex-wrap gap-3 items-end"
            >
              <div className="flex-1 min-w-[200px]">
                <label className="block text-xs text-slate-400 mb-1">New Project Name</label>
                <input
                  type="text"
                  required
                  value={projName}
                  onChange={(e) => setProjName(e.target.value)}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-sm text-white"
                  placeholder="payment-service"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Language</label>
                <select
                  value={projLang}
                  onChange={(e) => setProjLang(e.target.value)}
                  className="rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-sm text-white"
                >
                  <option value="python">Python</option>
                  <option value="java">Java</option>
                  <option value="c">C</option>
                  <option value="cpp">C++</option>
                  <option value="typescript">TypeScript</option>
                  <option value="javascript">JavaScript</option>
                  <option value="go">Go</option>
                  <option value="php">PHP</option>
                  <option value="csharp">C#</option>
                  <option value="kotlin">Kotlin</option>
                  <option value="rust">Rust</option>
                  <option value="ruby">Ruby</option>
                  <option value="swift">Swift</option>
                  <option value="dart">Dart</option>
                  <option value="sql">SQL</option>
                  <option value="html">HTML</option>
                  <option value="css">CSS</option>
                  <option value="shell">Shell</option>
                </select>
              </div>
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-sm font-medium text-white"
              >
                Create Project
              </button>
            </form>

            <div className="grid gap-3">
              {projects.map((p) => (
                <div
                  key={p.id}
                  className="rounded-xl border border-slate-800 bg-slate-900 p-4 flex items-center justify-between"
                >
                  <div>
                    <div className="font-medium text-white">{p.name}</div>
                    <div className="text-xs text-slate-400 font-mono">
                      {p.default_language} · source retention:{" "}
                      {p.retain_source ? "opt-in" : "hash-only"}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={async () => {
                      await api.deleteProject(p.id);
                      setProjects((prev) => prev.filter((item) => item.id !== p.id));
                    }}
                    className="text-xs text-rose-400 hover:text-rose-300"
                  >
                    Delete
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
