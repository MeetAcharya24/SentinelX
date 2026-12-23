import type { AlertStatus, Severity } from "@/lib/api/alerts";
import { apiGet, apiPost, apiPostJson } from "@/lib/api/client";
import { WAKE_REQUEST_TIMEOUT_MS } from "@/lib/api/wake-retry";

export type Finding = { statement: string; cites: string[] };
export type SuggestedCheck = { text: string; cites: string[] };

export type AnalystReport = {
  summary: Finding;
  findings: Finding[];
  limits: string[];
  suggested_checks: SuggestedCheck[];
  mode: "llm" | "deterministic";
  provider: string;
  model: string | null;
  generated_at: string;
  evidence_hash: string;
  /** Why the built-in explanation is shown although a hosted analyst is configured. */
  fallback_reason: string | null;
  advisory: string;
  cached: boolean;
};

export function getAnalysis(alertId: number, signal?: AbortSignal): Promise<AnalystReport> {
  return apiGet<AnalystReport>(`/api/v1/alerts/${alertId}/analysis`, signal);
}

export function refreshAnalysis(alertId: number): Promise<AnalystReport> {
  return apiPost<AnalystReport>(`/api/v1/alerts/${alertId}/analysis/refresh`);
}

export type ChatStatement = { text: string; cites: string[] };

export type AlertBrief = {
  id: number;
  cite: string;
  title: string;
  severity: Severity;
  status: AlertStatus;
  category: string;
  confidence: number;
  source: string;
  asset: string | null;
  created_at: string;
};

/** The figures and alerts an answer was allowed to use, each under the key answers cite. */
export type PostureSnapshot = {
  metrics: Record<string, number>;
  recent_high: AlertBrief[];
  open_by_priority: AlertBrief[];
};

export type ChatReply = {
  answer: ChatStatement[];
  /** What the question asked that the stored alerts cannot answer. */
  not_in_data: string[];
  suggested_steps: ChatStatement[];
  mode: "llm" | "deterministic";
  provider: string;
  model: string | null;
  generated_at: string;
  fallback_reason: string | null;
  advisory: string;
  snapshot: PostureSnapshot;
};

export type ChatTurn = { role: "user" | "assistant"; text: string };

/** A hosted answer can take a while; a cold API adds up to a minute more. */
const CHAT_OPTIONS = { timeoutMs: WAKE_REQUEST_TIMEOUT_MS };

export function askAnalyst(question: string, history: ChatTurn[]): Promise<ChatReply> {
  return apiPostJson<ChatReply>("/api/v1/analyst/chat", { question, history }, CHAT_OPTIONS);
}
