import type { Alert } from "@/lib/api/alerts";
import { apiGet, apiPostRaw } from "@/lib/api/client";

/** The API refuses an email body larger than this (1 MiB). */
export const MAX_EMAIL_BYTES = 1024 * 1024;

export type PhishingSignal = {
  code: string;
  severity: "info" | "suspicious";
  description: string;
  examples: string[];
};

export type PhishingTerm = { term: string; weight: number };

export type PhishingVerdict = {
  label: "phishing" | "legitimate";
  /** Probability of the predicted label (0.5 to 1.0): the model's score, not certainty. */
  confidence: number;
  phishing_probability: number;
  threshold: number;
  signals: PhishingSignal[];
  model_terms: { toward_phishing: PhishingTerm[]; toward_legitimate: PhishingTerm[] };
  links_found: string[];
  attachments_found: string[];
};

export type EmailAnalysis = { analyzed: number; alerts: Alert[]; duplicates: number };

/** Scores one email without storing anything. Links are listed, never opened. */
export function classifyEmail(text: string, contentType: string): Promise<PhishingVerdict> {
  return apiPostRaw("/api/v1/phishing/classify", text, contentType);
}

/** Stores an alert when the email looks like phishing; a clean email stores nothing. */
export function analyzeEmail(text: string, contentType: string): Promise<EmailAnalysis> {
  return apiPostRaw("/api/v1/analyze/phishing", text, contentType);
}

export type PhishingModelSummary = {
  model: {
    name: string;
    trained_at: string;
    training_rows: number;
    test_metrics: {
      precision: number;
      recall: number;
      f1: number;
      accuracy: number;
      false_positive_rate: number;
      test_rows: number;
      test_attack_share: number;
    };
  };
  threshold: number;
};

export function getPhishingModel(signal?: AbortSignal): Promise<PhishingModelSummary> {
  return apiGet<PhishingModelSummary>("/api/v1/phishing/model", signal);
}
