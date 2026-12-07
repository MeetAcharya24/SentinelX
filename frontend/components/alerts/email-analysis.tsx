"use client";

import Link from "next/link";
import { useState } from "react";
import { RequireLogin } from "@/components/auth/login-prompt";
import { Button } from "@/components/ui/button";
import { ApiError, toApiError } from "@/lib/api/client";
import {
  analyzeEmail,
  classifyEmail,
  MAX_EMAIL_BYTES,
  type EmailAnalysis,
  type PhishingVerdict,
} from "@/lib/api/phishing";

type Outcome = { verdict: PhishingVerdict; stored: EmailAnalysis };

function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

function Verdict({ outcome }: { outcome: Outcome }) {
  const { verdict, stored } = outcome;
  const phishing = verdict.label === "phishing";
  const alert = stored.alerts[0];
  return (
    <div role="status" className="w-full space-y-3 rounded-md border border-border p-3 text-sm">
      <p>
        <span className={phishing ? "font-semibold text-sev-critical" : "font-semibold text-sev-low"}>
          {phishing ? "Phishing" : "Legitimate"}
        </span>{" "}
        <span className="text-muted-foreground">
          · confidence {Math.round(verdict.confidence * 100)}% (phishing probability{" "}
          {verdict.phishing_probability.toFixed(2)}, threshold {verdict.threshold})
        </span>
      </p>
      {verdict.signals.length > 0 ? (
        <ul className="space-y-1">
          {verdict.signals.map((signal) => (
            <li key={signal.code}>
              <span className="font-medium">{signal.description}</span>{" "}
              <span className="text-xs uppercase text-muted-foreground">{signal.severity}</span>
              {signal.examples.length > 0 && (
                <span className="block break-all font-mono text-xs text-muted-foreground">
                  {signal.examples.join(", ")}
                </span>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-muted-foreground">No rule-based signals found in the headers, links or attachments.</p>
      )}
      {verdict.model_terms.toward_phishing.length > 0 && (
        <p className="text-xs text-muted-foreground">
          Words pushing the model towards phishing:{" "}
          {verdict.model_terms.toward_phishing.map((term) => term.term).join(", ")}.
        </p>
      )}
      <p>
        {alert ? (
          <>
            {stored.duplicates > 0 ? "Already on file as " : "Stored as "}
            <Link href={`/investigations/${alert.id}`} className="font-medium text-accent hover:underline">
              {alert.severity} alert #{alert.id}
            </Link>
            .
          </>
        ) : (
          "Nothing flagged, so no alert was stored."
        )}
      </p>
    </div>
  );
}

/** Pastes or uploads one email for classification. Nothing is analysed until the operator submits. */
export function EmailAnalysisForm({ onAnalyzed }: { onAnalyzed: () => void }) {
  const [text, setText] = useState("");
  const [contentType, setContentType] = useState("text/plain");
  const [demo, setDemo] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<Outcome | null>(null);

  async function loadFile(file: File | undefined) {
    if (!file) return;
    if (file.size > MAX_EMAIL_BYTES) {
      setError("That file is over the 1 MiB limit for one email.");
      return;
    }
    setText(await file.text());
    setContentType(file.name.toLowerCase().endsWith(".eml") ? "message/rfc822" : "text/plain");
    setError(null);
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!text.trim()) {
      setError("Paste an email or choose an .eml or .txt file first.");
      return;
    }
    if (byteLength(text) > MAX_EMAIL_BYTES) {
      setError("That email is over the 1 MiB limit.");
      return;
    }
    setPending(true);
    setError(null);
    setOutcome(null);
    try {
      const verdict = await classifyEmail(text, contentType);
      const stored = await analyzeEmail(text, contentType, demo);
      setOutcome({ verdict, stored });
      onAnalyzed();
    } catch (failure) {
      const apiError = toApiError(failure);
      const first = apiError instanceof ApiError ? apiError.details?.[0] : undefined;
      setError(first ? `${apiError.message} ${first.field}: ${first.message}` : apiError.message);
    } finally {
      setPending(false);
    }
  }

  return (
    <RequireLogin action="analyse an email">
      <form onSubmit={submit} className="space-y-3" aria-label="Analyse an email">
        <p className="text-sm text-muted-foreground">
          Paste one email, with or without its headers. Links are listed as text and never opened; attachments are
          never read.
        </p>
        <textarea
          value={text}
          onChange={(event) => {
            setText(event.target.value);
            setContentType("text/plain");
          }}
          rows={6}
          aria-label="Email text"
          placeholder={"From: ...\nSubject: ...\n\nMessage body"}
          className="w-full rounded-md border border-input bg-card px-3 py-2 font-mono text-sm"
        />
        <div className="flex flex-wrap items-center gap-3">
          <input
            type="file"
            accept=".eml,.txt,message/rfc822,text/plain"
            aria-label="Email file"
            onChange={(event) => void loadFile(event.target.files?.[0])}
            className="max-w-full text-sm text-muted-foreground file:mr-3 file:rounded-md file:border file:border-input file:bg-card file:px-3 file:py-1.5 file:text-sm file:text-foreground"
          />
          <label className="flex items-center gap-2 text-sm text-muted-foreground">
            <input type="checkbox" checked={demo} onChange={(e) => setDemo(e.target.checked)} />
            Label as demo data
          </label>
          <Button type="submit" size="sm" disabled={pending}>
            {pending ? "Analysing…" : "Analyse email"}
          </Button>
        </div>
        {error && (
          <p role="alert" className="text-sm text-sev-critical">
            {error}
          </p>
        )}
        {outcome && <Verdict outcome={outcome} />}
      </form>
    </RequireLogin>
  );
}
