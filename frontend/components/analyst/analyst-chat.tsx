"use client";

import { LoaderCircle, Send } from "lucide-react";
import Link from "next/link";
import { useRef, useState } from "react";

import { RequireLogin } from "@/components/auth/login-prompt";
import { Button } from "@/components/ui/button";
import { Plate } from "@/components/ui/plate";
import { askAnalyst, type ChatReply, type ChatStatement, type ChatTurn, type PostureSnapshot } from "@/lib/api/analyst";
import { toApiError } from "@/lib/api/client";
import { withWakeRetry } from "@/lib/api/wake-retry";
import { alertRef, CATEGORY_LABELS, formatDateTime } from "@/lib/format";

export const STARTERS = [
  "What's my current alert posture?",
  "Summarize what's open right now",
  "What should I prioritize?",
];
const MAX_QUESTION_CHARS = 500;

type Exchange = { question: string; reply?: ChatReply; error?: string };

const SCOPE_LABEL: Record<string, string> = {
  total: "All alerts",
  severity: "alerts",
  open_severity: "open alerts",
  open_category: "open alerts",
  status: "alerts",
  category: "alerts",
};

/** `metric:open_severity:high` becomes "High open alerts". */
export function metricLabel(cite: string): string {
  const [, scope, value] = cite.split(":");
  if (scope === "total") return SCOPE_LABEL.total;
  const name =
    scope === "category" || scope === "open_category"
      ? (CATEGORY_LABELS[value] ?? value)
      : (value ?? "").replace("_", " ");
  const label = `${name} ${SCOPE_LABEL[scope] ?? scope}`;
  return label.charAt(0).toUpperCase() + label.slice(1);
}

function Cite({ cite, snapshot }: { cite: string; snapshot: PostureSnapshot }) {
  const chip = "rounded bg-secondary px-1.5 py-0.5 font-mono text-xs text-muted-foreground";
  if (cite.startsWith("alert:")) {
    const id = Number(cite.slice("alert:".length));
    const alert = [...snapshot.open_by_priority, ...snapshot.recent_high].find((a) => a.id === id);
    return (
      <li>
        <Link href={`/investigations/${id}`} className={`${chip} text-accent hover:underline`}>
          {alertRef(id)}
          {alert ? ` · ${alert.severity}, ${alert.status.replace("_", " ")}` : ""}
        </Link>
      </li>
    );
  }
  const value = snapshot.metrics[cite];
  return (
    <li className={chip}>
      {metricLabel(cite)}
      {value === undefined ? "" : `: ${value}`}
    </li>
  );
}

function Statements({ items, snapshot, ordered = false }: { items: ChatStatement[]; snapshot: PostureSnapshot; ordered?: boolean }) {
  const List = ordered ? "ol" : "ul";
  return (
    <List className={ordered ? "list-decimal space-y-2 pl-5" : "space-y-2"}>
      {items.map((item, index) => (
        <li key={index} className="text-sm">
          {item.text}
          <ul aria-label="Backed by" className="mt-1 flex flex-wrap gap-1.5">
            {item.cites.map((cite) => (
              <Cite key={cite} cite={cite} snapshot={snapshot} />
            ))}
          </ul>
        </li>
      ))}
    </List>
  );
}

function Answer({ reply }: { reply: ChatReply }) {
  const who = reply.mode === "llm" ? `Hosted model ${reply.model}` : "Built-in analyst";
  return (
    <div className="space-y-3">
      {reply.fallback_reason && (
        <p role="note" className="rounded-md border border-border bg-secondary/60 px-3 py-2 text-sm">
          {reply.fallback_reason}
        </p>
      )}
      <Statements items={reply.answer} snapshot={reply.snapshot} />
      {reply.not_in_data.length > 0 && (
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Not in your data</h3>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-sm">
            {reply.not_in_data.map((gap) => (
              <li key={gap}>{gap}</li>
            ))}
          </ul>
        </div>
      )}
      {reply.suggested_steps.length > 0 && (
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Suggested checks</h3>
          <div className="mt-1">
            <Statements items={reply.suggested_steps} snapshot={reply.snapshot} ordered />
          </div>
        </div>
      )}
      <p className="text-xs text-muted-foreground">
        {who} · {formatDateTime(reply.generated_at)} · {reply.advisory}
      </p>
    </div>
  );
}

/** What earlier answers said, as plain text, so a follow-up question has its context. */
function historyOf(exchanges: Exchange[]): ChatTurn[] {
  return exchanges.flatMap((exchange) =>
    exchange.reply
      ? [
          { role: "user" as const, text: exchange.question },
          { role: "assistant" as const, text: exchange.reply.answer.map((item) => item.text).join(" ").slice(0, 4000) },
        ]
      : [],
  );
}

function Conversation() {
  const [exchanges, setExchanges] = useState<Exchange[]>([]);
  const [draft, setDraft] = useState("");
  const [pending, setPending] = useState(false);
  const [waking, setWaking] = useState(false);
  const input = useRef<HTMLTextAreaElement>(null);

  async function ask(question: string) {
    const text = question.trim();
    if (!text || pending) return;
    const history = historyOf(exchanges).slice(-12);
    setExchanges((current) => [...current, { question: text }]);
    setDraft("");
    setPending(true);
    setWaking(false);
    try {
      const reply = await withWakeRetry(() => askAnalyst(text, history), { onRetry: () => setWaking(true) });
      setExchanges((current) => current.map((e, i) => (i === current.length - 1 ? { ...e, reply } : e)));
    } catch (failure) {
      const error = toApiError(failure).message;
      setExchanges((current) => current.map((e, i) => (i === current.length - 1 ? { ...e, error } : e)));
    } finally {
      setPending(false);
      setWaking(false);
      input.current?.focus();
    }
  }

  return (
    <div className="space-y-4">
      {exchanges.length === 0 && (
        <div className="flex flex-wrap gap-2" aria-label="Suggested questions">
          {STARTERS.map((starter) => (
            <Button key={starter} type="button" variant="outline" size="sm" onClick={() => void ask(starter)}>
              {starter}
            </Button>
          ))}
        </div>
      )}
      <ol aria-label="Conversation" aria-live="polite" className="space-y-4">
        {exchanges.map((exchange, index) => (
          <li key={index} className="space-y-3">
            <p className="ml-auto w-fit max-w-[85%] rounded-lg bg-primary px-3 py-2 text-sm text-primary-foreground">
              {exchange.question}
            </p>
            <div className="rounded-lg border border-border bg-card/60 p-3">
              {exchange.reply ? (
                <Answer reply={exchange.reply} />
              ) : exchange.error ? (
                <div role="alert" className="space-y-2 text-sm">
                  <p className="text-sev-critical">{exchange.error}</p>
                  <Button type="button" variant="outline" size="sm" disabled={pending} onClick={() => void ask(exchange.question)}>
                    Ask again
                  </Button>
                </div>
              ) : (
                <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
                  <LoaderCircle aria-hidden className="size-4 animate-spin motion-reduce:animate-none" />
                  {waking ? "Waking up the API — this can take up to a minute." : "Reading your alerts…"}
                </p>
              )}
            </div>
          </li>
        ))}
      </ol>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void ask(draft);
        }}
        className="flex items-end gap-2"
      >
        <label htmlFor="analyst-question" className="sr-only">
          Ask about your alerts
        </label>
        <textarea
          id="analyst-question"
          ref={input}
          rows={2}
          maxLength={MAX_QUESTION_CHARS}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              void ask(draft);
            }
          }}
          placeholder="Ask about your alerts, for example: which open alerts involve brute force?"
          className="min-h-[2.75rem] flex-1 resize-y rounded-md border border-input bg-card px-3 py-2 text-sm placeholder:text-muted-foreground"
        />
        <Button type="submit" disabled={pending || !draft.trim()} aria-label="Ask">
          <Send aria-hidden />
        </Button>
      </form>
    </div>
  );
}

export function AnalystChat() {
  return (
    <div className="space-y-5">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold">AI Security Analyst</h1>
        <p className="max-w-3xl text-sm text-muted-foreground">
          Ask about the alerts stored in this workspace: overall posture, what is open, what to look at first. Answers
          use only those alerts and cite the figure or alert behind each statement; when a question goes beyond them, the
          analyst says so. It advises and never takes action. For one alert in depth, use the AI Analyst tab of its
          investigation.
        </p>
      </header>
      <Plate>
        <RequireLogin action="ask the analyst about your alerts">
          <Conversation />
        </RequireLogin>
      </Plate>
    </div>
  );
}
