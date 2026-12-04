"use client";

import { AccountMenu } from "@/components/shell/account-menu";
import { useApiHealth } from "@/lib/api/use-api-health";
import { cn } from "@/lib/utils";

const WAKING_MESSAGE =
  "Waking up the demo API — free-tier hosting pauses when idle, this can take up to a minute";

/** Reports the API's real state from /health. The dot is steady: a checked fact, not a pulse. */
export function Topbar() {
  const state = useApiHealth();
  const label = {
    checking: "Checking API",
    waking: WAKING_MESSAGE,
    online: "API online",
    error: "API error",
  }[state.status];
  const tone = {
    checking: "bg-muted-foreground",
    waking: "bg-sev-medium",
    online: "bg-sev-low",
    error: "bg-sev-critical",
  }[state.status];

  return (
    <header className="flex items-center justify-between gap-3 border-b border-sidebar-border bg-background/60 px-4 py-2.5 backdrop-blur md:px-6">
      <div className="plate flex min-w-0 items-center gap-3 px-3 py-1.5 text-sm">
        <span className="shrink-0 font-medium">SOC Operations</span>
        <span className="flex items-start gap-1.5 text-muted-foreground sm:items-center" role="status">
          <span aria-hidden className={cn("mt-1.5 size-2 shrink-0 rounded-full sm:mt-0", tone)} />
          {label}
        </span>
      </div>
      <div className="flex min-w-0 items-center gap-4">
        {state.status === "online" && (
          <p className="hidden font-mono text-xs text-muted-foreground lg:block">
            v{state.data.version} ·{" "}
            {state.data.analyst.mode === "llm" ? "hosted analyst" : "built-in analyst"}
          </p>
        )}
        <AccountMenu />
      </div>
    </header>
  );
}
