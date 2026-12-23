"use client";

import { useEffect, useState, useSyncExternalStore } from "react";

import { AccountMenu } from "@/components/shell/account-menu";
import { hasApiEverAnswered, subscribeApiAwake } from "@/lib/api/api-awake";
import { useApiHealth } from "@/lib/api/use-api-health";

const WAKING_MESSAGE =
  "Waking up the API — free-tier hosting pauses when idle, this can take up to a minute";

/**
 * How long the chip holds back before it may render. On a warm load the first reply lands in
 * about 100 ms, and a message that appears and vanishes that fast is a flash, not information.
 */
const CHIP_DELAY_MS = 200;

/**
 * The status chip explains why the dashboard looks empty right after a cold load, and nothing
 * else: it shows one message until the first successful API reply, then never again this session.
 * It stays hidden for the first `CHIP_DELAY_MS`, so a reply inside that window means it never shows.
 */
export function Topbar() {
  // Not rendered from: this keeps the /health check running, which is what tells data requests
  // that failed during a cold start to re-fire once the API is up.
  useApiHealth();
  const hasAnswered = useSyncExternalStore(subscribeApiAwake, hasApiEverAnswered, () => false);
  const [delayElapsed, setDelayElapsed] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => setDelayElapsed(true), CHIP_DELAY_MS);
    return () => clearTimeout(timer);
  }, []);

  return (
    <header className="flex print:hidden items-center justify-between gap-3 border-b border-sidebar-border bg-background/60 px-4 py-2.5 backdrop-blur md:px-6">
      <div className="plate flex min-w-0 items-center gap-3 px-3 py-1.5 text-sm">
        <span className="shrink-0 font-medium">SOC Operations</span>
        {delayElapsed && !hasAnswered && (
          <span className="flex items-start gap-1.5 text-muted-foreground sm:items-center" role="status">
            <span aria-hidden className="mt-1.5 size-2 shrink-0 rounded-full bg-sev-medium sm:mt-0" />
            {WAKING_MESSAGE}
          </span>
        )}
      </div>
      <div className="flex min-w-0 items-center gap-4">
        <AccountMenu />
      </div>
    </header>
  );
}
