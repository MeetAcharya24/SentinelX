"use client";

import Link from "next/link";
import { X } from "lucide-react";
import { useSyncExternalStore } from "react";

import { dismissIntro, readIntroDismissed, subscribeIntro } from "@/lib/first-visit";

/** One-time orientation for new visitors; hidden on the server and once dismissed. */
export function FirstVisitCard() {
  const dismissed = useSyncExternalStore(subscribeIntro, readIntroDismissed, () => true);
  if (dismissed) return null;
  return (
    <section aria-label="Welcome" className="plate flex items-start justify-between gap-4 p-4">
      <div className="space-y-1">
        <h2 className="text-[0.9375rem] font-semibold">New here?</h2>
        <p className="text-sm text-muted-foreground">
          SentinelX is a defensive security demo: it turns logs and network flows into prioritised alerts you can
          investigate. Everything below is synthetic demo data.{" "}
          <Link href="/about" onClick={dismissIntro} className="font-medium text-accent hover:underline">
            Read the 1-minute overview
          </Link>
        </p>
      </div>
      <button
        type="button"
        onClick={dismissIntro}
        aria-label="Dismiss welcome message"
        className="rounded p-1 text-muted-foreground hover:text-foreground"
      >
        <X className="size-4" aria-hidden />
      </button>
    </section>
  );
}
