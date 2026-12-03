"use client";

import { ExternalLink } from "lucide-react";
import { useSyncExternalStore } from "react";

import Reveal, { staggerDelay } from "@/components/ui/reveal";
import { Plate } from "@/components/ui/plate";
import { useApiHealth } from "@/lib/api/use-api-health";
import { readMotionOverride, subscribeMotionOverride, writeMotionOverride } from "@/lib/motion-override";
import pkg from "../../package.json";

export const REPO_URL = "https://github.com/MeetAcharya24/SentinelX";

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 text-sm">
      <dt>{label}</dt>
      <dd className="font-mono text-muted-foreground">{children}</dd>
    </div>
  );
}

function MotionToggle() {
  const reduced = useSyncExternalStore(subscribeMotionOverride, readMotionOverride, () => false);
  return (
    <div className="flex items-start justify-between gap-4">
      <div>
        <p id="motion-label" className="text-sm font-medium">Reduce motion</p>
        <p id="motion-help" className="mt-0.5 text-sm text-muted-foreground">
          Turns off the animated background and card entrance effects. This is also applied automatically
          when your device is set to reduce motion. Saved in this browser only.
        </p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={reduced}
        aria-labelledby="motion-label"
        aria-describedby="motion-help"
        onClick={() => writeMotionOverride(!reduced)}
        className={`relative mt-0.5 h-6 w-11 shrink-0 rounded-full border transition-colors ${
          reduced ? "border-accent bg-accent" : "border-input bg-secondary"
        }`}
      >
        <span
          aria-hidden
          className={`absolute left-0.5 top-0.5 size-4.5 rounded-full bg-foreground transition-transform ${
            reduced ? "translate-x-5 bg-accent-foreground" : ""
          }`}
        />
      </button>
    </div>
  );
}

export function SettingsView() {
  const health = useApiHealth();
  const api =
    health.status === "online"
      ? `v${health.data.version} (${health.data.environment})`
      : health.status === "waking"
        ? "waking up…"
        : health.status === "error"
          ? "error"
          : "checking…";

  return (
    <div className="space-y-5">
      <header>
        <h1 className="text-2xl font-semibold">Settings</h1>
        <p className="text-sm text-muted-foreground">About this build, and display preferences for this browser.</p>
      </header>
      <div className="grid gap-4 lg:grid-cols-2">
        <Reveal>
        <Plate title="About" id="about">
          <dl className="space-y-2.5">
            <Row label="Web app">v{pkg.version}</Row>
            <Row label="API">{api}</Row>
            <Row label="Data">Synthetic demo data</Row>
          </dl>
          <a
            href={REPO_URL}
            target="_blank"
            rel="noreferrer noopener"
            className="mt-4 inline-flex items-center gap-1.5 text-sm font-medium text-accent hover:underline"
          >
            Source code on GitHub <ExternalLink className="size-3.5" aria-hidden />
          </a>
        </Plate>
        </Reveal>
        <Reveal delay={staggerDelay(1)}>
        <Plate title="Display" id="display">
          <MotionToggle />
        </Plate>
        </Reveal>
      </div>
    </div>
  );
}
