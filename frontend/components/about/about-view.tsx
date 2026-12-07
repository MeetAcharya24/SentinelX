"use client";

import Link from "next/link";

import { Plate } from "@/components/ui/plate";
import Reveal, { staggerDelay } from "@/components/ui/reveal";

const SECTIONS = [
  {
    href: "/",
    name: "SOC Dashboard",
    body: "The overview: open alerts, the most urgent ones, which sources are affected, alert activity over time and system health.",
  },
  {
    href: "/alerts",
    name: "Threat Alerts",
    body: "The full alert queue with filters. Upload a log file or paste an email to have it analysed for phishing, then acknowledge, close or mark alerts as false positives.",
  },
  {
    href: "/investigations",
    name: "Investigations",
    body: "One alert in depth: a timeline, the evidence behind it, suggested checks, your notes and an AI-written explanation.",
  },
  {
    href: "/network",
    name: "Network Analysis",
    body: "What two network detectors flagged in flow data (a supervised model and an anomaly detector), and how well the supervised model scored in testing.",
  },
  {
    href: "/assets",
    name: "Assets & Inventory",
    body: "Every asset or source that has raised an alert, with how many alerts it has, how many are still open and how severe they are.",
  },
  {
    href: "/settings",
    name: "Settings",
    body: "Version information, the source repository and a reduced-motion switch.",
  },
];

export function AboutView() {
  return (
    <div className="space-y-5">
      <header className="max-w-3xl space-y-2">
        <h1 className="text-2xl font-semibold">What is SentinelX?</h1>
        <p className="text-sm text-muted-foreground">
          SentinelX is a defensive security analytics dashboard. It reads authentication logs, network traffic
          records and individual emails, flags what looks suspicious, ranks it by severity and explains why, so an analyst knows what to
          look at first.
        </p>
      </header>

      <div className="grid gap-4 lg:grid-cols-2">
        <Reveal>
          <Plate title="Who it is for" id="audience">
            <p className="text-sm text-muted-foreground">
              Security analysts and students who want to see how alert triage works end to end, and anyone reviewing
              this project as a portfolio piece. It analyses data you give it; it never scans or probes anything.
            </p>
          </Plate>
        </Reveal>
        <Reveal delay={staggerDelay(1)}>
          <Plate title="About the data you see" id="data">
            <p className="text-sm text-muted-foreground">
              This public demo runs on <strong className="text-foreground">synthetic data only</strong>: a sample log
              and generated network flows. Nothing here is real activity. The demo API sleeps when idle, so the first
              visit can take up to a minute to wake it. What you add is stored in a database and persists across restarts;
              it is still demo data, and nothing resets it automatically.
            </p>
          </Plate>
        </Reveal>
      </div>

      <Plate title="What each section does" id="sections">
        <ul className="divide-y divide-border">
          {SECTIONS.map((section) => (
            <li key={section.href} className="py-2.5 first:pt-0 last:pb-0">
              <Link href={section.href} className="text-sm font-medium text-accent hover:underline">
                {section.name}
              </Link>
              <p className="mt-0.5 text-sm text-muted-foreground">{section.body}</p>
            </li>
          ))}
        </ul>
      </Plate>

      <p className="text-sm">
        <Link href="/" className="font-medium text-accent hover:underline">Go to the dashboard</Link>
      </p>
    </div>
  );
}
