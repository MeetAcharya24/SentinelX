"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import {
  Bell,
  FileText,
  Info,
  LayoutDashboard,
  type LucideIcon,
  Search,
  Server,
  Settings,
  Sparkles,
  Waypoints,
} from "lucide-react";
import { cn } from "@/lib/utils";

type NavItem = { label: string; href?: string; icon: LucideIcon; note?: string };

const NAV: NavItem[] = [
  { label: "SOC Dashboard", href: "/", icon: LayoutDashboard },
  { label: "Threat Alerts", href: "/alerts", icon: Bell },
  { label: "Investigations", href: "/investigations", icon: Search },
  { label: "Network Analysis", href: "/network", icon: Waypoints },
  { label: "Assets & Inventory", href: "/assets", icon: Server },
  { label: "Reports", icon: FileText, note: "Coming soon — will let you export incident summaries" },
  { label: "AI Security Analyst", icon: Sparkles, note: "Available inside each investigation, on its AI Analyst tab" },
];

const FOOTER_NAV: (NavItem & { href: string })[] = [
  { label: "About", href: "/about", icon: Info },
  { label: "Settings", href: "/settings", icon: Settings },
];

function isActive(pathname: string, href: string) {
  return href === "/" ? pathname === "/" : pathname.startsWith(href);
}

function Logo() {
  return (
    <Link href="/" className="flex items-center gap-2.5 px-2 py-1" aria-label="SentinelX home">
      <svg viewBox="0 0 24 24" className="size-7" aria-hidden>
        <path
          d="M12 2 4 5.5v5.8c0 4.7 3.3 8.7 8 10.2 4.7-1.5 8-5.5 8-10.2V5.5L12 2Z"
          fill="none"
          stroke="var(--accent)"
          strokeWidth="1.6"
          strokeLinejoin="round"
        />
        <path
          d="m8.6 12.2 2.4 2.4 4.4-4.9"
          fill="none"
          stroke="var(--accent)"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      <span className="text-lg font-semibold tracking-tight">SentinelX</span>
    </Link>
  );
}

const ITEM = "flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium";

export function Sidebar() {
  const pathname = usePathname();
  const [openNote, setOpenNote] = useState<string | null>(null);
  return (
    <aside className="relative border-b border-sidebar-border bg-sidebar/85 backdrop-blur md:sticky md:top-0 md:h-screen md:w-60 md:shrink-0 md:border-b-0 md:border-r">
      <div className="p-3 md:p-4">
        <Logo />
        <nav
          aria-label="Primary"
          className="mt-2 flex gap-1 overflow-x-auto md:mt-6 md:flex-col md:overflow-visible"
        >
          {NAV.map(({ label, href, icon: Icon, note }) => {
            const body = (
              <>
                <Icon className="size-[1.0625rem] shrink-0" aria-hidden />
                <span className="whitespace-nowrap">{label}</span>
              </>
            );
            if (!href) {
              const expanded = openNote === label;
              return (
                <div key={label} className="hidden md:block">
                  <button
                    type="button"
                    aria-expanded={expanded}
                    onClick={() => setOpenNote(expanded ? null : label)}
                    className={cn(
                      ITEM,
                      "w-full text-left text-muted-foreground/70 transition-colors hover:bg-sidebar-accent hover:text-muted-foreground",
                    )}
                  >
                    {body}
                  </button>
                  {expanded && (
                    <p role="status" className="px-3 pb-1 pt-1 text-xs text-muted-foreground">
                      {note}
                    </p>
                  )}
                </div>
              );
            }
            const active = isActive(pathname, href);
            return (
              <Link
                key={label}
                href={href}
                aria-current={active ? "page" : undefined}
                className={cn(
                  ITEM,
                  "transition-colors",
                  active
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:bg-sidebar-accent hover:text-foreground",
                )}
              >
                {body}
              </Link>
            );
          })}
        </nav>
      </div>
      <div className="absolute bottom-0 left-0 hidden w-full space-y-1 px-4 pb-4 md:block">
        {FOOTER_NAV.map(({ label, href, icon: Icon }) => {
          const active = isActive(pathname, href);
          return (
            <Link
              key={href}
              href={href}
              aria-current={active ? "page" : undefined}
              className={cn(
                ITEM,
                "transition-colors",
                active
                  ? "bg-primary text-primary-foreground"
                  : "text-muted-foreground hover:bg-sidebar-accent hover:text-foreground",
              )}
            >
              <Icon className="size-[1.0625rem]" aria-hidden /> {label}
            </Link>
          );
        })}
      </div>
    </aside>
  );
}
