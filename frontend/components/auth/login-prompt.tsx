"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";

import { useAuth } from "@/lib/auth/auth-context";

/**
 * Shows `children` (the write controls) to a logged-in user, and a short invitation to log in
 * to everyone else. While the session is still being checked it shows nothing, so a logged-in
 * user never sees the invitation flash by.
 */
export function RequireLogin({ action, children }: { action: string; children: ReactNode }) {
  const auth = useAuth();
  const pathname = usePathname();
  if (auth.status === "loading") return null;
  if (auth.status === "authenticated") return <>{children}</>;
  const next = pathname && pathname !== "/" ? `?next=${encodeURIComponent(pathname)}` : "";
  return (
    <p className="text-sm text-muted-foreground">
      <Link href={`/login${next}`} className="font-medium text-accent hover:underline">
        Log in
      </Link>{" "}
      or{" "}
      <Link href={`/signup${next}`} className="font-medium text-accent hover:underline">
        sign up
      </Link>{" "}
      to {action}. Browsing stays open to everyone.
    </p>
  );
}
