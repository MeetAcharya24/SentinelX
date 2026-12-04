"use client";

import Link from "next/link";
import { useState } from "react";

import { Button } from "@/components/ui/button";
import { useAuth } from "@/lib/auth/auth-context";

/** Who is logged in, with a way out; or the way in for a visitor. */
export function AccountMenu() {
  const auth = useAuth();
  const [pending, setPending] = useState(false);

  if (auth.status === "loading") return null;
  if (auth.status === "anonymous") {
    return (
      <nav aria-label="Account" className="flex items-center gap-3 text-sm">
        <Link href="/login" className="font-medium text-accent hover:underline">
          Log in
        </Link>
        <Link href="/signup" className="text-muted-foreground hover:text-foreground">
          Sign up
        </Link>
      </nav>
    );
  }
  return (
    <div className="flex min-w-0 items-center gap-2 text-sm">
      <span className="min-w-0 truncate text-muted-foreground" title={auth.user.email}>
        {auth.user.email}
      </span>
      <Button
        variant="outline"
        size="sm"
        disabled={pending}
        onClick={async () => {
          setPending(true);
          try {
            await auth.logout();
          } finally {
            setPending(false);
          }
        }}
      >
        Log out
      </Button>
    </div>
  );
}
