"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";

import { Button } from "@/components/ui/button";
import { Plate } from "@/components/ui/plate";
import { ApiError, toApiError } from "@/lib/api/client";
import { passwordProblem, safeNext } from "@/lib/auth/api";
import { useAuth } from "@/lib/auth/auth-context";

const FIELD =
  "h-9 w-full rounded-md border border-input bg-card px-3 text-sm text-foreground placeholder:text-muted-foreground";

const COPY = {
  login: {
    title: "Log in",
    intro: "Log in to upload logs, change an alert's status, add notes and refresh the AI analyst.",
    submit: "Log in",
    pending: "Logging in…",
    other: { href: "/signup", text: "No account yet? Sign up" },
  },
  signup: {
    title: "Create an account",
    intro:
      "An account lets you upload logs and work on alerts. Everyone shares the same workspace, and each note and status change shows who made it.",
    submit: "Create account",
    pending: "Creating account…",
    other: { href: "/login", text: "Already have an account? Log in" },
  },
} as const;

/** The first field-level problem the API reported, if it sent any. */
function failureText(error: ApiError): string {
  const first = error.details?.[0];
  return first ? `${error.message} ${first.field}: ${first.message}` : error.message;
}

export function AuthForm({ mode }: { mode: "login" | "signup" }) {
  const copy = COPY[mode];
  const auth = useAuth();
  const router = useRouter();
  const next = safeNext(useSearchParams().get("next"));
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Someone who is already logged in has no use for this page.
  useEffect(() => {
    if (auth.status === "authenticated") router.replace(next);
  }, [auth.status, next, router]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    const problem = mode === "signup" ? passwordProblem(password) : null;
    if (problem) {
      setError(problem);
      return;
    }
    setPending(true);
    setError(null);
    try {
      await (mode === "signup" ? auth.signup(email, password) : auth.login(email, password));
      router.replace(next);
    } catch (failure) {
      setError(failureText(toApiError(failure)));
      setPending(false);
    }
  }

  return (
    <div className="mx-auto max-w-md space-y-4">
      <Plate title={copy.title} id={mode}>
        <p className="mb-4 text-sm text-muted-foreground">{copy.intro}</p>
        <form onSubmit={submit} className="space-y-3" noValidate>
          <div className="space-y-1">
            <label htmlFor={`${mode}-email`} className="text-sm font-medium">
              Email
            </label>
            <input
              id={`${mode}-email`}
              type="email"
              autoComplete="email"
              required
              maxLength={254}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className={FIELD}
            />
          </div>
          <div className="space-y-1">
            <label htmlFor={`${mode}-password`} className="text-sm font-medium">
              Password
            </label>
            <input
              id={`${mode}-password`}
              type="password"
              autoComplete={mode === "signup" ? "new-password" : "current-password"}
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              aria-describedby={mode === "signup" ? "password-hint" : undefined}
              className={FIELD}
            />
            {mode === "signup" && (
              <p id="password-hint" className="text-xs text-muted-foreground">
                At least 10 characters. Passwords are stored only as a salted bcrypt hash.
              </p>
            )}
          </div>
          <Button type="submit" disabled={pending || !email || !password}>
            {pending ? copy.pending : copy.submit}
          </Button>
          {error && (
            <p role="alert" className="text-sm text-sev-critical">
              {error}
            </p>
          )}
        </form>
      </Plate>
      <p className="text-sm">
        <Link
          href={next === "/" ? copy.other.href : `${copy.other.href}?next=${encodeURIComponent(next)}`}
          className="font-medium text-accent hover:underline"
        >
          {copy.other.text}
        </Link>
      </p>
      <p className="text-xs text-muted-foreground">
        This is a public demo with synthetic data. Use a password you use nowhere else.
      </p>
    </div>
  );
}
