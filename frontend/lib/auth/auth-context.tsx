"use client";

import {
  createContext,
  type ReactNode,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import { isApiAwake, subscribeApiAwake } from "@/lib/api/api-awake";
import { setUnauthenticatedHandler, toApiError } from "@/lib/api/client";
import { withWakeRetry } from "@/lib/api/wake-retry";
import * as authApi from "@/lib/auth/api";
import type { User } from "@/lib/auth/api";

export type AuthState =
  | { status: "loading" }
  | { status: "anonymous" }
  | { status: "authenticated"; user: User };

/** `onWaking` fires when an attempt failed only because the API is still starting up. */
export type AuthCallOptions = { onWaking?: () => void };

type AuthValue = AuthState & {
  login: (email: string, password: string, options?: AuthCallOptions) => Promise<void>;
  signup: (email: string, password: string, options?: AuthCallOptions) => Promise<void>;
  logout: () => Promise<void>;
};

const AuthContext = createContext<AuthValue | null>(null);

function loginWithRetry(email: string, password: string, options: AuthCallOptions = {}) {
  return withWakeRetry(() => authApi.login(email, password), { onRetry: options.onWaking });
}

/**
 * A signup sent while the API was starting can be stored even though its reply never arrives,
 * so a retry then hears "email taken" about the account it just made. In that case only, a
 * login with the same password tells the two apart: it succeeds only if the account is theirs.
 */
async function signupWithRetry(email: string, password: string, options: AuthCallOptions = {}) {
  let retried = false;
  try {
    return await withWakeRetry(() => authApi.signup(email, password), {
      onRetry: () => {
        retried = true;
        options.onWaking?.();
      },
    });
  } catch (failure) {
    const error = toApiError(failure);
    if (!retried || error.code !== "email_taken") throw error;
    return loginWithRetry(email, password, options).catch(() => {
      throw error;
    });
  }
}

/**
 * Knows whether someone is logged in. The answer comes from the API (`/auth/me`), never from
 * anything the page stores: the session is an httpOnly cookie that scripts cannot read.
 */
export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ status: "loading" });
  const confirmed = useRef(false);

  useEffect(() => {
    let active = true;
    const check = () => {
      authApi
        .getMe()
        .then((user) => {
          if (!active) return;
          confirmed.current = true;
          setState(user ? { status: "authenticated", user } : { status: "anonymous" });
        })
        .catch(() => {
          // Most likely the free-tier API is still waking. Browsing works logged out; the
          // answer is asked for again as soon as the health check says the API is up.
          if (active) setState((current) => (current.status === "loading" ? { status: "anonymous" } : current));
        });
    };
    check();
    const stop = subscribeApiAwake(() => {
      if (isApiAwake() && !confirmed.current) check();
    });
    setUnauthenticatedHandler(() => setState({ status: "anonymous" }));
    return () => {
      active = false;
      stop();
      setUnauthenticatedHandler(null);
    };
  }, []);

  const value = useMemo<AuthValue>(
    () => ({
      ...state,
      login: async (email, password, options) => {
        const user = await loginWithRetry(email, password, options);
        confirmed.current = true;
        setState({ status: "authenticated", user });
      },
      signup: async (email, password, options) => {
        const user = await signupWithRetry(email, password, options);
        confirmed.current = true;
        setState({ status: "authenticated", user });
      },
      logout: async () => {
        try {
          await authApi.logout();
        } finally {
          setState({ status: "anonymous" });
        }
      },
    }),
    [state],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used inside <AuthProvider>");
  return value;
}
