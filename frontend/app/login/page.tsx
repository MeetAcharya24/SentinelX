import { Suspense } from "react";

import { AuthForm } from "@/components/auth/auth-form";

export const metadata = { title: "Log in · SentinelX" };

export default function LoginPage() {
  // The form reads `?next=`, which needs a Suspense boundary for static rendering.
  return (
    <Suspense>
      <AuthForm mode="login" />
    </Suspense>
  );
}
