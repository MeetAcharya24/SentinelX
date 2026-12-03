"use client";
import { useEffect } from "react";

import { readMotionOverride, syncMotionAttribute } from "@/lib/motion-override";

/** Re-applies a saved reduced-motion override to <html> after each page load. */
export function MotionSync() {
  useEffect(() => syncMotionAttribute(readMotionOverride()), []);
  return null;
}
