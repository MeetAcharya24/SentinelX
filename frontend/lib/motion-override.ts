const KEY = "sentinelx-reduce-motion";
const EVENT = "sentinelx-motion-change";

/** Reads the visitor's "always reduce motion" override; false when unset or storage is blocked. */
export function readMotionOverride(): boolean {
  try {
    return window.localStorage.getItem(KEY) === "1";
  } catch {
    return false;
  }
}

/** Persists the override, mirrors it on <html data-motion> for CSS, and notifies subscribers. */
export function writeMotionOverride(reduced: boolean): void {
  try {
    if (reduced) window.localStorage.setItem(KEY, "1");
    else window.localStorage.removeItem(KEY);
  } catch {
    // Storage blocked: the override still applies for this page view.
  }
  syncMotionAttribute(reduced);
  window.dispatchEvent(new Event(EVENT));
}

export function syncMotionAttribute(reduced: boolean): void {
  if (reduced) document.documentElement.dataset.motion = "reduced";
  else delete document.documentElement.dataset.motion;
}

export function subscribeMotionOverride(onChange: () => void): () => void {
  window.addEventListener(EVENT, onChange);
  window.addEventListener("storage", onChange);
  return () => {
    window.removeEventListener(EVENT, onChange);
    window.removeEventListener("storage", onChange);
  };
}
