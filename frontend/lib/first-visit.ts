const KEY = "sentinelx-intro-dismissed";
const EVENT = "sentinelx-intro-change";

/** True once the visitor has dismissed the first-visit card; treated as dismissed if storage is blocked. */
export function readIntroDismissed(): boolean {
  try {
    return window.localStorage.getItem(KEY) === "1";
  } catch {
    return true;
  }
}

export function dismissIntro(): void {
  try {
    window.localStorage.setItem(KEY, "1");
  } catch {
    // Storage blocked: readIntroDismissed already hides the card.
  }
  window.dispatchEvent(new Event(EVENT));
}

export function subscribeIntro(onChange: () => void): () => void {
  window.addEventListener(EVENT, onChange);
  window.addEventListener("storage", onChange);
  return () => {
    window.removeEventListener(EVENT, onChange);
    window.removeEventListener("storage", onChange);
  };
}
