import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { fmtElapsed, syncLog } from './synclog';

// matchMedia subscription as a hook. Re-renders when the query flips.
// Mobile breakpoint is centralized here so all components answer the
// same question instead of each one inlining its own width threshold.
export function useMediaQuery(query: string): boolean {
  const [match, setMatch] = useState(() =>
    typeof window !== 'undefined' && window.matchMedia(query).matches,
  );
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia(query);
    const onChange = () => setMatch(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, [query]);
  return match;
}

export function useIsMobile(): boolean {
  return useMediaQuery('(max-width: 700px)');
}

// Phones in either orientation: narrow (portrait) or short (landscape).
// Vertical space is what runs out first, so the calendar folds its
// toolbar into the top bar and thins its day-header band. Keep the query
// in sync with the matching @media block at the end of calendar.css.
export const COMPACT_CHROME_QUERY = '(max-width: 700px), (max-height: 520px)';
export function useIsCompactChrome(): boolean {
  return useMediaQuery(COMPACT_CHROME_QUERY);
}

// Below this width the calendar's task rail stacks under the grid as a
// collapsible panel instead of a side column (see calendar.css).
export function useIsRailStacked(): boolean {
  return useMediaQuery('(max-width: 1000px)');
}

// "Is anyone actually looking at this tab?"
//
// `visibilitychange` is the browser's own signal that the page moved to or
// from the background — the user switched tabs, minimized the window, locked
// the screen, or pocketed their phone. We use it to stand the background sync
// down: an app left open overnight otherwise keeps polling and holding a
// socket open until morning, for nobody.
//
// The grace period is the point. Flicking to another tab for ten seconds
// shouldn't tear down a WebSocket and rebuild it on the way back, so only a
// sustained absence counts as idle. Note that the browser throttles timers in
// hidden tabs (~1/min after five minutes), so the grace timer can fire late —
// harmless here, it only delays the stand-down.
export function useAppActive(graceMs = 2 * 60_000): boolean {
  const [active, setActive] = useState(() =>
    typeof document === 'undefined' || document.visibilityState === 'visible',
  );
  useEffect(() => {
    if (typeof document === 'undefined') return;
    let timer: number | null = null;
    // Timestamps for the dev log only — when the tab went out of sight, and
    // when the grace period actually expired. The gap between them is the
    // difference between "stepped away" and "asleep".
    let hiddenAt: number | null = null;
    let idleSince: number | null = null;
    const clear = () => {
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
    };
    const onChange = () => {
      if (document.visibilityState === 'visible') {
        const wasPending = timer !== null;
        clear();
        if (idleSince !== null) {
          syncLog(`WAKE — visible after ${fmtElapsed(Date.now() - idleSince)} idle`);
          idleSince = null;
        } else if (wasPending) {
          const away = hiddenAt !== null ? fmtElapsed(Date.now() - hiddenAt) : '?';
          syncLog(`visible again after ${away} — within grace, sync never stood down`);
        }
        hiddenAt = null;
        setActive(true);
      } else if (timer === null) {
        hiddenAt = Date.now();
        syncLog(`tab hidden — standing down in ${Math.round(graceMs / 1000)}s unless you come back`);
        timer = window.setTimeout(() => {
          timer = null;
          idleSince = Date.now();
          syncLog('SLEEP — grace elapsed, background sync stopping');
          setActive(false);
        }, graceMs);
      }
    };
    document.addEventListener('visibilitychange', onChange);
    return () => {
      document.removeEventListener('visibilitychange', onChange);
      clear();
    };
  }, [graceMs]);
  return active;
}

// Measure the actual wrapped text on edits and width changes so inline
// editors show every line without scrolling inside the field.
export function useAutosizeTextarea(value: string, active = true) {
  const ref = useRef<HTMLTextAreaElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!active || !el) return;
    const fit = () => {
      el.style.height = 'auto';
      el.style.height = `${el.scrollHeight}px`;
    };
    fit();
    let width = el.getBoundingClientRect().width;
    const observer = new ResizeObserver(() => {
      const nextWidth = el.getBoundingClientRect().width;
      if (nextWidth === width) return;
      width = nextWidth;
      fit();
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [value, active]);
  return ref;
}
