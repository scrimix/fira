import { Fragment, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AlertTriangle, Briefcase, CalendarDays, Check, Link2, User, Plus, ChevronDown, ChevronRight, Copy, ExternalLink, MoreHorizontal, MoreVertical, PanelBottomClose, PanelBottomOpen, Repeat, Trash2, X } from 'lucide-react';
import { useFira } from '../store';
import { SearchField } from './SearchField';
import {
  HOURS, DAY_LABELS, todayDayIndex, nowTimeMin, weekStartMs,
  blockToGrid, gridToBlock, fmtClockShort, fmtMin, taskCompletedMin, taskPlannedMin, taskTimeLeft,
  weekStartFor, dayOfMonthFor,
  dayAnchorFor, dayOfWeekLabelFor,
} from '../time';
import { useIsMobile, useIsRailStacked, useIsCompactChrome, useMediaQuery } from '../hooks';
import { TOPBAR_SLOT_ID } from './TopBar';
import { WorkspaceSwitcher } from './WorkspaceSwitcher';
import { UserPicker } from './UserPicker';
import type { Project, Task, TimeBlock, GcalEvent, UUID } from '../types';

const HOUR_H = 56;
const SNAP_MIN = 15;
const RESIZE_EDGE_PX = 6;
const CLICK_THRESHOLD_PX = 4;
// A pencil tip wobbles more than a mouse while tapping.
const PEN_TAP_SLOP_PX = 8;
// Touch resize handles sit this far outside the block's edge: the pill
// still visibly straddles the edge it resizes, but most of its 44px hit
// area is off the block body (which a long-press would grab as a move).
const HANDLE_OUTSET_PX = 4;
const HANDLE_HIT_PX = 44;
// Block actions popup on touch tablets: a 2×2 button grid beside the block.
const ACTIONS_POP_W = 184;
const ACTIONS_POP_H = 108;
const ACTIONS_POP_GAP = 8;

// Vertical box of a resize handle centred on `y`, cut off at the day's
// edges: sticking out past midnight would make the grid scroll further.
function handleBox(y: number): { top: number; height: number } {
  const top = Math.max(0, y - HANDLE_HIT_PX / 2);
  return { top, height: Math.min(24 * HOUR_H, y + HANDLE_HIT_PX / 2) - top };
}

interface DragState {
  blockId: UUID;
  taskId: UUID;
  mode: 'move' | 'resize-top' | 'resize-bottom';
  startX: number;
  startY: number;
  origStartMin: number;
  origDurMin: number;
  origDay: number;
  curStartMin: number;
  curDurMin: number;
  curDay: number;
  moved: boolean;
  pointerId: number;
  pointerType: string;
  wasActive: boolean;
  // Started from a touch resize handle: resizes only, never opens the
  // task on release and keeps the block selected so the handles stay.
  fromHandle?: boolean;
  // Pencil on a touch screen: a tap on an unselected block selects it
  // (like a finger tap) instead of opening the task.
  tapSelects?: boolean;
}

// Width of the hour-label column, read from the DOM because CSS owns it
// (--cal-gutter in calendar.css).
function gutterWidth(grid: HTMLElement): number {
  return grid.querySelector('.cal-gutter')?.getBoundingClientRect().width ?? 56;
}

interface PlacedBlock {
  block: TimeBlock;
  task: Task;
  project: Project;
  day: number;
  start_min: number;
  dur_min: number;
  lane: number;
  lanes: number;
}

function placeBlocks(blocks: TimeBlock[], tasks: Task[], projects: Project[], weekStartMs: number): PlacedBlock[] {
  const taskById = new Map(tasks.map((t) => [t.id, t]));
  const projById = new Map(projects.map((p) => [p.id, p]));

  // Group by day so overlap layout stays per-column.
  const byDay = new Map<number, Array<{
    block: TimeBlock; task: Task; project: Project;
    day: number; start_min: number; dur_min: number;
  }>>();

  for (const b of blocks) {
    const t = taskById.get(b.task_id);
    if (!t) continue;
    const p = projById.get(t.project_id);
    if (!p) continue;
    const { day, start_min, dur_min } = blockToGrid(b.start_at, b.end_at, weekStartMs);
    if (day < 0 || day > 6) continue;
    const arr = byDay.get(day) ?? [];
    arr.push({ block: b, task: t, project: p, day, start_min, dur_min });
    byDay.set(day, arr);
  }

  const placed: PlacedBlock[] = [];
  for (const [, items] of byDay) {
    items.sort((a, b) => a.start_min - b.start_min || b.dur_min - a.dur_min);
    // Cluster items into connected overlap groups so non-overlapping items
    // each get full width and only actually-overlapping ones split.
    let cluster: typeof items = [];
    let clusterEnd = -Infinity;
    const flush = () => {
      if (!cluster.length) return;
      const lanes: number[] = [];
      const assigned: Array<{ it: typeof items[number]; lane: number }> = [];
      for (const it of cluster) {
        let lane = lanes.findIndex((end) => end <= it.start_min);
        if (lane === -1) {
          lanes.push(it.start_min + it.dur_min);
          lane = lanes.length - 1;
        } else {
          lanes[lane] = it.start_min + it.dur_min;
        }
        assigned.push({ it, lane });
      }
      const total = lanes.length;
      for (const { it, lane } of assigned) {
        placed.push({ ...it, lane, lanes: total });
      }
      cluster = [];
      clusterEnd = -Infinity;
    };
    for (const it of items) {
      if (cluster.length === 0 || it.start_min < clusterEnd) {
        cluster.push(it);
        clusterEnd = Math.max(clusterEnd, it.start_min + it.dur_min);
      } else {
        flush();
        cluster.push(it);
        clusterEnd = it.start_min + it.dur_min;
      }
    }
    flush();
  }
  return placed;
}

export function CalendarView() {
  const tasks = useFira((s) => s.tasks);
  const blocks = useFira((s) => s.blocks);
  const gcal = useFira((s) => s.gcal);
  const projects = useFira((s) => s.projects);
  const linkedBlocks = useFira((s) => s.linkedBlocks);
  const linkedTasks = useFira((s) => s.linkedTasks);
  const linkedGcal = useFira((s) => s.linkedGcal);
  const showLinked = useFira((s) => s.showLinked);
  const setShowLinked = useFira((s) => s.setShowLinked);
  const acceptedLink = useFira((s) =>
    s.links.find((l) => l.status === 'accepted') ?? null,
  );
  const personalBlocks = useFira((s) => s.personalBlocks);
  const personalTasks = useFira((s) => s.personalTasks);
  const showPersonal = useFira((s) => s.showPersonal);
  const setShowPersonal = useFira((s) => s.setShowPersonal);
  const workBlocks = useFira((s) => s.workBlocks);
  const workTasks = useFira((s) => s.workTasks);
  const showWork = useFira((s) => s.showWork);
  const setShowWork = useFira((s) => s.setShowWork);
  const inTeamWorkspace = useFira((s) => {
    const ws = s.workspaces.find((w) => w.id === s.activeWorkspaceId);
    return ws ? !ws.is_personal : false;
  });
  const activeWorkspaceTitle = useFira((s) =>
    s.workspaces.find((w) => w.id === s.activeWorkspaceId)?.title ?? null,
  );
  // Is there a workspace on the other side of the personal/team split to
  // pull blocks in from? The overlay aggregates them, so one is enough.
  const hasOtherWorkspaces = useFira((s) => {
    const active = s.workspaces.find((w) => w.id === s.activeWorkspaceId);
    if (!active) return false;
    return s.workspaces.some((w) => w.is_personal !== active.is_personal);
  });
  const jiraConnected = useFira((s) => s.jiraConnected);
  const projectScopeId = useFira((s) => s.projectScopeId);
  const activePersonId = useFira((s) => s.activePersonId);
  const openTask = useFira((s) => s.openTask);
  const updateBlock = useFira((s) => s.updateBlock);
  const deleteBlock = useFira((s) => s.deleteBlock);
  const upsertBlock = useFira((s) => s.upsertBlock);
  const duplicateBlock = useFira((s) => s.duplicateBlock);
  const openCreate = useFira((s) => s.openCreate);
  const users = useFira((s) => s.users);
  const meId = useFira((s) => s.meId);
  const setActivePerson = useFira((s) => s.setActivePerson);
  const weekOffset = useFira((s) => s.weekOffset);
  const setWeekOffset = useFira((s) => s.setWeekOffset);
  const dayOffset = useFira((s) => s.dayOffset);
  const setDayOffset = useFira((s) => s.setDayOffset);
  const isMobile = useIsMobile();
  const isRailStacked = useIsRailStacked();
  // Short / narrow screens: the toolbar moves into the top bar's slot.
  // TopBar renders above us in the same commit, so the slot is in the
  // DOM by the time this layout effect runs.
  const inTopbar = useIsCompactChrome();
  // No hover = touch screen: block actions move out of the block into a
  // full-size action bar (see .tb-touchbar), since 18px icons over the
  // title are too small for a finger.
  const isTouch = useMediaQuery('(hover: none)');
  const [topbarSlot, setTopbarSlot] = useState<HTMLElement | null>(null);
  useLayoutEffect(() => {
    setTopbarSlot(inTopbar ? document.getElementById(TOPBAR_SLOT_ID) : null);
  }, [inTopbar]);
  const [taskRailCollapsed, setTaskRailCollapsed] = useState(true);
  // Mobile shows a 3-day window centered on today+dayOffset; desktop shows
  // the standard 7-day week. Both modes feed a common `gridAnchor` (column
  // 0's local-midnight ms) into blockToGrid/gridToBlock — those functions
  // don't care whether the anchor is a Monday or an arbitrary day.
  const dayCount = isMobile ? 3 : 7;
  const gridAnchor = isMobile ? dayAnchorFor(dayOffset) : weekStartFor(weekOffset);
  const dayLabels = isMobile
    ? Array.from({ length: 3 }, (_, i) => dayOfWeekLabelFor(gridAnchor, i))
    : DAY_LABELS;
  // Index of "today" within the visible grid, or -1 if today is off-screen.
  // On mobile dayOffset=0 puts today in column 1 (yesterday=0, today=1,
  // tomorrow=2). On desktop today only appears in the current week.
  const todayCol = isMobile
    ? (dayOffset === 0 ? 1 : -1)
    : (weekOffset === 0 ? todayDayIndex() : -1);
  const isCurrentRange = isMobile ? dayOffset === 0 : weekOffset === 0;
  const stepBack = () => isMobile ? setDayOffset(dayOffset - 1) : setWeekOffset(weekOffset - 1);
  const stepForward = () => isMobile ? setDayOffset(dayOffset + 1) : setWeekOffset(weekOffset + 1);
  const stepToday = () => isMobile ? setDayOffset(0) : setWeekOffset(0);
  // Pure display filter over already-loaded blocks — unlike showLinked/
  // showPersonal/showWork this doesn't gate a separate data source, so it
  // lives as local state rather than in the store.
  const [showLoggedOnly, setShowLoggedOnly] = useState(false);
  // "Logged" means "has a Jira worklog", so the filter is meaningless
  // without a Jira connection — the toggle is hidden below. Gate the
  // predicate on the same flag as well: leaving it on while switching to
  // a workspace without Jira would hide every block with no visible
  // control to turn it back off.
  const loggedOnly = showLoggedOnly && jiraConnected;

  // Bump every minute (aligned to the wall-clock minute boundary) so
  // `nowMin` and `todayDayIndex()` re-evaluate and the "now" line plus
  // the today-column highlight track real time. Deliberately doesn't
  // touch dayOffset / weekOffset — the user's chosen view stays where
  // it is even as the day rolls over.
  const [, setClockTick] = useState(0);
  useEffect(() => {
    let interval: number | null = null;
    const tick = () => setClockTick((n) => n + 1);
    const msUntilNextMinute = 60_000 - (Date.now() % 60_000);
    const timeout = window.setTimeout(() => {
      tick();
      interval = window.setInterval(tick, 60_000);
    }, msUntilNextMinute);
    return () => {
      window.clearTimeout(timeout);
      if (interval != null) window.clearInterval(interval);
    };
  }, []);
  const nowMin = nowTimeMin();
  const gridRef = useRef<HTMLDivElement>(null);
  const innerGridRef = useRef<HTMLDivElement>(null);
  const [drag, setDrag] = useState<DragState | null>(null);
  const dragRef = useRef<DragState | null>(null);
  dragRef.current = drag;
  const [dropPreview, setDropPreview] = useState<{
    day: number; start_min: number; dur_min: number;
  } | null>(null);
  const [draggedTaskId, setDraggedTaskId] = useState<UUID | null>(null);
  const [lastBlockId, setLastBlockId] = useState<UUID | null>(null);
  // Which block (if any) currently has its action popup open. Compact
  // (mobile / short / narrow) blocks have a kebab in place of the inline
  // tick/dup/trash row; tapping the kebab pops a same-row above the
  // block. One open at a time — opening another, or pointer-down outside,
  // closes it.
  const [menuBlockId, setMenuBlockId] = useState<UUID | null>(null);
  // Visible "press" feedback while the long-press timer is armed on a
  // touch block. Set when the timer starts, cleared the moment it fires
  // (drag begins) or the press is cancelled (movement / release / etc).
  const [pressingBlockId, setPressingBlockId] = useState<UUID | null>(null);
  // When a *touch* tap promotes a block from inactive to active, the
  // .tb-actions buttons render mid-gesture and the trailing click can
  // hit one of them by accident (the user only meant to "wake" the
  // block). We stash the activation timestamp + blockId here and the
  // action buttons swallow their first click if it arrives within the
  // grace window. Mouse users go through hover and never trip this
  // path. Consumed (cleared) on first check so the *second* tap fires
  // the action — that's the "tap to reveal, tap again to act"
  // contract the user asked for.
  const recentTouchActivationRef = useRef<{ blockId: UUID; at: number } | null>(null);
  const ACTIVATION_GRACE_MS = 500;
  // Same hazard for the touch action bar: it appears on the tap that
  // selects a block, and the browser then delivers that tap's click to
  // whatever is under the finger by then, i.e. a bar button. Only a press
  // that started on the bar arms its buttons, for one click.
  const touchbarArmedRef = useRef(false);
  const consumeRecentTouchActivation = (blockId: UUID): boolean => {
    const r = recentTouchActivationRef.current;
    if (!r || r.blockId !== blockId) return false;
    const fresh = Date.now() - r.at < ACTIVATION_GRACE_MS;
    recentTouchActivationRef.current = null;
    return fresh;
  };
  // Drag-to-create flow: pointer-down on an empty day column anchors at a
  // time, drag extends the range, pointer-up (only if the user actually
  // moved) opens the task draft modal with the time range pre-filled. A
  // bare click does nothing — same convention as Google Calendar.
  const [createDrag, setCreateDrag] = useState<{
    day: number;
    anchorMin: number;
    curMin: number;
    pointerId: number;
    rectTop: number;
    rectHeight: number;
  } | null>(null);
  const createDragRef = useRef<typeof createDrag>(null);
  createDragRef.current = createDrag;

  // Click-to-show popover for gcal events. Anchored to the clicked
  // event's bounding rect so it can be portaled to body (escapes the
  // calendar's overflow:auto without us reimplementing scroll-following).
  const [gcalPopover, setGcalPopover] = useState<{
    eventId: UUID;
    rect: { left: number; top: number; right: number; bottom: number };
  } | null>(null);

  useEffect(() => {
    if (gridRef.current) gridRef.current.scrollTop = 7 * HOUR_H - 12;
  }, []);

  // Block drag-vs-scroll on touch: `.tblock` ships with `touch-action:
  // pan-y` so a short-press + move scrolls the calendar normally. Once
  // the long-press timer fires (drag locks), this flag flips to true
  // and the always-on touchmove listener below preventDefaults so iOS
  // doesn't yank the gesture into a scroll mid-drag. Same pattern the
  // rail uses (see `freezeRailScroll` further down), and same reason —
  // iOS commits to "this is a scroll" the moment the first touchmove
  // arrives, so the listener has to be installed before the gesture
  // starts and branch on the flag at runtime.
  const blockDragFrozenRef = useRef(false);
  const freezeBlockDrag = () => { blockDragFrozenRef.current = true; };
  const unfreezeBlockDrag = () => { blockDragFrozenRef.current = false; };
  useEffect(() => {
    const el = gridRef.current;
    if (!el) return;
    const handler = (ev: TouchEvent) => {
      if (blockDragFrozenRef.current) ev.preventDefault();
    };
    el.addEventListener('touchmove', handler, { passive: false });
    return () => el.removeEventListener('touchmove', handler);
  }, []);

  // Click anywhere outside a time block (and outside its action buttons)
  // clears the active highlight so the buttons don't linger after the
  // user has moved on. Mouse deselects on pointerdown so it feels
  // immediate. Touch / pen wait for the finger to lift and only deselects on
  // a tap: a finger that lands to scroll the calendar keeps the
  // selection (the browser cancels the pointer once it takes the scroll,
  // and a moved finger isn't a tap either).
  useEffect(() => {
    const TAP_SLOP_PX = 10;
    let touchStart: { id: number; x: number; y: number } | null = null;
    const deselect = () => {
      setLastBlockId(null);
      setMenuBlockId(null);
    };
    const onDocPointerDown = (e: PointerEvent) => {
      const t = e.target as HTMLElement | null;
      if (!t) return;
      // Block surface or one of its inner action buttons → leave the
      // active state alone; the block's own handler manages it.
      if (t.closest('.tblock') || t.closest('.tb-action') || t.closest('.tb-popup') || t.closest('.tb-handle') || t.closest('.tb-touchbar')) return;
      if (e.pointerType !== 'mouse') {
        touchStart = { id: e.pointerId, x: e.clientX, y: e.clientY };
        return;
      }
      deselect();
    };
    const onDocPointerUp = (e: PointerEvent) => {
      const s0 = touchStart;
      if (!s0 || e.pointerId !== s0.id) return;
      touchStart = null;
      if (Math.hypot(e.clientX - s0.x, e.clientY - s0.y) <= TAP_SLOP_PX) deselect();
    };
    const onDocPointerCancel = (e: PointerEvent) => {
      if (touchStart && e.pointerId === touchStart.id) touchStart = null;
    };
    document.addEventListener('pointerdown', onDocPointerDown);
    document.addEventListener('pointerup', onDocPointerUp);
    document.addEventListener('pointercancel', onDocPointerCancel);
    return () => {
      document.removeEventListener('pointerdown', onDocPointerDown);
      document.removeEventListener('pointerup', onDocPointerUp);
      document.removeEventListener('pointercancel', onDocPointerCancel);
    };
  }, []);

  // Live day-column width, for layout decisions that depend on how much
  // text fits in a block (see the meta row below).
  const [colWidth, setColWidth] = useState(0);
  useLayoutEffect(() => {
    const g = innerGridRef.current;
    if (!g) return;
    // Gutter width comes from CSS (--cal-gutter: narrower on phones).
    const measure = () => setColWidth((g.getBoundingClientRect().width - gutterWidth(g)) / dayCount);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(g);
    return () => ro.disconnect();
  }, [dayCount]);

  // On selection, and again after a drag: pick the phone action bar's side
  // (away from the block), then scroll just enough to keep both resize
  // handles and the actions in view. Blocks taller than the free area
  // stay put.
  const isDragActive = drag !== null;
  const [barSide, setBarSide] = useState<'top' | 'bottom'>('bottom');
  useLayoutEffect(() => {
    const wrap = gridRef.current;
    if (!isTouch || !lastBlockId || isDragActive || !wrap) return;
    const block = wrap.querySelector<HTMLElement>('.tblock[data-active="true"]');
    if (!block) return;
    const HANDLE_ROOM_PX = 28;
    const view = wrap.getBoundingClientRect();
    const headH = wrap.querySelector('.cal-headcorner')?.getBoundingClientRect().height ?? 0;
    const rect = block.getBoundingClientRect();
    let freeTop = view.top + headH;
    let freeBottom = view.bottom;
    let top = rect.top - HANDLE_ROOM_PX;
    let bottom = rect.bottom + HANDLE_ROOM_PX;

    const bar = wrap.parentElement?.querySelector('.tb-touchbar[data-place="top"], .tb-touchbar[data-place="bottom"]');
    if (bar) {
      const barRoom = bar.getBoundingClientRect().height + 8;
      // The grid can't scroll past midnight, so a block near either end of
      // the day could never get out from under a bar on that side.
      const edge = barRoom + HANDLE_ROOM_PX;
      const nearStart = block.offsetTop < edge;
      const nearEnd = 24 * HOUR_H - (block.offsetTop + block.offsetHeight) < edge;
      const low = (rect.top + rect.bottom) / 2 > (freeTop + freeBottom) / 2;
      const side = !nearStart && (nearEnd || low) ? 'top' : 'bottom';
      setBarSide(side);
      if (side === 'top') freeTop += barRoom;
      else freeBottom -= barRoom;
    }
    const pop = wrap.querySelector('.tb-pop-anchor')?.getBoundingClientRect();
    if (pop) {
      top = Math.min(top, pop.top - ACTIONS_POP_GAP);
      bottom = Math.max(bottom, pop.bottom + ACTIONS_POP_GAP);
    }
    if (bottom - top > freeBottom - freeTop) return;
    if (bottom > freeBottom) wrap.scrollBy({ top: bottom - freeBottom, behavior: 'smooth' });
    else if (top < freeTop) wrap.scrollBy({ top: top - freeTop, behavior: 'smooth' });
  }, [lastBlockId, isTouch, isDragActive, isMobile]);

  const colGeometry = () => {
    const g = innerGridRef.current;
    if (!g) return null;
    const rect = g.getBoundingClientRect();
    const gutter = gutterWidth(g);
    return { left: rect.left + gutter, top: rect.top + 44, width: (rect.width - gutter) / dayCount };
  };

  // Long-press gating for touch — without it, any finger that lands on a
  // block blocks calendar scroll (since the drag captures the gesture).
  // 220 ms hold matches the list row pattern. A scroll-cancel threshold
  // (8 px before the timer fires) lets vertical pans through to the
  // calendar grid below.
  const BLOCK_HOLD_MS = 220;
  const BLOCK_SCROLL_CANCEL_PX = 8;
  const blockHoldRef = useRef<{
    blockId: UUID; taskId: UUID;
    mode: DragState['mode'];
    startX: number; startY: number;
    day: number; start_min: number; dur_min: number;
    pointerId: number;
    wasActive: boolean;
    timer: number | null;
    cleanup: (() => void) | null;
  } | null>(null);

  const cancelBlockHold = () => {
    const h = blockHoldRef.current;
    if (!h) return;
    if (h.timer != null) window.clearTimeout(h.timer);
    h.cleanup?.();
    blockHoldRef.current = null;
  };

  const onBlockPointerDown = (e: React.PointerEvent, b: TimeBlock, taskId: UUID) => {
    touchbarArmedRef.current = false;
    if (e.button !== 0) return;
    // Inner buttons (X / tick / duplicate / kebab) stopPropagation on
    // their own pointerdown so they don't reach this handler — see
    // .tb-action.
    if ((e.target as HTMLElement).closest('.tb-action')) return;
    // Capture grid coordinates against the *visible* week so the drop's
    // gridToBlock(gridAnchor) round-trips to the same absolute time.
    const { day, start_min, dur_min } = blockToGrid(b.start_at, b.end_at, gridAnchor);
    const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
    const offsetY = e.clientY - rect.top;
    const offsetFromBottom = rect.bottom - e.clientY;
    let mode: DragState['mode'] = 'move';
    if (offsetFromBottom <= RESIZE_EDGE_PX) mode = 'resize-bottom';
    else if (offsetY <= RESIZE_EDGE_PX) mode = 'resize-top';

    if (e.pointerType === 'touch') {
      // On touch the body only ever moves: a 6px edge is too thin to hit
      // on purpose, so resizing goes through the handles the selected
      // block shows (see onHandlePointerDown).
      mode = 'move';
      // Pre-lock: tap → activate / open. Long-press → drag. We arm a
      // timer and show the "pressing" visual immediately so the gesture
      // feels acknowledged. Movement before the timer fires (or pointer
      // release) cancels both. Resize edges go through the same path.
      cancelBlockHold();
      const wasActive = lastBlockId === b.id;
      blockHoldRef.current = {
        blockId: b.id, taskId, mode,
        startX: e.clientX, startY: e.clientY,
        day, start_min, dur_min,
        pointerId: e.pointerId,
        wasActive,
        timer: null, cleanup: null,
      };
      const onPreMove = (ev: PointerEvent) => {
        const h = blockHoldRef.current;
        if (!h || ev.pointerId !== h.pointerId) return;
        if (Math.abs(ev.clientX - h.startX) > BLOCK_SCROLL_CANCEL_PX
          || Math.abs(ev.clientY - h.startY) > BLOCK_SCROLL_CANCEL_PX) {
          cancelBlockHold();
        }
      };
      // Tap (pointerup before the long-press timer fires + no movement
      // cancel): if the block was already active, open the task. If
      // it wasn't, activate it now and stamp the touch-activation
      // grace window so the click that may follow doesn't fire an
      // action button on the same gesture. Activation is deferred to
      // here so a swipe-to-scroll (cancelled in onPreMove) leaves the
      // block untouched.
      const onPreCancel = (ev: PointerEvent) => {
        // The browser took the gesture (scroll, palm rejection): not a tap.
        if (ev.pointerId === blockHoldRef.current?.pointerId) cancelBlockHold();
      };
      const onPreUp = () => {
        const h = blockHoldRef.current;
        if (!h) return;
        const taskId = h.taskId;
        const tapWasActive = h.wasActive;
        const blockId = h.blockId;
        cancelBlockHold();
        if (tapWasActive) {
          openTask(taskId);
        } else {
          recentTouchActivationRef.current = { blockId, at: Date.now() };
          setLastBlockId(blockId);
        }
      };
      window.addEventListener('pointermove', onPreMove);
      window.addEventListener('pointerup', onPreUp);
      window.addEventListener('pointercancel', onPreCancel);
      blockHoldRef.current.cleanup = () => {
        window.removeEventListener('pointermove', onPreMove);
        window.removeEventListener('pointerup', onPreUp);
        window.removeEventListener('pointercancel', onPreCancel);
      };
      blockHoldRef.current.timer = window.setTimeout(() => {
        const h = blockHoldRef.current;
        if (!h) return;
        h.cleanup?.();
        blockHoldRef.current = null;
        // Visual + drag both fire AT lock time — no pre-lock flash. The
        // pressing visual rides the drag until pointerup clears it in
        // the global onUp handler.
        setPressingBlockId(h.blockId);
        // Long-press intentionally does NOT activate the block — it's a
        // *drag* gesture, distinct from the tap-to-activate path. The
        // pressing visual carries the gesture; data-active stays untouched
        // so the action buttons don't reveal mid-drag.
        navigator.vibrate?.(8);
        // Freeze browser-native scroll for the rest of the gesture so
        // the drag isn't pulled into a scroll. Cleared in onUp below.
        freezeBlockDrag();
        setDrag({
          blockId: h.blockId, mode: h.mode,
          startX: h.startX, startY: h.startY,
          origStartMin: h.start_min, origDurMin: h.dur_min, origDay: h.day,
          curStartMin: h.start_min, curDurMin: h.dur_min, curDay: h.day,
          moved: false,
          pointerId: h.pointerId,
          taskId: h.taskId,
          pointerType: 'touch',
          wasActive,
        });
      }, BLOCK_HOLD_MS);
      return;
    }

    // Pencil drags move the block at once, without the finger's long-press;
    // the browser would otherwise scroll with it. Where the resize handles
    // show, the body only moves, same as with a finger.
    const isPen = e.pointerType === 'pen';
    if (isPen) freezeBlockDrag();
    if (isPen && isTouch) mode = 'move';
    e.preventDefault();
    setDrag({
      blockId: b.id, mode,
      startX: e.clientX, startY: e.clientY,
      origStartMin: start_min, origDurMin: dur_min, origDay: day,
      curStartMin: start_min, curDurMin: dur_min, curDay: day,
      moved: false,
      pointerId: e.pointerId,
      taskId,
      pointerType: e.pointerType,
      wasActive: lastBlockId === b.id,
      tapSelects: isPen && isTouch && lastBlockId !== b.id,
    });
  };

  // Touch resize handles on the selected block. No long-press: the
  // handle is an explicit "resize" target, so the gesture locks at once
  // and the calendar doesn't scroll under it.
  const onHandlePointerDown = (
    e: React.PointerEvent, b: TimeBlock, taskId: UUID,
    mode: 'resize-top' | 'resize-bottom',
  ) => {
    if (e.button !== 0) return;
    e.stopPropagation();
    e.preventDefault();
    cancelBlockHold();
    setMenuBlockId(null);
    const { day, start_min, dur_min } = blockToGrid(b.start_at, b.end_at, gridAnchor);
    freezeBlockDrag();
    navigator.vibrate?.(8);
    setDrag({
      blockId: b.id, mode,
      startX: e.clientX, startY: e.clientY,
      origStartMin: start_min, origDurMin: dur_min, origDay: day,
      curStartMin: start_min, curDurMin: dur_min, curDay: day,
      moved: false,
      pointerId: e.pointerId,
      taskId,
      pointerType: e.pointerType,
      wasActive: true,
      fromHandle: true,
    });
  };

  // Document-level pointer listeners while a drag is active. Using window
  // events avoids losing the drag if the block element re-renders into a
  // different day column (which unmounts the source and would lose pointer
  // capture).
  useEffect(() => {
    if (!drag) return;
    const snap = (m: number) => Math.round(m / SNAP_MIN) * SNAP_MIN;

    const onMove = (e: PointerEvent) => {
      const d = dragRef.current;
      if (!d || e.pointerId !== d.pointerId) return;
      const dy = e.clientY - d.startY;
      const dx = e.clientX - d.startX;
      const slop = d.pointerType === 'pen' ? PEN_TAP_SLOP_PX : CLICK_THRESHOLD_PX;
      const moved = d.moved || Math.hypot(dx, dy) >= slop;
      const dMin = Math.round((dy / HOUR_H) * 60);

      let curStartMin = d.origStartMin;
      let curDurMin = d.origDurMin;
      let curDay = d.origDay;

      if (d.mode === 'move') {
        curStartMin = Math.max(0, Math.min(24 * 60 - d.origDurMin, snap(d.origStartMin + dMin)));
        const geom = colGeometry();
        if (geom && geom.width > 0) {
          const dayShift = Math.round((e.clientX - d.startX) / geom.width);
          curDay = Math.max(0, Math.min(dayCount - 1, d.origDay + dayShift));
        }
      } else if (d.mode === 'resize-bottom') {
        curDurMin = Math.max(SNAP_MIN, Math.min(24 * 60 - d.origStartMin, snap(d.origDurMin + dMin)));
      } else {
        const end = d.origStartMin + d.origDurMin;
        const clamped = Math.max(0, Math.min(end - SNAP_MIN, snap(d.origStartMin + dMin)));
        curStartMin = clamped;
        curDurMin = end - clamped;
      }

      if (
        curStartMin !== d.curStartMin || curDurMin !== d.curDurMin ||
        curDay !== d.curDay || moved !== d.moved
      ) {
        setDrag({ ...d, curStartMin, curDurMin, curDay, moved });
      }
    };

    const onUp = (e: PointerEvent) => {
      const d = dragRef.current;
      if (!d || e.pointerId !== d.pointerId) return;
      if (e.type === 'pointercancel' && !d.moved) {
        // Interrupted before it went anywhere: not a tap. A drag that did
        // move is kept below — iPad Safari can end a real drag with a
        // cancel, and dropping it would snap the block back.
      } else if (d.fromHandle) {
        // Resize from a handle: commit if anything changed, and leave
        // the block selected so another tweak is one touch away.
        if (d.moved && (d.curStartMin !== d.origStartMin || d.curDurMin !== d.origDurMin)) {
          const { start_at, end_at } = gridToBlock(d.curDay, d.curStartMin, d.curDurMin, gridAnchor);
          updateBlock(d.blockId, { start_at, end_at });
        }
      } else if (d.moved) {
        if (
          d.curStartMin !== d.origStartMin ||
          d.curDurMin !== d.origDurMin ||
          d.curDay !== d.origDay
        ) {
          const { start_at, end_at } = gridToBlock(d.curDay, d.curStartMin, d.curDurMin, gridAnchor);
          updateBlock(d.blockId, { start_at, end_at });
        }
        // With a mouse, clear the active highlight so the buttons don't
        // linger over the block just moved. On touch, a selection
        // survives the move (handles and action bar stay, following the
        // moved block); with nothing selected, a move selects nothing.
        setLastBlockId((cur) => (isTouch && cur ? d.blockId : null));
      } else if (d.tapSelects) {
        setLastBlockId(d.blockId);
      } else if (d.pointerType === 'touch' && !d.wasActive) {
        // First tap on a touch device: just activate (the action
        // buttons reveal via [data-active="true"]). Second tap, when
        // the block is already active, opens the task.
      } else {
        openTask(d.taskId);
      }
      setDrag(null);
      // Drag is over either way — release the scroll freeze so the
      // calendar pans normally on the next gesture.
      unfreezeBlockDrag();
      // The pressing visual rode through the locked drag (set 100 ms
      // after pointerdown, deliberately not cleared when the lock fired)
      // so the block stayed visibly "in-hand" the whole way. Clear it
      // here on release.
      setPressingBlockId(null);
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onUp);
    return () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onUp);
    };
  }, [drag?.blockId, drag?.pointerId, openTask, updateBlock, isTouch]);

  // Window-level move/up for the drag-to-create flow. Mirrors the existing
  // block-drag effect: events go through window so a re-render of the source
  // day column doesn't lose pointer capture.
  useEffect(() => {
    if (!createDrag) return;
    const snap = (m: number) => Math.round(m / SNAP_MIN) * SNAP_MIN;

    const onMove = (e: PointerEvent) => {
      const d = createDragRef.current;
      if (!d || e.pointerId !== d.pointerId) return;
      const y = Math.max(0, Math.min(d.rectHeight, e.clientY - d.rectTop));
      const curMin = Math.max(0, Math.min(24 * 60, snap((y / HOUR_H) * 60)));
      if (curMin !== d.curMin) setCreateDrag({ ...d, curMin });
    };

    const onUp = (e: PointerEvent) => {
      const d = createDragRef.current;
      if (!d || e.pointerId !== d.pointerId) return;
      setCreateDrag(null);
      unfreezeBlockDrag();
      // Interrupted by the system, not released: don't open a draft.
      if (e.type === 'pointercancel') return;
      // No movement → bare click → do nothing.
      if (d.curMin === d.anchorMin) return;
      const startMin = Math.min(d.anchorMin, d.curMin);
      const endMin = Math.max(d.anchorMin, d.curMin);
      const durMin = Math.max(SNAP_MIN, endMin - startMin);
      const userId = activePersonId ?? meId;
      if (!userId) return;
      const { start_at, end_at } = gridToBlock(d.day, startMin, durMin, gridAnchor);
      // Open the draft modal seeded with the dragged time range.
      // Submit creates the task + block; cancel discards both.
      openCreate({ block: { start_at, end_at, user_id: userId } });
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onUp);
    return () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onUp);
    };
  }, [createDrag?.pointerId, activePersonId, meId, gridAnchor, openCreate]);

  const onDayColPointerDown = (e: React.PointerEvent, day: number) => {
    if (e.button !== 0) return;
    // Touch is disabled — see onBlockPointerDown. Without the guard, a
    // page scroll on the day column starts a phantom block draft.
    if (e.pointerType === 'touch') return;
    // Only initiate drag-to-create when the press is on the day column
    // background — clicking on an existing block or gcal event must not
    // start a new draft.
    const t = e.target as HTMLElement;
    if (t.closest('.tblock') || t.closest('.gcal-evt')) return;
    const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
    const y = e.clientY - rect.top;
    const snap = (m: number) => Math.round(m / SNAP_MIN) * SNAP_MIN;
    const min = Math.max(0, Math.min(24 * 60, snap((y / HOUR_H) * 60)));
    e.preventDefault();
    // Pencil draws the time range; fingers scroll. Without the freeze the
    // browser may turn the stroke into a scroll halfway through.
    if (e.pointerType === 'pen') freezeBlockDrag();
    setCreateDrag({
      day,
      anchorMin: min,
      curMin: min,
      pointerId: e.pointerId,
      rectTop: rect.top,
      rectHeight: rect.height,
    });
  };

  const myBlocks = useMemo(
    () => blocks.filter((b) => b.user_id === activePersonId),
    [blocks, activePersonId],
  );
  const visibleBlocks = useMemo(() => {
    return myBlocks.filter((b) => {
      const t = tasks.find((x) => x.id === b.task_id);
      if (!t) return false;
      if (projectScopeId && t.project_id !== projectScopeId) return false;
      if (loggedOnly && !b.jira_worklog_id) return false;
      return true;
    });
  }, [myBlocks, tasks, projectScopeId, loggedOnly]);
  const placed = useMemo(
    () => placeBlocks(visibleBlocks, tasks, projects, gridAnchor),
    [visibleBlocks, tasks, projects, gridAnchor],
  );

  // Totals reflect what the user actually sees: blocks that pass the
  // project filter AND fall inside the currently visible day range
  // (3-day mobile window or 7-day desktop week). Hiding a project or
  // paging away from a week shrinks the numbers accordingly.
  const inVisibleRange = (b: TimeBlock) => {
    const { day } = blockToGrid(b.start_at, b.end_at, gridAnchor);
    return day >= 0 && day < dayCount;
  };
  const totalsBlocks = useMemo(
    () => visibleBlocks.filter(inVisibleRange),
    [visibleBlocks, gridAnchor, dayCount],
  );
  const totalMin = totalsBlocks.reduce((s, b) => s + dur(b), 0);
  const completedMin = totalsBlocks.filter((b) => b.state === 'completed').reduce((s, b) => s + dur(b), 0);
  const plannedMin = totalsBlocks.filter((b) => b.state === 'planned').reduce((s, b) => s + dur(b), 0);
  // Per-day total for the day header (all visible blocks on that column).
  const dayTotals = useMemo(() => {
    const out = new Array<number>(dayCount).fill(0);
    for (const b of totalsBlocks) {
      const { day } = blockToGrid(b.start_at, b.end_at, gridAnchor);
      if (day >= 0 && day < dayCount) out[day] += dur(b);
    }
    return out;
  }, [totalsBlocks, gridAnchor, dayCount]);

  const myGcal = gcal.filter((g) => g.user_id === activePersonId);

  // One toggle for every "not this workspace" source. Three separate
  // Show/Hide buttons split what is really a single question — am I
  // looking at just this workspace, or at everything? — across a
  // vocabulary ("linked", "personal", "work") that collided with the
  // account badges and couldn't name a third workspace anyway. The flags
  // stay separate underneath because each gates its own loader; only the
  // control merges.
  const sourceFlags = [
    acceptedLink ? showLinked : null,
    hasOtherWorkspaces ? (inTeamWorkspace ? showPersonal : showWork) : null,
  ].filter((v): v is boolean => v !== null);
  // Every applicable source, not any: a half-on state left over from the
  // old per-source buttons then reads as off, so the first press turns
  // everything on instead of switching everything off. Every overlay below
  // is gated on this same value rather than on its own flag, so what the
  // segmented control claims and what the grid renders can never disagree
  // — a half-on mix (e.g. showLinked survived a workspace switch that
  // cleared showPersonal) renders nothing, matching the lit "this one"
  // segment, instead of quietly leaking the other source's blocks in.
  const allSourcesOn = sourceFlags.length > 0 && sourceFlags.every(Boolean);

  // Partner overlay only shows on my own calendar tab — switching to a
  // teammate's view drops it. Joined to linkedTasks so we can render the
  // title + project color without polluting global `tasks`.
  const overlayActive = allSourcesOn && showLinked && acceptedLink && activePersonId === meId;
  const linkedTaskById = useMemo(
    () => new Map(linkedTasks.map((t) => [t.id, t])),
    [linkedTasks],
  );
  const visibleLinkedBlocks = overlayActive ? linkedBlocks : [];
  const visibleLinkedGcal = overlayActive ? linkedGcal : [];

  // Personal-workspace overlay — same posture as linked: only on my own
  // tab, only in a team workspace, only when the user opted in.
  const personalOverlayActive = allSourcesOn && showPersonal && inTeamWorkspace && activePersonId === meId;
  const personalTaskById = useMemo(
    () => new Map(personalTasks.map((t) => [t.id, t])),
    [personalTasks],
  );
  const visiblePersonalBlocks = personalOverlayActive ? personalBlocks : [];

  // Work-workspace overlay — inverse of personal: only on my own tab,
  // only when the active workspace IS personal, only when opted in.
  const workOverlayActive = allSourcesOn && showWork && !inTeamWorkspace && activePersonId === meId;
  const workTaskById = useMemo(
    () => new Map(workTasks.map((t) => [t.id, t])),
    [workTasks],
  );
  const visibleWorkBlocks = workOverlayActive ? workBlocks : [];

  const setAllSources = (next: boolean) => {
    if (acceptedLink) setShowLinked(next);
    if (hasOtherWorkspaces) {
      if (inTeamWorkspace) setShowPersonal(next);
      else setShowWork(next);
    }
  };
  // Names only the sources that actually exist, so the tooltip never
  // promises a linked calendar to someone who hasn't linked one.
  const otherSourceNames = [
    acceptedLink ? 'the linked account' : null,
    hasOtherWorkspaces ? 'my other workspaces' : null,
  ].filter(Boolean).join(' and ');

  const tickBlock = (b: TimeBlock) => {
    updateBlock(b.id, { state: b.state === 'completed' ? 'planned' : 'completed' });
  };

  const snap = (m: number) => Math.round(m / SNAP_MIN) * SNAP_MIN;
  const dayDropStartMin = (e: React.DragEvent) => {
    const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
    const y = e.clientY - rect.top;
    return Math.max(0, Math.min(24 * 60 - SNAP_MIN, snap((y / HOUR_H) * 60)));
  };
  // Default to 1h regardless of time-left. The previous "use what's left,
  // clamped to [SNAP_MIN, 120]" behavior produced ugly thin slivers for
  // tasks already overtime (left ≤ 0 → SNAP_MIN). 1h is the right unit-of-
  // intent for "I'm dropping a task on the calendar"; resize handles cover
  // the cases where the user wants something different.
  const taskDurFor = (_taskId: UUID | null): number => 60;
  const onDayDragOver = (e: React.DragEvent, day: number) => {
    if (!e.dataTransfer.types.includes('application/x-fira-task')) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'copy';
    const dur = taskDurFor(draggedTaskId);
    const start_min = dayDropStartMin(e);
    setDropPreview({ day, start_min, dur_min: Math.min(dur, 24 * 60 - start_min) });
  };
  const onDayDrop = (e: React.DragEvent, day: number) => {
    if (!e.dataTransfer.types.includes('application/x-fira-task')) return;
    e.preventDefault();
    const taskId = e.dataTransfer.getData('application/x-fira-task') || draggedTaskId;
    setDropPreview(null);
    setDraggedTaskId(null);
    if (!taskId) return;
    const t = tasks.find((x) => x.id === taskId);
    if (!t) return;
    // Block belongs to whoever's calendar it lands on, not the task assignee.
    // Multiple people can plan time on the same task; the assignee field
    // indicates ownership of the work item, not whose calendar holds the
    // scheduled time. Falls back to me only if no person is active.
    const userId = activePersonId ?? meId;
    if (!userId) return;
    const dur = taskDurFor(taskId);
    const start_min = dayDropStartMin(e);
    const dur_min = Math.min(dur, 24 * 60 - start_min);
    const { start_at, end_at } = gridToBlock(day, start_min, dur_min, gridAnchor);
    upsertBlock({
      id: crypto.randomUUID(),
      task_id: t.id,
      user_id: userId,
      start_at,
      end_at,
      state: 'planned',
      jira_worklog_id: null,
      jira_sync_error: null,
    });
  };

  // Touch-only path for rail-task → calendar scheduling. HTML5 drag-and-
  // drop doesn't fire from touch, so the rail uses pointer events on
  // touch and routes back here for hit-testing + commit. Phase 'move'
  // updates the preview band, 'end' commits, 'cancel' clears the
  // preview without writing.
  const onTouchSchedule = (
    taskId: UUID,
    clientX: number,
    clientY: number,
    phase: 'move' | 'end' | 'cancel',
  ) => {
    if (phase === 'cancel') { setDropPreview(null); return; }
    const el = document.elementFromPoint(clientX, clientY) as HTMLElement | null;
    const dayEl = el?.closest('[data-day-idx]') as HTMLElement | null;
    if (!dayEl) { setDropPreview(null); return; }
    const day = Number(dayEl.dataset.dayIdx);
    const rect = dayEl.getBoundingClientRect();
    const y = clientY - rect.top;
    const start_min = Math.max(0, Math.min(24 * 60 - SNAP_MIN, snap((y / HOUR_H) * 60)));
    const dur = taskDurFor(taskId);
    const dur_min = Math.min(dur, 24 * 60 - start_min);
    if (phase === 'move') { setDropPreview({ day, start_min, dur_min }); return; }
    setDropPreview(null);
    const t = tasks.find((x) => x.id === taskId);
    if (!t) return;
    const userId = activePersonId ?? meId;
    if (!userId) return;
    const { start_at, end_at } = gridToBlock(day, start_min, dur_min, gridAnchor);
    upsertBlock({
      id: crypto.randomUUID(),
      task_id: t.id,
      user_id: userId,
      start_at, end_at,
      state: 'planned',
      jira_worklog_id: null,
      jira_sync_error: null,
    });
  };

  // The toolbar has two homes: its own row on roomy screens, and the top
  // bar on short / narrow ones (see TopBar), where only the day stepper
  // stays visible and the filters fold into an options menu.
  const navItems = (
    <>
    <div className="week-nav">
      <button className="week-nav-btn" onClick={stepBack}
              title={isMobile ? 'Previous day' : 'Previous week'}>‹</button>
      <button className="week-nav-btn week-nav-today"
              onClick={stepToday}
              data-active={isCurrentRange}
              title={isMobile ? 'Jump to today' : 'Jump to current week'}>Today</button>
      <button className="week-nav-btn" onClick={stepForward}
              title={isMobile ? 'Next day' : 'Next week'}>›</button>
    </div>
    </>
  );
  const filterItems = (
    <>
    <UserPicker
      users={users}
      meId={meId}
      activeId={activePersonId}
      onSelect={(id) => { if (id) setActivePerson(id); }}
      ariaLabel="Viewing calendar of"
    />
    {/* Segmented, not a flipping verb: both destinations stay on
      * screen and the lit segment says which one you're in. Keeps
      * the active workspace's name visible either way, and the
      * label stops changing width as you toggle. */}
    {activePersonId === meId && sourceFlags.length > 0 && (
      <div className="seg cal-seg" role="group" aria-label="Calendar sources">
        <button
          data-active={!allSourcesOn || undefined}
          onClick={() => setAllSources(false)}
          title={`Show only ${activeWorkspaceTitle ?? 'this workspace'}`}
        >
          <span className="cal-seg-name">{activeWorkspaceTitle ?? 'This one'}</span>
        </button>
        <button
          data-active={allSourcesOn || undefined}
          onClick={() => setAllSources(true)}
          title={`Show ${otherSourceNames} alongside ${activeWorkspaceTitle ?? 'this workspace'} (read-only)`}
        >
          Everywhere
        </button>
      </div>
    )}
    {/* One label in both states — the pill's lit styling carries
      * on/off. The old "Hide logged only" read as "hide only the
      * logged ones", i.e. the opposite of what it did. */}
    {jiraConnected && (
      <button
        className="link-toggle"
        aria-pressed={showLoggedOnly}
        data-active={showLoggedOnly || undefined}
        onClick={() => setShowLoggedOnly(!showLoggedOnly)}
        title={showLoggedOnly
          ? 'Showing only blocks logged to Jira — click to show every block'
          : 'Show only blocks already logged to Jira'}
      >
        {showLoggedOnly && <Check size={14} strokeWidth={2} aria-hidden />}
        Logged only
      </button>
    )}
    </>
  );
  const toolbarItems = (
    <>
    <div className="week-nav">
      <button className="week-nav-btn" onClick={stepBack}
              title={isMobile ? 'Previous day' : 'Previous week'}>‹</button>
      <button className="week-nav-btn week-nav-today"
              onClick={stepToday}
              data-active={isCurrentRange}
              title={isMobile ? 'Jump to today' : 'Jump to current week'}>Today</button>
      <button className="week-nav-btn" onClick={stepForward}
              title={isMobile ? 'Next day' : 'Next week'}>›</button>
    </div>
    <UserPicker
      users={users}
      meId={meId}
      activeId={activePersonId}
      onSelect={(id) => { if (id) setActivePerson(id); }}
      ariaLabel="Viewing calendar of"
    />
    {/* Segmented, not a flipping verb: both destinations stay on
      * screen and the lit segment says which one you're in. Keeps
      * the active workspace's name visible either way, and the
      * label stops changing width as you toggle. */}
    {activePersonId === meId && sourceFlags.length > 0 && (
      <div className="seg cal-seg" role="group" aria-label="Calendar sources">
        <button
          data-active={!allSourcesOn || undefined}
          onClick={() => setAllSources(false)}
          title={`Show only ${activeWorkspaceTitle ?? 'this workspace'}`}
        >
          <span className="cal-seg-name">{activeWorkspaceTitle ?? 'This one'}</span>
        </button>
        <button
          data-active={allSourcesOn || undefined}
          onClick={() => setAllSources(true)}
          title={`Show ${otherSourceNames} alongside ${activeWorkspaceTitle ?? 'this workspace'} (read-only)`}
        >
          Everywhere
        </button>
      </div>
    )}
    {/* One label in both states — the pill's lit styling carries
      * on/off. The old "Hide logged only" read as "hide only the
      * logged ones", i.e. the opposite of what it did. */}
    {jiraConnected && (
      <button
        className="link-toggle"
        aria-pressed={showLoggedOnly}
        data-active={showLoggedOnly || undefined}
        onClick={() => setShowLoggedOnly(!showLoggedOnly)}
        title={showLoggedOnly
          ? 'Showing only blocks logged to Jira — click to show every block'
          : 'Show only blocks already logged to Jira'}
      >
        {showLoggedOnly && <Check size={14} strokeWidth={2} aria-hidden />}
        Logged only
      </button>
    )}
    {/* Desktop: inline at the right end of the toolbar, sharing
     * the line with Today / user picker / link toggles. CSS
     * hides this copy on phone widths in favor of the strip
     * below. */}
    <div className="totals cal-totals-inline">
      <span className="totals-done"><span className="totals-label">Done</span><strong>{fmtMin(completedMin)}</strong></span>
      <span className="totals-planned"><span className="totals-label">Planned</span><strong>{fmtMin(plannedMin)}</strong></span>
      <span className="totals-total"><span className="totals-label">Total</span><strong>{fmtMin(totalMin)}</strong></span>
    </div>
    </>
  );
  // Any filter off its default? Shown as a dot on the options button so
  // a folded-away filter never silently hides blocks.
  const filtersChanged = activePersonId !== meId || allSourcesOn || loggedOnly;

  // Full-size actions for the selected block on touch screens. They float
  // over the grid, so showing or hiding them never moves the layout.
  const touchActions = (sel: PlacedBlock, place: 'top' | 'bottom' | 'beside') => {
    const done = sel.block.state === 'completed';
    return (
      <div className="tb-touchbar" data-place={place} role="toolbar" aria-label="Block actions"
           style={{ ['--proj-color' as string]: sel.project.color }}
           onPointerDown={(e) => { e.stopPropagation(); touchbarArmedRef.current = true; }}
           onClickCapture={(e) => {
             const armed = touchbarArmedRef.current;
             touchbarArmedRef.current = false;
             // detail 0 = keyboard / assistive tech, no press to check.
             if (!armed && e.detail !== 0) e.stopPropagation();
           }}>
        {place !== 'beside' && <span className="tb-touchbar-title">{sel.task.title}</span>}
        <div className="tb-touchbar-actions">
          <button className="tb-touchbar-btn" data-checked={done || undefined}
                  onClick={() => tickBlock(sel.block)}>
            <Check strokeWidth={2.25} />{done ? 'Done' : 'Mark done'}
          </button>
          <button className="tb-touchbar-btn"
                  onClick={() => { const id = duplicateBlock(sel.block.id); if (id) setLastBlockId(id); }}>
            <Copy strokeWidth={1.75} />Duplicate
          </button>
          <button className="tb-touchbar-btn" data-danger
                  onClick={() => { deleteBlock(sel.block.id); setLastBlockId(null); }}>
            <Trash2 strokeWidth={1.75} />Delete
          </button>
          <button className="tb-touchbar-btn"
                  onClick={() => openTask(sel.task.id)}>
            <ExternalLink strokeWidth={1.75} />Open
          </button>
        </div>
      </div>
    );
  };

  return (
    <div className="calendar" data-rail-collapsed={isRailStacked && taskRailCollapsed || undefined}>
      <div className="cal-main">
        {inTopbar
          ? topbarSlot && createPortal(
              <div className="cal-toolbar cal-toolbar-in-topbar">
                {navItems}
                <CalOptionsMenu changed={filtersChanged}>
                  {/* Workspace picker lives here on phones (TopBar hides
                    * its copy) so the top row fits next to the sync pill.
                    * No week totals on phones — not worth the room. */}
                  <div className="cal-options-filters">
                    <span className="cal-options-label">Workspace</span>
                    <WorkspaceSwitcher />
                    <span className="cal-options-label">Showing</span>
                    {filterItems}
                  </div>
                </CalOptionsMenu>
              </div>,
              topbarSlot,
            )
          : <>
              <div className="cal-toolbar">{toolbarItems}</div>
              {/* Phone-only fallback row — toolbar runs out of horizontal
               * room, so the totals get their own band below it. */}
              <div className="totals cal-totals-strip">
                <span className="totals-done"><span className="totals-label">Done</span><strong>{fmtMin(completedMin)}</strong></span>
                <span className="totals-planned"><span className="totals-label">Planned</span><strong>{fmtMin(plannedMin)}</strong></span>
                <span className="totals-total"><span className="totals-label">Total</span><strong>{fmtMin(totalMin)}</strong></span>
              </div>
            </>}
        <div className="cal-grid-wrap" ref={gridRef} style={{ ['--hour-h' as string]: `${HOUR_H}px` }}
             data-dragging={drag?.moved ? 'true' : undefined}>
          <div className="cal-grid" ref={innerGridRef} style={{ height: `calc(${24 * HOUR_H}px + var(--dayhead-h))` }}>
            <div className="cal-headcorner" />
            {dayLabels.map((lbl, i) => (
              <div key={i} className="cal-dayhead"
                   data-today={i === todayCol}
                   data-day-idx={i}
                   data-weekend={lbl === 'Sat' || lbl === 'Sun'}>
                <span className="dow">{lbl}</span>
                <span className="dnum">{dayOfMonthFor(gridAnchor, i)}</span>
                {dayTotals[i] > 0 && <span className="dtotal">{fmtMin(dayTotals[i])}</span>}
              </div>
            ))}

            <div className="cal-gutter" style={{ gridColumn: 1, gridRow: 2, height: 24 * HOUR_H }}>
              {HOURS.map((h) => (
                <div key={h} className="cal-gutter-hour"
                     data-label={h === 0 ? '' : fmtClockShort(h * 60)} />
              ))}
            </div>

            {dayLabels.map((dayLbl, dayIdx) => {
              const dayPlaced = placed.filter((p) => {
                if (drag?.blockId === p.block.id) return drag.curDay === dayIdx;
                return p.day === dayIdx;
              });
              const dayGcal = myGcal.filter((g) => blockToGrid(g.start_at, g.end_at, gridAnchor).day === dayIdx);
              const dayLinkedBlocks = visibleLinkedBlocks
                .map((b) => {
                  const grid = blockToGrid(b.start_at, b.end_at, gridAnchor);
                  return grid.day === dayIdx ? { block: b, ...grid } : null;
                })
                .filter((x): x is NonNullable<typeof x> => x !== null);
              const dayLinkedGcal = visibleLinkedGcal.filter(
                (g) => blockToGrid(g.start_at, g.end_at, gridAnchor).day === dayIdx,
              );
              const dayPersonalBlocks = visiblePersonalBlocks
                .map((b) => {
                  const grid = blockToGrid(b.start_at, b.end_at, gridAnchor);
                  return grid.day === dayIdx ? { block: b, ...grid } : null;
                })
                .filter((x): x is NonNullable<typeof x> => x !== null);
              const dayWorkBlocks = visibleWorkBlocks
                .map((b) => {
                  const grid = blockToGrid(b.start_at, b.end_at, gridAnchor);
                  return grid.day === dayIdx ? { block: b, ...grid } : null;
                })
                .filter((x): x is NonNullable<typeof x> => x !== null);
              // Flat list of every overlay segment in this day: linked /
              // personal / work blocks plus my own gcal events. Each is
              // [start, end) in minutes from local midnight, paired with
              // the color we'll stripe onto an active block when they
              // collide. gcal has no project color, so we use the same
              // muted ink it already renders with. Used below by the
              // active-block render to surface "you're double-booked
              // here" without dimming the active block itself.
              const dayOverlays: Array<{ start: number; end: number; color: string }> = [
                ...dayLinkedBlocks.map(({ block: b, start_min, dur_min }) => {
                  const lt = linkedTaskById.get(b.task_id);
                  return { start: start_min, end: start_min + dur_min, color: lt?.project_color ?? 'var(--text-3)' };
                }),
                ...dayPersonalBlocks.map(({ block: b, start_min, dur_min }) => {
                  const pt = personalTaskById.get(b.task_id);
                  return { start: start_min, end: start_min + dur_min, color: pt?.project_color ?? 'var(--text-3)' };
                }),
                ...dayWorkBlocks.map(({ block: b, start_min, dur_min }) => {
                  const wt = workTaskById.get(b.task_id);
                  return { start: start_min, end: start_min + dur_min, color: wt?.project_color ?? 'var(--text-3)' };
                }),
                ...dayGcal.map((g) => {
                  const grid = blockToGrid(g.start_at, g.end_at, gridAnchor);
                  return { start: grid.start_min, end: grid.start_min + grid.dur_min, color: 'var(--text-3)' };
                }),
              ];
              const isToday = dayIdx === todayCol;
              const isWeekend = dayLbl === 'Sat' || dayLbl === 'Sun';
              const showPreview = dropPreview?.day === dayIdx;
              return (
                <div key={dayIdx} className="cal-daycol"
                     data-today={isToday} data-weekend={isWeekend}
                     data-day-idx={dayIdx}
                     data-drop-target={showPreview ? 'true' : undefined}
                     style={{ gridColumn: dayIdx + 2, gridRow: 2, height: 24 * HOUR_H, position: 'relative' }}
                     onPointerDown={(e) => onDayColPointerDown(e, dayIdx)}
                     onDragOver={(e) => onDayDragOver(e, dayIdx)}
                     onDragLeave={(e) => {
                       const next = e.relatedTarget as Node | null;
                       if (!next || !(e.currentTarget as Node).contains(next)) setDropPreview(null);
                     }}
                     onDrop={(e) => onDayDrop(e, dayIdx)}>
                  {HOURS.flatMap((h) => [
                    <div key={`hl-${h}`} className="cal-hourline" style={{ top: h * HOUR_H }} />,
                    <div key={`hh-${h}`} className="cal-halfhourline" style={{ top: h * HOUR_H + HOUR_H / 2 }} />,
                  ])}
                  {showPreview && dropPreview && (
                    <div className="tblock-preview" style={{
                      top: (dropPreview.start_min / 60) * HOUR_H,
                      height: (dropPreview.dur_min / 60) * HOUR_H - 2,
                    }} />
                  )}
                  {createDrag && createDrag.day === dayIdx && createDrag.curMin !== createDrag.anchorMin && (
                    <div className="tblock-preview" style={{
                      top: (Math.min(createDrag.anchorMin, createDrag.curMin) / 60) * HOUR_H,
                      height: (Math.abs(createDrag.curMin - createDrag.anchorMin) / 60) * HOUR_H - 2,
                    }} />
                  )}
                  {dayGcal.map((g) => {
                    const { start_min, dur_min } = blockToGrid(g.start_at, g.end_at, gridAnchor);
                    return (
                      <div key={g.id} className="gcal-evt" style={{
                        top: (start_min / 60) * HOUR_H,
                        height: (dur_min / 60) * HOUR_H,
                      }}>
                        <span
                          className="gcal-evt-label"
                          onClick={(e) => {
                            e.stopPropagation();
                            const r = (e.currentTarget as HTMLSpanElement).getBoundingClientRect();
                            setGcalPopover({
                              eventId: g.id,
                              rect: { left: r.left, top: r.top, right: r.right, bottom: r.bottom },
                            });
                          }}
                          onPointerDown={(e) => e.stopPropagation()}
                        >
                          <CalendarDays size={10} strokeWidth={1.75} className="gcal-glyph" aria-hidden />
                          {g.title}
                        </span>
                        {dur_min > 30 && <span className="gcal-evt-time">{fmtClockShort(start_min)} – {fmtClockShort(start_min + dur_min)}</span>}
                      </div>
                    );
                  })}
                  {dayLinkedGcal.map((g) => {
                    const { start_min, dur_min } = blockToGrid(g.start_at, g.end_at, gridAnchor);
                    return (
                      <div key={`l-g-${g.id}`} className="gcal-evt gcal-evt-linked" style={{
                        top: (start_min / 60) * HOUR_H,
                        height: (dur_min / 60) * HOUR_H,
                      }}>
                        <span className="gcal-evt-label-static">
                          <CalendarDays size={10} strokeWidth={1.75} className="gcal-glyph" aria-hidden />
                          {g.title}
                        </span>
                      </div>
                    );
                  })}
                  {dayLinkedBlocks.map(({ block: b, start_min, dur_min }) => {
                    const lt = linkedTaskById.get(b.task_id);
                    return (
                      <div key={`l-b-${b.id}`} className="tblock tblock-linked"
                           data-state={b.state}
                           data-task-done={lt?.status === 'done' ? 'true' : undefined}
                           data-short={dur_min <= 30 ? 'true' : undefined}
                           data-tall={dur_min >= 60 ? 'true' : undefined}
                           style={{
                             top: (start_min / 60) * HOUR_H,
                             height: (dur_min / 60) * HOUR_H - 2,
                             ['--title-lines' as string]: overlayTitleLines(dur_min),
                             ['--proj-color' as string]: lt?.project_color ?? 'var(--text-3)',
                           }}
                           title={`${lt?.title ?? 'Linked task'} · ${fmtClockShort(start_min)} – ${fmtClockShort(start_min + dur_min)} (linked, read-only)`}>
                        <div className="tb-title">
                          <Link2 size={10} strokeWidth={2} className="tb-src-icon" aria-label="Linked partner" />
                          <span className="tb-title-text">{lt?.title ?? 'Linked task'}</span>
                        </div>
                      </div>
                    );
                  })}
                  {dayPersonalBlocks.map(({ block: b, start_min, dur_min }) => {
                    const pt = personalTaskById.get(b.task_id);
                    return (
                      <div key={`p-b-${b.id}`} className="tblock tblock-personal"
                           data-state={b.state}
                           data-task-done={pt?.status === 'done' ? 'true' : undefined}
                           data-short={dur_min <= 30 ? 'true' : undefined}
                           data-tall={dur_min >= 60 ? 'true' : undefined}
                           style={{
                             top: (start_min / 60) * HOUR_H,
                             height: (dur_min / 60) * HOUR_H - 2,
                             ['--title-lines' as string]: overlayTitleLines(dur_min),
                             ['--proj-color' as string]: pt?.project_color ?? 'var(--text-3)',
                           }}
                           title={`${pt?.title ?? 'Personal task'} · ${fmtClockShort(start_min)} – ${fmtClockShort(start_min + dur_min)} (personal, read-only)`}>
                        <div className="tb-title">
                          <User size={10} strokeWidth={2} className="tb-src-icon" aria-label="Personal workspace" />
                          <span className="tb-title-text">{pt?.title ?? 'Personal task'}</span>
                        </div>
                      </div>
                    );
                  })}
                  {dayWorkBlocks.map(({ block: b, start_min, dur_min }) => {
                    const wt = workTaskById.get(b.task_id);
                    return (
                      <div key={`w-b-${b.id}`} className="tblock tblock-work"
                           data-state={b.state}
                           data-task-done={wt?.status === 'done' ? 'true' : undefined}
                           data-short={dur_min <= 30 ? 'true' : undefined}
                           data-tall={dur_min >= 60 ? 'true' : undefined}
                           style={{
                             top: (start_min / 60) * HOUR_H,
                             height: (dur_min / 60) * HOUR_H - 2,
                             ['--title-lines' as string]: overlayTitleLines(dur_min),
                             ['--proj-color' as string]: wt?.project_color ?? 'var(--text-3)',
                           }}
                           title={`${wt?.title ?? 'Work task'} · ${fmtClockShort(start_min)} – ${fmtClockShort(start_min + dur_min)} (work, read-only)`}>
                        <div className="tb-title">
                          <Briefcase size={10} strokeWidth={2} className="tb-src-icon" aria-label="Work workspace" />
                          <span className="tb-title-text">{wt?.title ?? 'Work task'}</span>
                        </div>
                      </div>
                    );
                  })}
                  {isToday && (
                    <div className="cal-nowline" style={{ top: (nowMin / 60) * HOUR_H }} />
                  )}
                  {dayPlaced.map(({ block: b, task: t, project: p, start_min, dur_min, lane, lanes }) => {
                    const isDragging = drag?.blockId === b.id;
                    const sMin = isDragging ? drag.curStartMin : start_min;
                    const dMin = isDragging ? drag.curDurMin : dur_min;
                    const fullWidth = isDragging && drag.moved;
                    // Compact mode: collapse the inline icon row to a single
                    // kebab and surface the icons in a popup above (or below)
                    // the block. Triggers on mobile (no hover, tiny targets),
                    // very short blocks (< 30 min — icons fight the drag
                    // surface) and narrow overlap clusters (3+ lanes — there
                    // isn't horizontal room for three buttons).
                    const isCompact = dMin <= 30 || lanes >= 2;
                    const menuOpen = menuBlockId === b.id;
                    // 1px in at the top, 3px short at the bottom: back-to-back
                    // blocks get a 2px gap instead of one wall of borders.
                    const blockTopPx = (sMin / 60) * HOUR_H + 1;
                    const blockHeightPx = (dMin / 60) * HOUR_H - 3;
                    // Tall blocks wrap the title to as many lines as the
                    // block has room for once the time row is placed:
                    // 2px border + 8px padding + 2px gap + ~14px meta row,
                    // 15px per title line (12px × 1.25). Never fewer than 2.
                    // The task id sits on the time row when it fits and wraps
                    // to its own ~16px row when it doesn't; reserve that row
                    // only in the wrapping case.
                    const showExtId = !!t.external_id && dMin >= 60;
                    // Text width inside the block: minus 2px border and 16px padding.
                    const blockInnerW = (fullWidth || lanes === 1 ? colWidth - 6 : colWidth / lanes - 4) - 2 - 16;
                    const extIdWraps = showExtId && colWidth > 0 && metaTextWidth(
                      `${fmtClockShort(sMin)} – ${fmtClockShort(sMin + dMin)}`, `· ${t.external_id}`,
                    ) > blockInnerW;
                    const titleLines = Math.max(2, Math.floor((blockHeightPx - 26 - (extIdWraps ? 16 : 0)) / 15));
                    // Overlap stripes: for each underlay segment that
                    // intersects this active block in time, render a
                    // thin colored strip on the right edge spanning
                    // exactly the overlap zone. Capped at 3 stripes so
                    // a block sitting on a stack of overlays doesn't
                    // grow a barcode — three is enough to say "lots
                    // going on here", and each stripe's color tells
                    // the user which calendar/project it belongs to.
                    const aStart = sMin;
                    const aEnd = sMin + dMin;
                    const overlaps = dayOverlays
                      .map((o) => {
                        const start = Math.max(o.start, aStart);
                        const end = Math.min(o.end, aEnd);
                        return end > start ? { start, end, color: o.color } : null;
                      })
                      .filter((x): x is NonNullable<typeof x> => x !== null)
                      .slice(0, 3);
                    const tickBtn = (
                      <button className="tb-action tb-tick"
                              data-checked={b.state === 'completed'}
                              onPointerDown={(e) => e.stopPropagation()}
                              onClick={(e) => {
                                e.stopPropagation();
                                if (consumeRecentTouchActivation(b.id)) return;
                                tickBlock(b);
                                setMenuBlockId(null);
                              }}
                              title={b.state === 'completed' ? 'Mark planned' : 'Mark complete'}>
                        <Check className="tb-icon" strokeWidth={2.25} />
                      </button>
                    );
                    const dupBtn = (
                      <button className="tb-action tb-dup"
                              onPointerDown={(e) => e.stopPropagation()}
                              onClick={(e) => {
                                e.stopPropagation();
                                if (consumeRecentTouchActivation(b.id)) return;
                                const newId = duplicateBlock(b.id);
                                if (newId) setLastBlockId(newId);
                                setMenuBlockId(null);
                              }}
                              title="Duplicate (Ctrl+D)">
                        <Copy className="tb-icon" strokeWidth={1.75} />
                      </button>
                    );
                    const closeBtn = (
                      <button className="tb-action tb-close"
                              onPointerDown={(e) => e.stopPropagation()}
                              onClick={(e) => {
                                e.stopPropagation();
                                if (consumeRecentTouchActivation(b.id)) return;
                                deleteBlock(b.id);
                                setMenuBlockId(null);
                              }}
                              title="Delete block">
                        <Trash2 className="tb-icon" strokeWidth={1.75} />
                      </button>
                    );
                    // Touch resize handles (CSS shows them only where
                    // there's no hover): a grip bar centred on the block's
                    // top edge and another on its bottom edge. Siblings of
                    // the block so its overflow:hidden doesn't clip them.
                    // Hidden while the block itself is being moved.
                    const showHandles = lastBlockId === b.id && !(isDragging && drag.mode === 'move');
                    const laneMid = fullWidth ? '50%' : `${((lane + 0.5) / lanes) * 100}%`;
                    return (
                      <Fragment key={b.id}>
                      {showHandles && (
                        <>
                          <div className="tb-handle" data-dir="up"
                               data-grabbed={isDragging && drag.fromHandle && drag.mode === 'resize-top' ? 'true' : undefined}
                               style={{ ...handleBox(blockTopPx - HANDLE_OUTSET_PX), left: laneMid, ['--proj-color' as string]: p.color }}
                               onPointerDown={(e) => onHandlePointerDown(e, b, t.id, 'resize-top')}
                               onContextMenu={(e) => e.preventDefault()}
                               aria-label="Drag to change start time">
                            <span className="tb-handle-grip" />
                          </div>
                          <div className="tb-handle" data-dir="down"
                               data-grabbed={isDragging && drag.fromHandle && drag.mode === 'resize-bottom' ? 'true' : undefined}
                               style={{ ...handleBox(blockTopPx + blockHeightPx + HANDLE_OUTSET_PX), left: laneMid, ['--proj-color' as string]: p.color }}
                               onPointerDown={(e) => onHandlePointerDown(e, b, t.id, 'resize-bottom')}
                               onContextMenu={(e) => e.preventDefault()}
                               aria-label="Drag to change end time">
                            <span className="tb-handle-grip" />
                          </div>
                        </>
                      )}
                      <div className="tblock"
                           data-state={b.state}
                           data-covers={overlaps.length > 0 ? 'true' : undefined}
                           data-task-done={t.status === 'done' ? 'true' : undefined}
                           data-task-recurring={t.section === 'recurring' ? 'true' : undefined}
                           data-dragging={isDragging && drag.moved ? 'true' : undefined}
                           data-short={dMin <= 30 ? 'true' : undefined}
                           data-tall={dMin >= 60 ? 'true' : undefined}
                           data-compact={isCompact ? 'true' : undefined}
                           data-active={lastBlockId === b.id ? 'true' : undefined}
                           data-pressing={pressingBlockId === b.id ? 'true' : undefined}
                           style={{
                             top: blockTopPx,
                             height: blockHeightPx,
                             ['--title-lines' as string]: titleLines,
                             ['--proj-color' as string]: p.color,
                             left: fullWidth ? '3px' : `calc(${(lane / lanes) * 100}% + ${lane === 0 ? 3 : 1}px)`,
                             width: fullWidth ? 'calc(100% - 6px)' : `calc(${100 / lanes}% - 4px)`,
                           }}
                           onPointerDown={(e) => {
                             // Mouse: activate immediately — there's no
                             // scroll-vs-press ambiguity. Touch (and pencil
                             // on a touch screen, on release) defers
                             // activation to the press-confirmation point
                             // (tap release or long-press lock, both inside
                             // onBlockPointerDown) so a swipe-to-scroll over
                             // the block doesn't leave it highlighted.
                             if (e.pointerType === 'mouse' || (e.pointerType === 'pen' && !isTouch)) {
                               setLastBlockId(b.id);
                             }
                             // Tapping a different block closes any open
                             // popup; the new block has its own kebab.
                             if (menuBlockId !== null && menuBlockId !== b.id) {
                               setMenuBlockId(null);
                             }
                             onBlockPointerDown(e, b, t.id);
                           }}
                           onContextMenu={(e) => e.preventDefault()}
                           // No native tooltip in general: the block already shows
                           // the title, and the browser's grey box read as a
                           // rendering glitch. Kept only for the done-but-planned
                           // warning, which isn't explained anywhere else.
                           title={t.status === 'done' && b.state === 'planned'
                             ? 'Task is marked done, but this block is still planned. Delete the block or reopen the task.'
                             : undefined}>
                        {overlaps.map((o, i) => (
                          <div key={`ov-${i}`} className="tb-overlap" style={{
                            top: `${((o.start - aStart) / dMin) * 100}%`,
                            height: `${((o.end - o.start) / dMin) * 100}%`,
                            right: `${i * 4}px`,
                            background: o.color,
                          }} />
                        ))}
                        <div className="tb-title">
                          {b.state === 'completed' && (
                            <Check size={10} strokeWidth={2.5} className="tb-done-icon"
                                   aria-label="Block done" />
                          )}
                          {t.section === 'recurring' && (
                            <Repeat size={10} strokeWidth={2} className="tb-recurring-icon"
                                    aria-label="Recurring" />
                          )}
                          <span className="tb-title-text">{t.title}</span>
                          {t.status === 'done' && b.state === 'planned' && (
                            <AlertTriangle size={11} strokeWidth={2} className="tb-warn-icon"
                                           aria-label="Task done, block still planned" />
                          )}
                        </div>
                        <div className="tb-meta">
                          {dMin <= 30
                            ? <span>{fmtClockShort(sMin)}</span>
                            : <>
                                <span className="tb-time">{fmtClockShort(sMin)} – {fmtClockShort(sMin + dMin)}</span>
                                {showExtId && <span className="tb-meta-id">{extIdWraps ? '' : '· '}{t.external_id}</span>}
                              </>}
                        </div>
                        {isCompact ? (
                          <div className="tb-actions tb-actions-compact">
                            <button className="tb-action tb-kebab"
                                    data-open={menuOpen ? 'true' : undefined}
                                    onPointerDown={(e) => e.stopPropagation()}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      if (consumeRecentTouchActivation(b.id)) return;
                                      setMenuBlockId(menuOpen ? null : b.id);
                                    }}
                                    title="Block actions">
                              <MoreVertical className="tb-icon" strokeWidth={1.75} />
                            </button>
                          </div>
                        ) : (
                          <div className="tb-actions">
                            {tickBtn}
                            {dupBtn}
                            {closeBtn}
                          </div>
                        )}
                        <div className="tb-resize tb-resize-top" />
                        <div className="tb-resize tb-resize-bottom" />
                      </div>
                      </Fragment>
                    );
                  })}
                  {isTouch && !isMobile && !drag?.moved && (() => {
                    // Tablets: actions pop up beside the selected block, so
                    // they never sit on its handles (top and bottom edge).
                    // The anchor spans the block; the popup is sticky in it
                    // and stays in view along a tall block.
                    const sel = dayPlaced.find((x) => x.block.id === lastBlockId);
                    if (!sel) return null;
                    const dayH = 24 * HOUR_H;
                    const blockTop = (sel.start_min / 60) * HOUR_H;
                    const blockH = (sel.dur_min / 60) * HOUR_H;
                    const height = Math.max(blockH, ACTIONS_POP_H);
                    const top = Math.max(0, Math.min(dayH - height, blockTop + (blockH - height) / 2));
                    const roomRight = colWidth * (dayCount - dayIdx - (sel.lane + 1) / sel.lanes);
                    const side = roomRight >= ACTIONS_POP_W + 2 * ACTIONS_POP_GAP
                      ? { left: `calc(${((sel.lane + 1) / sel.lanes) * 100}% + ${ACTIONS_POP_GAP}px)` }
                      : { right: `calc(${(1 - sel.lane / sel.lanes) * 100}% + ${ACTIONS_POP_GAP}px)` };
                    return (
                      <div className="tb-pop-anchor"
                           style={{
                             top, height, width: ACTIONS_POP_W, ...side,
                             ['--pop-h' as string]: `${ACTIONS_POP_H}px`,
                           }}>
                        {touchActions(sel, 'beside')}
                      </div>
                    );
                  })()}
                  {(() => {
                    // Popup lives outside .tblock so it isn't clipped by
                    // `overflow: hidden`. Rendered as a sibling in the day
                    // column for blocks that are open and compact. One at a
                    // time across the whole calendar — only the column that
                    // owns the open block emits a popup.
                    if (!menuBlockId) return null;
                    const hit = dayPlaced.find((d) => d.block.id === menuBlockId);
                    if (!hit) return null;
                    const isDragging = drag?.blockId === hit.block.id;
                    const sMin = isDragging ? drag.curStartMin : hit.start_min;
                    const dMin = isDragging ? drag.curDurMin : hit.dur_min;
                    const isCompact = dMin <= 30 || hit.lanes >= 2;
                    if (!isCompact) return null;
                    // 1px in at the top, 3px short at the bottom: back-to-back
                    // blocks get a 2px gap instead of one wall of borders.
                    const blockTopPx = (sMin / 60) * HOUR_H + 1;
                    const blockHeightPx = (dMin / 60) * HOUR_H - 3;
                    const popupGap = 4;
                    const popupHeightPx = 32;
                    const popupAbove = blockTopPx >= popupHeightPx + popupGap;
                    const top = popupAbove
                      ? blockTopPx - popupHeightPx - popupGap
                      : blockTopPx + blockHeightPx + popupGap;
                    const tickB = (
                      <button className="tb-action tb-tick"
                              data-checked={hit.block.state === 'completed'}
                              onPointerDown={(e) => e.stopPropagation()}
                              onClick={(e) => {
                                e.stopPropagation();
                                tickBlock(hit.block);
                                setMenuBlockId(null);
                              }}
                              title={hit.block.state === 'completed' ? 'Mark planned' : 'Mark complete'}>
                        <Check className="tb-icon" strokeWidth={2.25} />
                      </button>
                    );
                    const dupB = (
                      <button className="tb-action tb-dup"
                              onPointerDown={(e) => e.stopPropagation()}
                              onClick={(e) => {
                                e.stopPropagation();
                                const newId = duplicateBlock(hit.block.id);
                                if (newId) setLastBlockId(newId);
                                setMenuBlockId(null);
                              }}
                              title="Duplicate (Ctrl+D)">
                        <Copy className="tb-icon" strokeWidth={1.75} />
                      </button>
                    );
                    const closeB = (
                      <button className="tb-action tb-close"
                              onPointerDown={(e) => e.stopPropagation()}
                              onClick={(e) => {
                                e.stopPropagation();
                                deleteBlock(hit.block.id);
                                setMenuBlockId(null);
                              }}
                              title="Delete block">
                        <Trash2 className="tb-icon" strokeWidth={1.75} />
                      </button>
                    );
                    return (
                      <div className="tb-popup"
                           data-pos={popupAbove ? 'above' : 'below'}
                           style={{
                             top,
                             // Anchor the popup's right edge near the block's
                             // right edge so it sits directly above (or
                             // below) the kebab the user just tapped,
                             // instead of drifting to the lane's left.
                             right: `calc(${((hit.lanes - 1 - hit.lane) / hit.lanes) * 100}% + 5px)`,
                             ['--proj-color' as string]: hit.project.color,
                           }}
                           onPointerDown={(e) => e.stopPropagation()}
                           onClick={(e) => e.stopPropagation()}>
                        {tickB}
                        {dupB}
                        {closeB}
                      </div>
                    );
                  })()}
                </div>
              );
            })}
          </div>
        </div>
        {/* Phones: action bar floating over the grid, on the side away
          * from the selected block. Stays up during a drag. */}
        {isTouch && isMobile && (() => {
          const sel = lastBlockId ? placed.find((x) => x.block.id === lastBlockId) : null;
          return sel ? touchActions(sel, barSide) : null;
        })()}
      </div>
      <CalRail
        onDragTask={setDraggedTaskId}
        onTouchSchedule={onTouchSchedule}
        collapsed={isRailStacked && taskRailCollapsed}
        onToggleCollapsed={isRailStacked ? () => setTaskRailCollapsed((value) => !value) : undefined}
      />
      {gcalPopover && (() => {
        const evt = gcal.find((g) => g.id === gcalPopover.eventId);
        if (!evt) return null;
        return (
          <GcalEventPopover
            event={evt}
            anchorRect={gcalPopover.rect}
            onClose={() => setGcalPopover(null)}
          />
        );
      })()}
    </div>
  );
}

// Small popover anchored to a clicked .gcal-evt: shows title, time
// range, optional description, and a deep link out to Google Calendar.
// Read-only — Fira doesn't author back into Google.
function GcalEventPopover({
  event,
  anchorRect,
  onClose,
}: {
  event: GcalEvent;
  anchorRect: { left: number; top: number; right: number; bottom: number };
  onClose: () => void;
}) {
  const popRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const onDown = (e: MouseEvent | TouchEvent) => {
      const target = e.target as Node | null;
      if (popRef.current && target && !popRef.current.contains(target)) onClose();
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('touchstart', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('touchstart', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [onClose]);

  // Anchor below the event by default, flip above if it would overflow.
  const POPOVER_W = 280;
  const margin = 8;
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  let left = Math.min(Math.max(margin, anchorRect.left), vw - POPOVER_W - margin);
  let top = anchorRect.bottom + 6;
  // Flip up if there isn't room below.
  const estHeight = 200;
  if (top + estHeight > vh - margin) {
    const above = anchorRect.top - estHeight - 6;
    if (above >= margin) top = above;
  }

  const start = new Date(event.start_at);
  const end = new Date(event.end_at);
  const sameDay = start.toDateString() === end.toDateString();
  const fmtTime = (d: Date) =>
    d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  const fmtDate = (d: Date) =>
    d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' });
  const range = sameDay
    ? `${fmtDate(start)} · ${fmtTime(start)} – ${fmtTime(end)}`
    : `${fmtDate(start)} ${fmtTime(start)} – ${fmtDate(end)} ${fmtTime(end)}`;

  return createPortal(
    <div
      ref={popRef}
      className="gcal-popover"
      style={{ position: 'fixed', left, top, width: POPOVER_W, zIndex: 1300 }}
    >
      <div className="gcal-popover-head">
        <div className="gcal-popover-title">{event.title || '(no title)'}</div>
        <button
          className="icon-btn"
          onClick={onClose}
          title="Close (Esc)"
          aria-label="Close"
        >
          <X size={13} strokeWidth={1.75} />
        </button>
      </div>
      <div className="gcal-popover-time">{range}</div>
      {event.description && (
        <div className="gcal-popover-desc">{event.description}</div>
      )}
      {event.html_link && (
        <a
          className="gcal-popover-link"
          href={event.html_link}
          target="_blank"
          rel="noreferrer"
        >
          <ExternalLink size={11} strokeWidth={1.75} /> Open in Google Calendar
        </a>
      )}
    </div>,
    document.body,
  );
}

function dur(b: TimeBlock): number {
  return Math.round((Date.parse(b.end_at) - Date.parse(b.start_at)) / 60000);
}

// Person selector: one dropdown that shows whose calendar you're viewing.
// Same searchable list as before, but picking just switches the person —
// no row of stacked tabs to manage.
// Width of a tall block's meta row ("11:00 – 12:30" + gap + task id) in
// the block's 11px font, measured on a shared canvas. Cached per string:
// the inputs repeat across blocks and renders.
let metaCanvasCtx: CanvasRenderingContext2D | null = null;
const metaWidthCache = new Map<string, number>();
function metaTextWidth(time: string, extId: string): number {
  const key = `${time}|${extId}`;
  const hit = metaWidthCache.get(key);
  if (hit !== undefined) return hit;
  if (!metaCanvasCtx) {
    metaCanvasCtx = document.createElement('canvas').getContext('2d');
    if (!metaCanvasCtx) return 0;
    const family = getComputedStyle(document.documentElement).getPropertyValue('--font-sans').trim() || 'sans-serif';
    metaCanvasCtx.font = `11px ${family}`;
  }
  // 4px = .tb-meta gap between the time and the id.
  const w = metaCanvasCtx.measureText(time).width + 4 + metaCanvasCtx.measureText(extId).width;
  metaWidthCache.set(key, w);
  return w;
}

// Read-only overlay blocks are title-only (no time row), so the title can
// use the whole block: height minus 2px border + 8px padding, 15px per
// line (12px × 1.25). Never fewer than 2.
function overlayTitleLines(durMin: number): number {
  const heightPx = (durMin / 60) * HOUR_H - 2;
  return Math.max(2, Math.floor((heightPx - 10) / 15));
}

function CalRail({ onDragTask, onTouchSchedule, collapsed, onToggleCollapsed }: {
  collapsed: boolean;
  onToggleCollapsed?: () => void;
  onDragTask: (id: UUID | null) => void;
  onTouchSchedule: (taskId: UUID, clientX: number, clientY: number, phase: 'move' | 'end' | 'cancel') => void;
}) {
  const tasks = useFira((s) => s.tasks);
  const blocks = useFira((s) => s.blocks);
  const projects = useFira((s) => s.projects);
  const projectScopeId = useFira((s) => s.projectScopeId);
  const activePersonId = useFira((s) => s.activePersonId);
  const openTask = useFira((s) => s.openTask);
  const openCreate = useFira((s) => s.openCreate);

  // "My Now tasks only" (default) vs "All in project" — All adds other
  // people's tasks *and* your own Later/Recurring, so it's offered even
  // solo. Label names the action, not the current state.
  const [showAll, setShowAll] = useState(false);
  const [titleQuery, setTitleQuery] = useState('');
  const q = titleQuery.trim().toLowerCase();
  // Per-project rail-group collapse. Local-only because the calendar's
  // shared project scope (`projectScopeId`) hides BOTH the rail
  // tasks AND the calendar blocks — too coarse when you just want the
  // task list shorter without dimming the time blocks. Keys are
  // project ids; absence = expanded (default).
  const [collapsedRailGroups, setCollapsedRailGroups] = useState<Set<UUID>>(() => new Set());
  const toggleRailGroup = (id: UUID) => {
    setCollapsedRailGroups((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  // Long-press visual for rail tasks. Mirrors the time block's
  // `pressingBlockId` — set when the lock fires, cleared on touchend
  // / cancel. Drives `data-pressing="true"` on the rail-task.
  const [pressingRailTaskId, setPressingRailTaskId] = useState<UUID | null>(null);

  // Long-press → drag flow for the rail on touch. Mirrors the list
  // pattern: a 220ms hold locks the row; a fast move within the hold
  // window cancels and lets the rail pan as a normal scroll. Once
  // locked, a non-passive document touchmove preventDefaults the page
  // scroll (the only thing iOS Safari respects mid-gesture) and routes
  // the coordinates back to the calendar's onTouchSchedule. A click
  // suppression flag on the row swallows the synthetic onClick that
  // fires after a successful drag end so it doesn't open the modal.
  const HOLD_MS = 220;
  const SCROLL_CANCEL_PX = 8;
  const railTouchRef = useRef<{
    taskId: UUID;
    startX: number;
    startY: number;
    timer: number | null;
    locked: boolean;
    cleanup: (() => void) | null;
  } | null>(null);
  const suppressClickRef = useRef(false);
  // Reference to the scrollable rail body. The freeze flag is mutable so
  // we can flip it from inside the lock callback without re-installing
  // the listener. The listener itself is *always* present on the
  // rail-body (mounted once via the ref-callback below). That matters
  // because iOS commits to "this gesture is a scroll" the moment the
  // first touchmove fires; if our preventDefault listener isn't already
  // attached, a fast finger that moves before the long-press timer
  // fires will scroll the rail and ignore any later-attached listener.
  // Always-on + branch-on-flag avoids the race entirely.
  const railBodyRef = useRef<HTMLDivElement | null>(null);
  const railFrozenRef = useRef(false);
  const freezeRailScroll = () => { railFrozenRef.current = true; };
  const unfreezeRailScroll = () => { railFrozenRef.current = false; };
  const setRailBodyEl = (el: HTMLDivElement | null) => {
    const prev = railBodyRef.current;
    if (prev === el) return;
    if (prev) {
      const handler = (prev as HTMLDivElement & { __freezeHandler?: (ev: TouchEvent) => void }).__freezeHandler;
      if (handler) prev.removeEventListener('touchmove', handler);
    }
    railBodyRef.current = el;
    if (el) {
      const handler = (ev: TouchEvent) => {
        if (railFrozenRef.current) ev.preventDefault();
      };
      el.addEventListener('touchmove', handler, { passive: false });
      (el as HTMLDivElement & { __freezeHandler?: (ev: TouchEvent) => void }).__freezeHandler = handler;
    }
  };

  const lockRailDrag = () => {
    const ref = railTouchRef.current;
    if (!ref) return;
    ref.locked = true;
    ref.timer = null;
    navigator.vibrate?.(8);
    freezeRailScroll();
    setPressingRailTaskId(ref.taskId);
    onTouchSchedule(ref.taskId, ref.startX, ref.startY, 'move');
    const onMove = (ev: TouchEvent) => {
      const touch = ev.touches[0];
      if (!touch) return;
      ev.preventDefault();
      onTouchSchedule(ref.taskId, touch.clientX, touch.clientY, 'move');
    };
    const onEnd = (ev: TouchEvent) => {
      const r = railTouchRef.current;
      if (!r) return;
      const last = ev.changedTouches[0];
      const cx = last?.clientX ?? r.startX;
      const cy = last?.clientY ?? r.startY;
      r.cleanup?.();
      r.cleanup = null;
      onTouchSchedule(r.taskId, cx, cy, 'end');
      unfreezeRailScroll();
      setPressingRailTaskId(null);
      // Suppress the synthetic onClick that follows the drag end so the
      // user doesn't open the task modal they just scheduled.
      suppressClickRef.current = true;
      window.setTimeout(() => { suppressClickRef.current = false; }, 350);
      railTouchRef.current = null;
    };
    const onCancel = () => {
      const r = railTouchRef.current;
      if (!r) return;
      r.cleanup?.();
      r.cleanup = null;
      onTouchSchedule(r.taskId, r.startX, r.startY, 'cancel');
      unfreezeRailScroll();
      setPressingRailTaskId(null);
      railTouchRef.current = null;
    };
    document.addEventListener('touchmove', onMove, { passive: false });
    document.addEventListener('touchend', onEnd);
    document.addEventListener('touchcancel', onCancel);
    ref.cleanup = () => {
      document.removeEventListener('touchmove', onMove);
      document.removeEventListener('touchend', onEnd);
      document.removeEventListener('touchcancel', onCancel);
    };
  };

  const startRailLongPress = (taskId: UUID, clientX: number, clientY: number) => {
    railTouchRef.current = {
      taskId, startX: clientX, startY: clientY,
      timer: null, locked: false, cleanup: null,
    };
    railTouchRef.current.timer = window.setTimeout(lockRailDrag, HOLD_MS);
  };
  const moveRailLongPress = (clientX: number, clientY: number) => {
    const ref = railTouchRef.current;
    if (!ref || ref.locked) return;
    const dx = Math.abs(clientX - ref.startX);
    const dy = Math.abs(clientY - ref.startY);
    if (dx > SCROLL_CANCEL_PX || dy > SCROLL_CANCEL_PX) {
      if (ref.timer != null) window.clearTimeout(ref.timer);
      railTouchRef.current = null;
    }
  };
  const endRailLongPress = (cancelled: boolean) => {
    const ref = railTouchRef.current;
    if (!ref) return;
    if (ref.timer != null) window.clearTimeout(ref.timer);
    if (ref.locked) {
      // Document-level touchend already drove the commit/cancel; nothing
      // more to do here.
      return;
    }
    if (cancelled) onTouchSchedule(ref.taskId, ref.startX, ref.startY, 'cancel');
    railTouchRef.current = null;
  };

  // A project where the viewer's own membership is 'inactive' drops out of the list
  const railProjects = projects.filter((p) =>
    p.members.find((m) => m.user_id === activePersonId)?.role !== 'inactive',
  );

  const groups: Array<{ project: Project; tasks: Task[] }> = railProjects
    .filter((p) => !projectScopeId || p.id === projectScopeId)
    .map((p) => ({
      project: p,
      // Match the list order so the rail reads the same way: section
      // first (Now before Later), then sort_key within each section. The
      // list is the source of truth users curate against; the rail
      // diverging from it makes drag-to-calendar feel unpredictable.
      tasks: tasks
        .filter((t) =>
          t.project_id === p.id &&
          (showAll || t.assignee_id === activePersonId) &&
          (showAll
            ? (t.section === 'now' || t.section === 'recurring' || t.section === 'later')
            : t.section === 'now') &&
          (!q
            || t.title.toLowerCase().includes(q)
            || (t.external_id?.toLowerCase().includes(q) ?? false)),
        )
        .sort((a, b) => {
          // When All is on, recurring floats to the top of each project
          // group — they're the day's anchors. Now next, then Later.
          const w = (s: string) => s === 'recurring' ? 0 : s === 'now' ? 1 : 2;
          if (a.section !== b.section) return w(a.section) - w(b.section);
          return a.sort_key.localeCompare(b.sort_key);
        }),
    }))
    .filter((g) => g.tasks.length > 0);

  return (
    <div className="cal-rail">
      <div className="rail-head">
        <button className="rail-new-btn" onClick={() => openCreate()} title="New task">
          <Plus size={12} strokeWidth={2} aria-hidden />
          <span>New</span>
        </button>
        <SearchField
          className="rail-search"
          label="Filter tasks"
          value={titleQuery}
          onValueChange={setTitleQuery}
          placeholder="Filter"
          onKeyDown={(e) => { if (e.key === 'Escape') setTitleQuery(''); }}
        />
        <div className="seg rail-scope" role="group" aria-label="Rail scope">
          <button type="button" aria-pressed={!showAll} data-on={!showAll}
                  onClick={() => setShowAll(false)}
                  title="Your tasks in Now">
            Now
          </button>
          <button type="button" aria-pressed={showAll} data-on={showAll}
                  onClick={() => setShowAll(true)}
                  title="Every task in the project — other people’s, plus Later and Recurring">
            All
          </button>
        </div>
        {onToggleCollapsed && (
          <button type="button" className="rail-scope-btn rail-collapse-btn"
                  onClick={onToggleCollapsed}
                  aria-label={collapsed ? 'Show task rail' : 'Hide task rail'}
                  title={collapsed ? 'Show task rail' : 'Hide task rail'}
                  aria-expanded={!collapsed}
                  aria-controls="calendar-task-rail-body">
            {collapsed ? <PanelBottomOpen size={16} strokeWidth={1.75} /> : <PanelBottomClose size={16} strokeWidth={1.75} />}
          </button>
        )}
      </div>
      <div id="calendar-task-rail-body" className="rail-body" ref={setRailBodyEl} hidden={collapsed}>
        {groups.map((g) => {
          const collapsed = collapsedRailGroups.has(g.project.id);
          return (
          <div key={g.project.id} className="rail-group" data-collapsed={collapsed || undefined}>
            <button type="button" className="rail-group-head"
                    onClick={() => toggleRailGroup(g.project.id)}
                    aria-expanded={!collapsed}
                    title={collapsed
                      ? `Show ${g.project.title} tasks`
                      : `Hide ${g.project.title} tasks`}>
              <div className="swatch" style={{ background: g.project.color }} />
              <span className="pname">{g.project.title}</span>
              {collapsed
                ? <ChevronRight size={14} strokeWidth={1.5} className="rail-group-caret" />
                : <ChevronDown size={14} strokeWidth={1.5} className="rail-group-caret" />}
            </button>
            {!collapsed && g.tasks.map((t) => {
              const left = taskTimeLeft(t, blocks);
              const completed = taskCompletedMin(t, blocks);
              const planned = taskPlannedMin(t, blocks);
              const est = t.estimate_min;
              // Bar is fully proportional: it spans the larger of the
              // estimate and done + planned. Within the estimate: done
              // (solid), planned (pale), empty track. Anything past it is the
              // overrun tail after a tick, uncapped — a long tail is the signal.
              const sum = completed + planned;
              const overMin = est != null ? Math.max(0, sum - est) : 0;
              const total = est != null ? Math.max(est, sum) : 0;
              const per = total ? 100 / total : 0;
              const span = (est ?? 0) * per; // % the estimate occupies
              const doneIn = est != null ? Math.min(completed, est) : 0;
              const planIn = est != null ? Math.min(planned, est - doneIn) : 0;
              const compPct = doneIn * per;
              const planPct = planIn * per;
              const overPct = overMin > 0 && est ? overMin * per : 0;
              // Over because work already logged passed the estimate (a real
              // overrun, amber) vs. only because of what's still planned (a
              // planning note, grey).
              const overSpent = est != null && completed > est;
              const overKind = overMin > 0 ? (overSpent ? 'spent' : 'planned') : undefined;
              // Blue only for tasks that finished under budget — see ListView.
              const plentyLeft =
                t.status === 'done' &&
                left != null && est != null && left >= 120 && left >= est * 0.3;
              // No estimate: say nothing (no bar either) — a lone "No
              // estimate" on its own line made the row look broken.
              const leftLabel = t.has_private_time ? 'Private time excluded' : left == null ? null
                : left < 0 ? (overSpent ? `+${fmtMin(-left)} over` : `${fmtMin(-left)} over plan`)
                : left === 0 && overSpent ? `+${fmtMin(completed - (est ?? 0))} spent`
                : `${fmtMin(left)} left`;
              const others = t.assignee_id !== activePersonId;
              return (
                <div key={t.id} className="rail-task"
                     data-status={t.status}
                     data-others={others || undefined}
                     data-pressing={pressingRailTaskId === t.id ? 'true' : undefined}
                     draggable
                     onDragStart={(e) => {
                       e.dataTransfer.effectAllowed = 'copy';
                       e.dataTransfer.setData('application/x-fira-task', t.id);
                       e.dataTransfer.setData('text/plain', t.title);
                       onDragTask(t.id);
                     }}
                     onDragEnd={() => onDragTask(null)}
                     onTouchStart={(e) => {
                       const touch = e.touches[0];
                       if (!touch) return;
                       startRailLongPress(t.id, touch.clientX, touch.clientY);
                     }}
                     onTouchMove={(e) => {
                       const touch = e.touches[0];
                       if (!touch) return;
                       moveRailLongPress(touch.clientX, touch.clientY);
                     }}
                     onTouchEnd={() => endRailLongPress(false)}
                     onTouchCancel={() => endRailLongPress(true)}
                     onContextMenu={(e) => e.preventDefault()}
                     onClick={() => {
                       if (suppressClickRef.current) return;
                       openTask(t.id);
                     }}
                     title="Drag onto the calendar to schedule">
                  <div className="rail-task-body">
                    <div className="rail-task-title">
                      {t.section === 'recurring' && (
                        <Repeat size={11} strokeWidth={1.75} className="rail-task-recurring-icon"
                                aria-label="Recurring task" />
                      )}
                      {t.title}
                    </div>
                    {(t.external_id || leftLabel) && <div className="rail-task-meta">
                      {t.external_id && <span className="rail-task-ext">{t.external_id}</span>}
                      <span className="left"
                            data-over={left != null && left < 0 && overSpent ? 'true' : undefined}
                            data-plenty={plentyLeft || undefined}>
                        {leftLabel}
                      </span>
                    </div>}
                    {est != null && !t.has_private_time && (
                      <div className="rail-fill" style={{ marginTop: 4 }}>
                        <div className="rail-fill-spent"
                             style={{
                               width: `${compPct}%`,
                               // Brighter than the calendar blocks (a 4px bar
                               // needs more colour to read), but not solid.
                               background: `color-mix(in oklab, ${g.project.color} var(--rail-done), transparent)`,
                             }} />
                        <div className="rail-fill-planned"
                             style={{
                               width: `${planPct}%`,
                               background: `color-mix(in oklab, ${g.project.color} var(--rail-planned), transparent)`,
                             }} />
                        {overPct > 0 && <>
                          <div className="rail-fill-rest" style={{ width: `${span - compPct - planPct}%` }} />
                          <div className="rail-fill-tick" aria-hidden />
                          <div className="rail-fill-over" data-kind={overKind} style={{ width: `${overPct}%` }} />
                        </>}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          );
        })}
      </div>
    </div>
  );
}

// Options menu for the compact (phone) toolbar: a ⋯ button in the top bar
// that drops a panel with the workspace picker and the calendar's filters. Closes
// on outside press or Escape. Not portaled, so nested pickers (the user
// picker's own popover) count as "inside".
function CalOptionsMenu({ changed, children }: { changed: boolean; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('pointerdown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);
  return (
    <div className="cal-options" ref={ref}>
      <button type="button" className="cal-options-btn"
              data-open={open || undefined}
              data-changed={changed || undefined}
              aria-expanded={open}
              aria-label="Calendar options"
              title="Calendar options"
              onClick={() => setOpen(!open)}>
        <MoreHorizontal size={16} strokeWidth={1.75} />
      </button>
      {open && <div className="cal-options-panel" role="dialog" aria-label="Calendar options">{children}</div>}
    </div>
  );
}
