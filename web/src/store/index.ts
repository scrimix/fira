// Local-first store. Source of truth for the UI.
//
// Hydrate once on mount via `hydrate()` (calls /bootstrap). Reads are sync
// against this state. Writes mutate state immediately AND append to the outbox.
// Components never await network calls.

import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import { createIdbStorage, clearPersistedStore } from './persistStorage';
import type {
  Bootstrap, Project, User, Track, Sprint, Task, TimeBlock, GcalEvent, UUID, Section, Subtask, Status,
  Workspace, WorkspaceRole, UserLink, LinkedTask, WorkTask, WorkspaceInvite, Tag, Goal, Theme,
  ViewName,
} from '../types';
import { VIEWS } from '../types';
import { api, HttpError, setActiveWorkspaceId } from '../api';
import { newOp, type Op, type OpKind, type AnyOpKind, type ChangeEntry } from './outbox';
import {
  clearPlayground, isPlayground, loadPlaygroundSnapshot, markPlayground,
} from '../playground';
import { setFrozenNow } from '../time';
import { syncLog } from '../synclog';
import { PLAN_HISTORY_KINDS } from '../planHistory';
import { visibleProjectBlocks, withPrivateTime } from '../blockPrivacy';

// Sync state machine. The TopBar pill reads this directly.
//   idle  — nothing queued, last attempt either succeeded or never ran
//   syncing — a request is in flight
//   error — last attempt failed; backoff is active until next retry
//   offline — request failed with a network error (distinguished so we can
//     show a different label and not pile up 'error' counts on transient
//     loss-of-connection)
export type SyncStatus =
  | { kind: 'idle' }
  | { kind: 'syncing' }
  | { kind: 'error'; message: string; failedOpIds: UUID[] }
  | { kind: 'offline'; message: string };

const SYNC_BATCH_SIZE = 50;

// Per-account "last view" snapshot. Lets a fast account switch land
// the user where they were instead of their personal-workspace list.
//
// Keyed by `meId` rather than written into the shared `fira:store-v1`
// blob — the shared blob is wiped on switch (otherwise the previous
// user's projects/tasks would briefly leak through during hydrate).
// One key per user means each account keeps its own breadcrumb.
type LastView = {
  workspaceId: UUID | null;
  view: ViewName;
  projectId: UUID | null; // Last individual project used by List.
  projectScopeId: UUID | null; // Shared Calendar / Plan / Dashboard scope.
};

const lastViewKey = (userId: UUID) => `fira:lastView:${userId}`;

function saveLastView(userId: UUID, snapshot: LastView): void {
  try {
    localStorage.setItem(lastViewKey(userId), JSON.stringify(snapshot));
  } catch { /* private mode / quota */ }
}

function loadLastView(userId: UUID): LastView | null {
  try {
    const raw = localStorage.getItem(lastViewKey(userId));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<Omit<LastView, 'view'>> & { view?: string };
    // The list view was called "inbox" until the rename; breadcrumbs
    // written by an older build still say so. Map instead of rejecting,
    // or everyone who was last on the list lands on the calendar once.
    // Safe to drop once no live client is on a pre-rename build.
    const view = parsed.view === 'inbox' ? 'list' : parsed.view;
    // Defensive: future-proof against shape drift. If the stored blob
    // is missing required fields, ignore it rather than half-applying.
    // Validated against VIEWS so this check can't fall behind the union
    // again (it had: 'dashboard' was silently rejected here).
    if (!view || !(VIEWS as readonly string[]).includes(view)) return null;
    return {
      workspaceId: parsed.workspaceId ?? null,
      view: view as ViewName,
      projectId: parsed.projectId ?? null,
      projectScopeId: parsed.projectScopeId === undefined
        ? (view === 'list' ? parsed.projectId ?? null : null)
        : parsed.projectScopeId,
    };
  } catch { return null; }
}

interface ListFilter {
  project_id: UUID | null;
  track_id: UUID | null;
  /// Sprint selector in the list toolbar. `'all'` (default) applies no
  /// sprint filter, `'active'` keeps tasks in an active sprint, `'none'`
  /// keeps tasks with no sprint, a UUID keeps that one sprint. Optional
  /// because persisted state predates it — read it as `?? 'all'`.
  /// (Replaces an older, never-read `sprint_id` field.)
  sprint_filter?: UUID | 'active' | 'all' | 'none';
  status: 'open' | 'all' | 'in_progress' | 'todo' | 'done';
  assignee_id: UUID | 'all' | null;
  /// Person picker in the list toolbar. `'all'` (default) renders every
  /// project task; a user id keeps only tasks assigned to that person.
  /// `'me'` is the legacy value from the old All/Me toggle and reads as
  /// the caller. Persisted with the rest of `listFilter`.
  assignee_scope: 'me' | 'all' | UUID;
  /// Subset of project tag ids to filter by. Empty = no tag filter applied.
  /// Persisted across reloads alongside the rest of listFilter.
  tag_ids: UUID[];
  /// 'or' (default): a task matches if it has any selected tag.
  /// 'and': a task must carry every selected tag.
  tag_mode: 'and' | 'or';
}

export type ToastKind = 'error' | 'info';
export interface Toast {
  id: string;
  kind: ToastKind;
  message: string;
}

interface FiraState {
  // Tri-state: null = haven't checked yet, false = anonymous, true = authed.
  // The login screen renders only when this is exactly false.
  authChecked: boolean;
  loaded: boolean;
  error: string | null;
  // True when the app is running against the in-memory playground seed
  // instead of a real backend. Gates network calls everywhere.
  playgroundMode: boolean;

  users: User[];
  projects: Project[];
  tracks: Track[];
  sprints: Sprint[];
  tasks: Task[];
  tags: Tag[];
  blocks: TimeBlock[];
  gcal: GcalEvent[];

  outbox: Op[];
  syncStatus: SyncStatus;
  // Last successful sync wallclock time (ms since epoch), null if none yet.
  lastSyncedAt: number | null;

  // Build identity of the server as of this page load, captured on the first
  // /version call. Deliberately not persisted: it describes the code this tab
  // is running, which a reload replaces.
  bootBuild: string | null;
  // Set once the server starts reporting a different build than `bootBuild` —
  // i.e. this tab is running code that's been superseded by a deploy.
  newBuildAvailable: boolean;

  // Change-feed state.
  // `cursor` is the highest server-side `seq` we've ingested. Polls send
  // it as `?since=cursor` and the server returns rows strictly after it.
  cursor: number;
  planHistoryVersions: Record<string, number>;
  // `appliedOpIds` records op_ids this client already applied locally so
  // when the server echoes them back via /changes we skip re-applying.
  // Value is the wallclock timestamp at insertion — used for GC.
  appliedOpIds: Map<string, number>;
  // Ops the server accepted, with their seq, until a bootstrap snapshot is
  // known to contain them. A snapshot taken before such an op landed doesn't,
  // so it is applied again on top (see `replayLocalOps`). Pulling the op's
  // row is not enough to forget it: a bootstrap already in flight can still
  // be older. Not persisted: after a reload the next bootstrap is newer.
  ackedOps: AckedOp[];

  // session
  meId: UUID | null;
  workspaces: Workspace[];
  // Active workspace id. Null only briefly between login and bootstrap;
  // every signed-in user always has at least their personal workspace.
  activeWorkspaceId: UUID | null;
  // The caller's role in the active workspace — drives UI gating.
  myWorkspaceRole: WorkspaceRole | null;
  workspaceModal: { kind: 'new' } | { kind: 'edit'; id: UUID } | null;
  view: ViewName;
  // Pinned set of people the user can flip between, like browser tabs.
  selectedPersonIds: UUID[];
  // The currently-viewed person (must be in selectedPersonIds).
  activePersonId: UUID | null;
  // Offset in weeks from the seeded anchor week (0 = the seeded "this week").
  weekOffset: number;
  // Mobile (3-day view) offset in days from today (0 = today is centered).
  // Independent from weekOffset so rotating between desktop and mobile
  // doesn't fight: each layout owns its own time cursor.
  dayOffset: number;
  // Dashboard cursor in months (0 = current month). Independent of
  // weekOffset/dayOffset for the same reason those are independent of
  // each other: each surface owns its own time cursor. Persisted, so
  // toggling away to the calendar and back lands on the same month.
  monthOffset: number;
  // Calendar, Plan and Dashboard share one scope. List follows individual
  // project picks but remembers its last project when this is null (All).
  projectScopeId: UUID | null;

  // --- plan board ---
  // Left edge of the visible window, in weeks from this week's Monday.
  planWeekOffset: number;
  // How many week columns are drawn. Grown by the toolbar's
  // "+ Week" / "+ Earlier week" controls.
  planWeekCount: number;
  planWeekWidth: 's' | 'm' | 'l';
  planShowInbox: boolean;
  planShowTasks: boolean;
  planShowRetro: boolean;
  planShowHistory: boolean;
  // Scrubber position (sprint 32). Deliberately not persisted —
  // reopening the app into a historical view is a trap.
  planVersionAt: string | null;
  planVersionSeq: number | null;

  // Your goals in the active workspace. Server data — treated like
  // `blocks`, never persisted through `partialize`.
  goals: Goal[];
  // Goal editor. `{ id: null }` is "new goal"; an id edits that one.
  // Null is closed. The wrapper object is what lets "closed" and
  // "creating" be distinct states — a bare `UUID | null` can't.
  goalModal: { id: UUID | null } | null;
  // Mobile sidebar slide-over open/closed. Desktop sidebar is always visible
  // and ignores this flag.
  sidebarOpen: boolean;
  listFilter: ListFilter;
  openTaskId: UUID | null;
  creatingDraft: {
    project_id: UUID | null;
    section: 'now' | 'later';
    assignee_id: UUID | null;
    // Optional pending time-block — set when the draft was opened by
    // dragging on the calendar. Submit creates the task AND a block; cancel
    // creates neither (the drag rendered a ghost only).
    block?: { start_at: string; end_at: string; user_id: UUID } | null;
  } | null;
  // Account-link state. `links` holds every link involving me (pending
  // sent / received / accepted). The overlay (linkedBlocks/Tasks/Gcal)
  // is the partner's read-only calendar projection — fetched separately
  // because it crosses workspace boundaries that bootstrap doesn't.
  links: UserLink[];
  // Email-based workspace invites involving the caller. `direction`
  // ('sent' | 'received') tells the UI which list each row belongs to.
  // Only pending invites surface to the client; resolved ones are
  // server-side terminal and disappear from this list.
  workspaceInvites: WorkspaceInvite[];
  linkedBlocks: TimeBlock[];
  linkedTasks: LinkedTask[];
  linkedGcal: GcalEvent[];
  // Calendar toggle: render the partner's blocks alongside mine. Off by
  // default — the user opts in once they've linked.
  showLinked: boolean;
  // Personal-workspace overlay — caller's own blocks from their personal
  // workspace, projected read-only when the active workspace is a team
  // one. Same toggle/loader pattern as linked.
  personalBlocks: TimeBlock[];
  personalTasks: LinkedTask[];
  showPersonal: boolean;
  // Work-workspace overlay — caller's own blocks aggregated across every
  // non-personal workspace they belong to, projected read-only when the
  // active workspace is the personal one. Inverse of the personal overlay.
  workBlocks: TimeBlock[];
  // WorkTask, not LinkedTask — these carry workspace_id/workspace_title
  // so the dashboard can bucket other-workspace hours per workspace.
  // TimeBlock has no workspace attribution of its own, so this join is
  // the only route to it.
  workTasks: WorkTask[];
  showWork: boolean;
  // List time-label toggle. When false, the .list-totals row, the
  // per-section estimate badges in section heads, and the per-row
  // "Xh left / over / no est" labels are all hidden — useful when the
  // user wants to focus on the work itself instead of the meter.
  // Calendar's ambient time tracking is unaffected.
  showListTimes: boolean;
  linkModalOpen: boolean;
  // Account settings modal — a container for the link affordance plus
  // (eventually) personal preferences and gcal connection. Replaces the
  // ad-hoc avatar + link button cluster in the topbar.
  accountModalOpen: boolean;
  // Personal/work mode badge — purely a personal preference today
  // (client-only, persisted in localStorage). The topbar renders it as
  // a compact chip next to the avatar so the user has a glance-able
  // signal of which mode they intend to be in. `null` = no badge.
  accountBadge: 'personal' | 'work' | null;
  // UI color theme. Hydrated from `Bootstrap.settings`, backend-synced
  // like accountBadge. Mirrored onto <html data-theme> by the
  // subscribe() call below so CSS can key off it.
  theme: Theme;
  // Google Calendar connection state. Hydrated from
  // `Bootstrap.settings`; toggled server-side by the OAuth callback /
  // disconnect endpoint, not by client mutations.
  gcalConnected: boolean;
  gcalEmail: string | null;
  // Last server-side sync error, prefixed by kind. The modal branches
  // on `invalid_grant:` to render Reconnect; other prefixes render a
  // muted retry hint.
  gcalLastSyncError: string | null;
  // Jira connection state, scoped to the active workspace (unlike gcal,
  // which is account-wide) — hydrated fresh from `Bootstrap.jira` on every
  // workspace switch, not persisted across reloads. Toggled by
  // `connectJira` / `disconnectJira` (a plain form submit, not an OAuth
  // redirect — Jira uses per-(user, workspace) API tokens, see
  // docs/sprints/28-jira-integration-base.md).
  jiraConnected: boolean;
  jiraEmail: string | null;
  jiraLastSyncError: string | null;
  // Whether a newly created time block on a Jira-linked task gets pushed
  // automatically instead of waiting for the manual "Log to Jira" click.
  // Toggled by `setJiraAutoSync`.
  jiraAutoSyncNewBlocks: boolean;
  // Discriminated union — one modal serves both create and edit. null = closed.
  projectModal: { kind: 'new' } | { kind: 'edit'; id: UUID } | null;
  // Transient notifications. Auto-dismissed after a few seconds; the user
  // can also click to dismiss. Mostly used for surfacing API errors that
  // happen outside the request flow of an open modal.
  toasts: Toast[];

  hydrate: () => Promise<void>;
  // Re-fetch the bootstrap for the current workspace and overlay it on
  // the existing state. Unlike `hydrate`, this preserves the outbox,
  // workspace identity, and UI state — meant for periodic / manual
  // "give me a fresh snapshot" without losing in-flight queued ops.
  rehydrate: () => Promise<void>;
  enterPlayground: () => void;
  logout: () => Promise<void>;
  /// Rotate to a different live session in this browser's group.
  /// Skips the Google OAuth round-trip. Hard-reloads on success so
  /// the next hydrate runs with the new `sid`.
  switchToAccount: (user_id: UUID) => Promise<void>;
  /// Hard sign-out across every account on this device. Different
  /// from `logout` (which only kills the current session and leaves
  /// siblings around for the picker).
  signOutEverywhere: () => Promise<void>;
  switchWorkspace: (id: UUID) => Promise<void>;
  // Pull listMyWorkspaces and reconcile against local state. Called on a
  // user-channel WS nudge after any membership/role/title/delete change.
  reloadWorkspaces: () => Promise<void>;
  createWorkspace: (title: string) => Promise<Workspace>;
  renameWorkspace: (id: UUID, title: string, jiraSiteUrl?: string | null) => Promise<Workspace>;
  setWorkspaceMembers: (
    id: UUID,
    members: { user_id: UUID; role: WorkspaceRole }[],
  ) => Promise<Workspace>;
  setWorkspaceMemberRole: (id: UUID, userId: UUID, role: WorkspaceRole) => Promise<Workspace>;
  removeWorkspaceMember: (id: UUID, userId: UUID) => Promise<Workspace>;
  deleteWorkspace: (id: UUID) => Promise<void>;
  loadWorkspaceUsers: (id: UUID) => Promise<void>;
  openCreateWorkspace: () => void;
  openEditWorkspace: (id: UUID) => void;
  closeWorkspaceModal: () => void;
  // Drain the outbox once. Safe to call concurrently — re-entrant calls
  // bail out while a sync is in flight.
  syncOutbox: () => Promise<void>;
  // Pull change-feed rows since `cursor`, apply each through applyRemoteOp,
  // advance cursor.
  pollChanges: () => Promise<void>;
  // Compare the server's SPA build against the one this tab booted with,
  // setting `newBuildAvailable` when they diverge.
  checkBuildVersion: () => Promise<void>;
  // Move an errored op back to 'queued' so the next syncOutbox tick
  // picks it up. Useful when the server-side validation is fixed (e.g.
  // the user edited the URL template after a malformed value 400'd).
  retryOp: (op_id: UUID) => void;
  // Drop an errored op from the outbox without sending it. The local
  // mutation already happened — the user accepts that the server will
  // never know about it. Used when the server permanently rejects an op.
  discardOp: (op_id: UUID) => void;
  // Bulk retry / discard for the failed-ops popover.
  retryAllFailed: () => void;
  discardAllFailed: () => void;
  // Apply a remote op — upsert-tolerant for create kinds so an echo of an
  // op the local client already created does nothing.
  applyRemoteOp: (entry: ChangeEntry) => void;
  setView: (v: ViewName, projectId?: UUID) => void;
  addPerson: (id: UUID) => void;
  removePerson: (id: UUID) => void;
  setActivePerson: (id: UUID) => void;
  setWeekOffset: (offset: number) => void;
  setDayOffset: (offset: number) => void;
  setMonthOffset: (offset: number) => void;
  setProjectScope: (id: UUID | null) => void;

  // --- plan board ---
  setPlanVersionAt: (at: string | null, seq?: number | null) => void;
  /// Shift the visible window. `+ Earlier week` moves the left edge back
  /// *and* widens, so the existing columns don't slide out from under
  /// the cursor — hence the separate count.
  setPlanWindow: (weekOffset: number, weekCount: number) => void;
  setPlanWeekWidth: (w: 's' | 'm' | 'l') => void;
  togglePlanInbox: () => void;
  togglePlanTasks: () => void;
  togglePlanRetro: () => void;
  togglePlanHistory: () => void;
  /// Returns the new id, or null if the title was blank.
  addTrack: (projectId: UUID, title: string, color?: string) => UUID | null;
  setTrackTitle: (trackId: UUID, title: string) => void;
  setTrackColor: (trackId: UUID, color: string) => void;
  reorderTracks: (projectId: UUID, ordered: UUID[]) => void;
  deleteTrack: (trackId: UUID) => void;
  /// `endsOn` is exclusive; both must be week-aligned Mondays
  /// (`fmtDateKey(weekStartOf(...))`).
  addSprint: (projectId: UUID, trackId: UUID | null, title: string,
              startsOn: string, endsOn: string) => UUID | null;
  setSprintTitle: (sprintId: UUID, title: string) => void;
  setSprintDescription: (sprintId: UUID, description_md: string) => void;
  setSprintDefaults: (sprintId: UUID, assigneeId: UUID | null, tagIds: UUID[]) => void;
  setSprintDates: (sprintId: UUID, startsOn: string, endsOn: string) => void;
  setSprintTrack: (sprintId: UUID, trackId: UUID | null) => void;
  deleteSprint: (sprintId: UUID) => void;
  setTaskSprint: (taskId: UUID, sprintId: UUID | null) => void;
  /// Create a goal in the active workspace. Returns the new id, or null
  /// if the name was blank. `workspace_id`/`user_id` are server-side.
  createGoal: (goal: Omit<Goal, 'id' | 'sort_key'> & { sort_key?: string }) => UUID | null;
  /// Replace a goal's whole definition — the editor is a modal that
  /// submits the full form, and every nullable field needs to be
  /// clearable, which a partial patch can't express.
  updateGoal: (goal: Goal) => void;
  deleteGoal: (goalId: UUID) => void;
  openGoalModal: (id: UUID | null) => void;
  closeGoalModal: () => void;
  setSidebarOpen: (open: boolean) => void;
  setListFilter: (patch: Partial<ListFilter>) => void;
  openTask: (id: UUID | null) => void;
  /// Open a task from a shareable deep link. Switches to the task's
  /// workspace first when the link points elsewhere (re-bootstrapping that
  /// workspace's data), aligns the list to the task's project, then opens
  /// the modal. Surfaces a toast when the task can't be reached.
  openTaskByDeepLink: (workspaceId: UUID | null, taskId: UUID) => Promise<void>;
  openCreate: (initial?: Partial<{
    project_id: UUID | null;
    section: 'now' | 'later';
    assignee_id: UUID | null;
    block: { start_at: string; end_at: string; user_id: UUID } | null;
  }>) => void;
  closeCreate: () => void;
  openCreateProject: () => void;
  openEditProject: (id: UUID) => void;
  closeProjectModal: () => void;
  showToast: (message: string, kind?: ToastKind) => void;
  reloadLinks: () => Promise<void>;
  requestLink: (email: string) => Promise<void>;
  acceptLink: (id: UUID) => Promise<void>;
  cancelLink: (id: UUID) => Promise<void>;
  reloadWorkspaceInvites: () => Promise<void>;
  inviteToWorkspace: (workspace_id: UUID, email: string, role?: WorkspaceRole) => Promise<void>;
  cancelWorkspaceInvite: (id: UUID) => Promise<void>;
  acceptWorkspaceInvite: (id: UUID) => Promise<void>;
  declineWorkspaceInvite: (id: UUID) => Promise<void>;
  loadLinkedCalendar: () => Promise<void>;
  setShowListTimes: (v: boolean) => void;
  setShowLinked: (v: boolean) => void;
  loadPersonalCalendar: () => Promise<void>;
  setShowPersonal: (v: boolean) => void;
  loadWorkCalendar: () => Promise<void>;
  setShowWork: (v: boolean) => void;
  openLinkModal: () => void;
  closeLinkModal: () => void;
  openAccountModal: () => void;
  closeAccountModal: () => void;
  setAccountBadge: (b: 'personal' | 'work' | null) => void;
  setTheme: (t: Theme) => void;
  disconnectGcal: () => Promise<void>;
  connectJira: (email: string, apiToken: string) => Promise<void>;
  disconnectJira: () => Promise<void>;
  setJiraAutoSync: (enabled: boolean) => Promise<void>;
  dismissToast: (id: string) => void;
  addProject: (input: { title: string; icon: string; color: string }) => Promise<Project>;
  updateProject: (
    id: UUID,
    patch: Partial<{
      title: string;
      icon: string;
      color: string;
      external_url_template: string | null;
      jira_project_key: string | null;
    }>,
  ) => Promise<Project>;
  resolveJiraProject: (key: string) => Promise<{ key: string; name: string }>;
  listJiraEpics: (projectKey: string) => Promise<{ key: string; summary: string }[]>;
  pushTaskToJira: (taskId: UUID, epicKey?: string | null) => Promise<void>;
  pushBlockToJira: (blockId: UUID) => Promise<void>;
  addProjectMember: (id: UUID, userId: UUID) => Promise<void>;
  removeProjectMember: (id: UUID, userId: UUID) => Promise<void>;
  setProjectMemberRole: (id: UUID, userId: UUID, role: import('../types').ProjectRole) => Promise<void>;
  deleteProject: (id: UUID) => Promise<void>;
  // Pulls the active workspace's directory and merges into `users` so the
  // project editor's Members picker can offer teammates the caller hasn't
  // worked with yet (bootstrap only includes workspace + project members).
  loadAllUsers: () => Promise<void>;

  // mutations — update local state synchronously + emit op
  addTag: (projectId: UUID, title: string, color: string) => UUID | null;
  setTagTitle: (tagId: UUID, title: string) => void;
  setTagColor: (tagId: UUID, color: string) => void;
  deleteTag: (tagId: UUID) => void;
  setTaskTags: (taskId: UUID, tagIds: UUID[]) => void;
  addTask: (projectId: UUID, section: Section, title: string, assigneeId?: UUID | null, tagIds?: UUID[]) => UUID | null;
  /// Insert a sibling task immediately after `afterTaskId` in the same
  /// project / section / assignee group. Empty title allowed (the list
  /// inline-edit flow seeds an empty row that the user types into).
  addTaskAfter: (afterTaskId: UUID, title?: string) => UUID | null;
  /// Move a task to another project. REST, not an outbox op: the move
  /// needs a confirm gate before the write and it spans two project
  /// scopes. Callers must show the impact dialog (`moveImpact.ts`,
  /// `MoveTaskModal`) first.
  ///
  /// `acknowledgeAccessLoss` must reflect what that dialog actually
  /// showed the user, never a blanket true. The server rejects the move
  /// with a 409 when it finds someone stranded that the client didn't,
  /// which is how a membership change racing the dialog gets caught —
  /// pass true unconditionally and that check can never fire.
  moveTaskToProject: (
    taskId: UUID,
    toProjectId: UUID,
    acknowledgeAccessLoss: boolean,
  ) => Promise<void>;
  tickTask: (taskId: UUID) => void;
  setTaskStatus: (taskId: UUID, status: Status) => void;
  setTaskSection: (taskId: UUID, section: Section) => void;
  setTaskAssignee: (taskId: UUID, assigneeId: UUID | null) => void;
  reorderTasks: (projectId: UUID, section: Section, orderedIds: UUID[]) => void;
  setTaskTitle: (taskId: UUID, title: string) => void;
  setTaskDescription: (taskId: UUID, description_md: string) => void;
  setTaskEstimate: (taskId: UUID, estimate_min: number | null) => void;
  setTaskExternalId: (taskId: UUID, external_id: string | null) => void;
  setTaskExternalUrl: (taskId: UUID, external_url: string | null) => void;
  deleteTask: (taskId: UUID) => void;
  /// Merge `sourceId` into `targetId`: source's title joins as a new
  /// subtask under target; source's own subtasks become flat subtasks
  /// of target; description / estimate / tags / time blocks are
  /// merged per the list brief; source is deleted. No-op when ids
  /// match or projects differ.
  mergeTaskInto: (sourceId: UUID, targetId: UUID) => Promise<void>;
  addSubtask: (taskId: UUID, title: string, afterId?: UUID) => UUID | null;
  tickSubtask: (taskId: UUID, subId: UUID) => void;
  setSubtaskTitle: (taskId: UUID, subId: UUID, title: string) => void;
  deleteSubtask: (taskId: UUID, subId: UUID) => void;
  reorderSubtasks: (taskId: UUID, orderedIds: UUID[]) => void;
  upsertBlock: (block: TimeBlock) => void;
  updateBlock: (blockId: UUID, patch: Partial<TimeBlock>) => void;
  duplicateBlock: (blockId: UUID) => UUID | null;
  deleteBlock: (blockId: UUID) => void;
  addAttachment: (taskId: UUID, file: File) => Promise<UUID | null>;
  getAttachment: (attachment_id: UUID, signal?: AbortSignal) => Promise<string>;
  deleteAttachment: (attachment_id: UUID) => Promise<void>;
  moveAttachment: (attachment_id: UUID, taskId: UUID) => Promise<void>;
}

// Compute a sort_key strictly between `a` and `b` (or strictly past
// `a` if `b` is null), using the printable-ASCII range. Used by the
// "insert after" path of `addSubtask` so a freshly inserted row can
// slot between its neighbours without having to re-number everything.
// Naive `a + '~'` collides when `b` is itself a tilde-extension of `a`;
// this picks a midpoint character instead.
function midKey(a: string, b: string | null): string {
  const MIN = 0x21; // '!'
  if (b == null) return a + '~';
  let i = 0;
  while (i < Math.min(a.length, b.length) && a[i] === b[i]) i++;
  if (i === a.length) {
    // a is a strict prefix of b. Pick a char strictly less than b[i]
    // and strictly above MIN so we leave room on either side for
    // future inserts.
    const bCh = b.charCodeAt(i);
    const midCh = Math.floor((MIN + bCh) / 2);
    if (midCh > MIN && midCh < bCh) {
      return a + String.fromCharCode(midCh);
    }
    return a + String.fromCharCode(MIN) + '~';
  }
  const aCh = a.charCodeAt(i);
  const bCh = b.charCodeAt(i);
  if (bCh - aCh > 1) {
    const mid = Math.floor((aCh + bCh) / 2);
    return a.slice(0, i) + String.fromCharCode(mid);
  }
  // Adjacent chars: extend `a` so c starts with `a` and is therefore
  // less than `b` (which diverges one rung up at position i).
  return a + '~';
}

// Append a new op to the outbox AND record its op_id so when the server
// echoes it back via /changes we know to skip re-applying it.
function pushOp(s: FiraState, payload: OpKind): {
  outbox: Op[];
  appliedOpIds: Map<string, number>;
} {
  const op = newOp(payload, undefined, s.activeWorkspaceId);
  const next = new Map(s.appliedOpIds);
  next.set(op.op_id, Date.now());
  return { outbox: [...s.outbox, op], appliedOpIds: next };
}

export interface AckedOp {
  op: Op;
  seq: number;
  // Wallclock ms when the server accepted it; dropped after APPLIED_TTL_MS,
  // since no snapshot is in flight that long.
  at: number;
}

// A bootstrap snapshot is the server's state at its cursor. The person's
// own edits that are not in it must be applied again on top, or the view
// jumps back to the snapshot (and forward again when the echo is pulled),
// and edits not yet pushed vanish with a cleared outbox:
//   - every op of this workspace still in the outbox (queued, syncing or
//     rejected): the server hasn't got it, or hasn't answered yet;
//   - every accepted op whose seq is after the snapshot's cursor.
// Their ids stay in appliedOpIds, so their rows are skipped when pulled.
function replayLocalOps(s: FiraState, cursor: number, workspaceId: string): Partial<FiraState> {
  const mine = (op: Op) => (op.workspace_id ?? workspaceId) === workspaceId;
  const acked = s.ackedOps.filter((a) => !mine(a.op) || a.seq > cursor);
  const replay = [
    ...acked.filter((a) => mine(a.op)).map((a) => a.op),
    ...s.outbox.filter(mine),
  ].sort((a, b) => a.created_at.localeCompare(b.created_at));
  let next: FiraState = s;
  const applied = new Map(s.appliedOpIds);
  for (const op of replay) {
    next = { ...next, ...applyOpToState(next, op.payload) };
    applied.set(op.op_id, Date.now());
  }
  const patch: Partial<FiraState> = { ackedOps: acked, appliedOpIds: applied };
  if (replay.length === 0) return patch;
  const changed: Partial<FiraState> = {};
  for (const key of Object.keys(next) as (keyof FiraState)[]) {
    if (next[key] !== s[key]) (changed as Record<string, unknown>)[key] = next[key];
  }
  return { ...changed, ...patch };
}

// Called after the user resolves a failed op (discard / retry-success). If
// the outbox is now empty, re-bootstrap so the local state matches what's
// actually on the server. Discards leave behind local mutations the server
// never saw — phantom tasks/edits — and a fresh /bootstrap is the cheapest
// way to reset to ground truth.
function resyncIfDrained(get: () => FiraState) {
  if (get().outbox.length === 0) {
    void get().hydrate();
  }
}

// Older than this and we drop the entry — the change feed will have
// already passed by, so an echo can't reasonably arrive anymore.
const APPLIED_TTL_MS = 5 * 60 * 1000;

// Guards `pollChanges` against overlapping runs. A workspace under write
// load emits a WS nudge per op; without this, every caller (nudge handler,
// 60s interval, focus/online) could fire a concurrent `GET /changes`, all
// racing on the same stale cursor. At most one pull is in flight at a time.
let changesPollInFlight = false;

// A `*.create` op payload carries only the fields the creator set — the
// server fills the rest from its `#[serde(default)]` columns (sort_key='M',
// spent_min=0, ...). The change feed re-broadcasts that *original*, partial
// payload, so a remote create op can arrive missing optional fields.
// Normalize on the way into the store, mirroring the server defaults, so
// every Task/Subtask in state is well-formed — a missing `sort_key`
// otherwise throws in every section sort that calls `localeCompare`.
function normalizeSubtask(st: Subtask): Subtask {
  return {
    id: st.id,
    task_id: st.task_id,
    title: st.title,
    done: st.done ?? false,
    sort_key: st.sort_key ?? 'M',
  };
}

function normalizeTask(t: Task): Task {
  return {
    id: t.id,
    project_id: t.project_id,
    track_id: t.track_id ?? null,
    sprint_id: t.sprint_id ?? null,
    assignee_id: t.assignee_id ?? null,
    title: t.title,
    description_md: t.description_md ?? '',
    section: t.section,
    status: t.status,
    priority: t.priority ?? null,
    source: t.source ?? 'local',
    external_id: t.external_id ?? null,
    external_url: t.external_url ?? null,
    estimate_min: t.estimate_min ?? null,
    spent_min: t.spent_min ?? 0,
    has_private_time: t.has_private_time ?? false,
    tag_ids: t.tag_ids ?? [],
    sort_key: t.sort_key ?? 'M',
    created_at: t.created_at ?? new Date().toISOString(),
    created_by: t.created_by ?? null,
    finished_at: t.finished_at ?? null,
    subtasks: (t.subtasks ?? []).map(normalizeSubtask),
    attachments: t.attachments ?? [],
  };
}

// Pure: produce a state delta from a remote op. Tolerant by design —
// applying the same op twice (echo + local) must be a no-op, and applying
// to deleted resources must not throw. Used by applyRemoteOp.
function applyOpToState(s: FiraState, op: AnyOpKind): Partial<FiraState> {
  switch (op.kind) {
    case 'task.create': {
      if (s.tasks.some((t) => t.id === op.task.id)) return {};
      return { tasks: [...s.tasks, normalizeTask(op.task)] };
    }
    case 'task.tick': {
      // finished_at mirrors the server's CASE: stamp on transition into
      // 'done', clear on transition out. Receivers don't have the
      // server's exact timestamp for the echo, so we approximate with
      // the local clock — the drift is sub-second in normal operation
      // and only matters for the Done-section sort tiebreak.
      const nowIso = new Date().toISOString();
      return {
        tasks: s.tasks.map((t) => t.id === op.task_id
          ? {
              ...t,
              status: op.done ? 'done' : 'in_progress',
              finished_at: op.done ? nowIso : null,
            }
          : t),
      };
    }
    case 'task.set_status': {
      const nowIso = new Date().toISOString();
      return {
        tasks: s.tasks.map((t) => t.id === op.task_id
          ? {
              ...t,
              status: op.status,
              finished_at: op.status === 'done' ? nowIso : null,
            }
          : t),
      };
    }
    case 'task.set_section':
      return { tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, section: op.section } : t) };
    case 'task.set_assignee':
      return { tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, assignee_id: op.assignee_id } : t) };
    case 'task.set_estimate':
      return { tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, estimate_min: op.estimate_min } : t) };
    case 'task.set_title':
      return { tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, title: op.title } : t) };
    case 'task.set_description':
      return { tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, description_md: op.description_md } : t) };
    case 'task.set_external_id':
      return { tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, external_id: op.external_id } : t) };
    case 'task.set_external_url':
      return { tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, external_url: op.external_url } : t) };
    case 'task.reorder': {
      const newKeyById = new Map<string, string>();
      op.ordered.forEach((id, i) => {
        newKeyById.set(id, String((i + 1) * 1000).padStart(8, '0'));
      });
      return {
        tasks: s.tasks.map((t) => {
          const k = newKeyById.get(t.id);
          return k != null ? { ...t, sort_key: k } : t;
        }),
      };
    }
    case 'task.delete': {
      return {
        tasks: s.tasks.filter((t) => t.id !== op.task_id),
        blocks: s.blocks.filter((b) => b.task_id !== op.task_id),
        openTaskId: s.openTaskId === op.task_id ? null : s.openTaskId,
      };
    }
    case 'task.move_project': {
      // Delivered twice by the server — once scoped to the source
      // project, once to the target — because one log row can only
      // reach one audience. Branch on what *this* client can see rather
      // than on which row arrived, so both rows land on the same
      // idempotent result and a client in both projects is unharmed by
      // applying it twice.
      if (!s.projects.some((p) => p.id === op.to_project_id)) {
        // The task left our scope. Drop it and everything hanging off
        // it, exactly as `project.set_members` does when we're removed
        // from a project — the change feed falls silent for this task
        // afterwards, so nothing else will clean it up.
        //
        // The blocks aren't deleted server-side, only made invisible
        // (they're reached through the task's project). Being added to
        // the target project brings them all back on the next hydrate.
        return {
          tasks: s.tasks.filter((t) => t.id !== op.task.id),
          blocks: s.blocks.filter((b) => b.task_id !== op.task.id),
          openTaskId: s.openTaskId === op.task.id ? null : s.openTaskId,
        };
      }
      const moved = normalizeTask(op.task);
      const visible = visibleProjectBlocks(op.blocks ?? [], [moved], s.projects, s.meId);
      const byId = new Map(s.blocks.filter((block) => block.task_id !== moved.id).map((b) => [b.id, b]));
      for (const b of visible) byId.set(b.id, b);
      return {
        tasks: s.tasks.some((t) => t.id === moved.id)
          ? s.tasks.map((t) => (t.id === moved.id ? moved : t))
          : [...s.tasks, moved],
        blocks: Array.from(byId.values()),
      };
    }
    case 'subtask.create': {
      const t = s.tasks.find((x) => x.id === op.subtask.task_id);
      if (!t) return {};
      if (t.subtasks.some((st) => st.id === op.subtask.id)) return {};
      return {
        tasks: s.tasks.map((x) => x.id === op.subtask.task_id
          ? { ...x, subtasks: [...x.subtasks, normalizeSubtask(op.subtask)] }
          : x),
      };
    }
    case 'subtask.tick':
      return {
        tasks: s.tasks.map((t) => ({
          ...t,
          subtasks: t.subtasks.map((st) => st.id === op.subtask_id ? { ...st, done: op.done } : st),
        })),
      };
    case 'subtask.set_title':
      return {
        tasks: s.tasks.map((t) => ({
          ...t,
          subtasks: t.subtasks.map((st) => st.id === op.subtask_id ? { ...st, title: op.title } : st),
        })),
      };
    case 'subtask.delete':
      return {
        tasks: s.tasks.map((t) => ({
          ...t,
          subtasks: t.subtasks.filter((st) => st.id !== op.subtask_id),
        })),
      };
    case 'subtask.reorder':
      return {
        tasks: s.tasks.map((t) => {
          if (t.id !== op.task_id) return t;
          const byId = new Map(t.subtasks.map((st) => [st.id, st]));
          const reordered = op.ordered
            .map((id, i) => {
              const existing = byId.get(id);
              if (!existing) return null;
              byId.delete(id);
              return { ...existing, sort_key: `M${String(i).padStart(3, '0')}` };
            })
            .filter((x): x is NonNullable<typeof x> => x != null);
          // Append any subtasks the caller didn't include (defensive against
          // a stale ordered list racing with a concurrent subtask.create).
          const tail = Array.from(byId.values());
          return { ...t, subtasks: [...reordered, ...tail] };
        }),
      };
    case 'block.create': {
      if (visibleProjectBlocks([op.block], s.tasks, s.projects, s.meId).length === 0) return {};
      if (s.blocks.some((b) => b.id === op.block.id)) return {};
      return { blocks: [...s.blocks, op.block] };
    }
    case 'block.update':
      return { blocks: s.blocks.map((b) => b.id === op.block_id ? { ...b, ...op.patch } : b) };
    case 'block.delete':
      return { blocks: s.blocks.filter((b) => b.id !== op.block_id) };
    // Goal ops only ever arrive as an echo of this client's own op —
    // the server delivers `goal.*` back to its author and no one else.
    // The upsert shape still matters: an echo replayed after a local
    // edit must not resurrect the pre-edit definition.
    case 'goal.create':
    case 'goal.update': {
      const exists = s.goals.some((g) => g.id === op.goal.id);
      return {
        goals: exists
          ? s.goals.map((g) => g.id === op.goal.id ? op.goal : g)
          : [...s.goals, op.goal],
      };
    }
    case 'goal.delete':
      return { goals: s.goals.filter((g) => g.id !== op.goal_id) };
    case 'tag.create': {
      if (s.tags.some((t) => t.id === op.tag.id)) return {};
      return { tags: [...s.tags, op.tag] };
    }
    case 'tag.set_title':
      return { tags: s.tags.map((t) => t.id === op.tag_id ? { ...t, title: op.title } : t) };
    case 'tag.set_color':
      return { tags: s.tags.map((t) => t.id === op.tag_id ? { ...t, color: op.color } : t) };
    case 'tag.delete':
      // Server cascades task_tags via FK; mirror that here so any task
      // chip that referenced this tag disappears the moment the op lands.
      // Also strip the deleted id from the active list filter so the
      // toolbar doesn't render a chip for a tag that no longer exists.
      return {
        tags: s.tags.filter((t) => t.id !== op.tag_id),
        sprints: s.sprints.map(sp => ({ ...sp, default_tag_ids: sp.default_tag_ids?.filter(id => id !== op.tag_id) })),
        tasks: s.tasks.map((t) => t.tag_ids.includes(op.tag_id)
          ? { ...t, tag_ids: t.tag_ids.filter((id) => id !== op.tag_id) }
          : t),
        listFilter: s.listFilter.tag_ids.includes(op.tag_id)
          ? { ...s.listFilter, tag_ids: s.listFilter.tag_ids.filter((id) => id !== op.tag_id) }
          : s.listFilter,
      };
    case 'task.set_tags':
      return {
        tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, tag_ids: op.tag_ids } : t),
      };

    // --- plan board ---
    case 'track.create': {
      if (s.tracks.some((t) => t.id === op.track.id)) return {};
      return { tracks: [...s.tracks, op.track] };
    }
    case 'track.set_title':
      return { tracks: s.tracks.map((t) => t.id === op.track_id ? { ...t, title: op.title } : t) };
    case 'track.set_color':
      return { tracks: s.tracks.map((t) => t.id === op.track_id ? { ...t, color: op.color } : t) };
    case 'track.reorder': {
      const at = new Map(op.ordered.map((id, i) => [id, `M${String(i).padStart(3, '0')}`]));
      return {
        tracks: s.tracks.map((t) => at.has(t.id) ? { ...t, sort_key: at.get(t.id)! } : t),
      };
    }
    case 'track.delete':
      // Mirror the server's ON DELETE SET NULL. Children are orphaned,
      // not destroyed: the sprints drop into the board's "No track" row
      // and the tasks return to the inbox. Dropping them instead would
      // read as data loss.
      return {
        tracks: s.tracks.filter((t) => t.id !== op.track_id),
        sprints: s.sprints.map((sp) => sp.track_id === op.track_id ? { ...sp, track_id: null } : sp),
        tasks: s.tasks.map((t) => t.track_id === op.track_id ? { ...t, track_id: null } : t),
      };
    case 'sprint.create': {
      if (s.sprints.some((sp) => sp.id === op.sprint.id)) return {};
      return { sprints: [...s.sprints, op.sprint] };
    }
    case 'sprint.set_title':
      return {
        sprints: s.sprints.map((sp) => sp.id === op.sprint_id ? { ...sp, title: op.title } : sp),
      };
    case 'sprint.set_description':
      return {
        sprints: s.sprints.map((sp) => sp.id === op.sprint_id ? { ...sp, description_md: op.description_md } : sp),
      };
    case 'sprint.set_defaults':
      return { sprints: s.sprints.map(sp => sp.id === op.sprint_id ? {
        ...sp, default_assignee_id: op.default_assignee_id, default_tag_ids: [...new Set<UUID>(op.default_tag_ids)],
      } : sp) };
    case 'sprint.set_dates':
      return {
        sprints: s.sprints.map((sp) => sp.id === op.sprint_id
          ? { ...sp, starts_on: op.starts_on, ends_on: op.ends_on }
          : sp),
      };
    case 'sprint.set_track':
      return {
        sprints: s.sprints.map((sp) => sp.id === op.sprint_id
          ? { ...sp, track_id: op.track_id }
          : sp),
      };
    case 'sprint.delete':
      return {
        sprints: s.sprints.filter((sp) => sp.id !== op.sprint_id),
        tasks: s.tasks.map((t) => t.sprint_id === op.sprint_id ? { ...t, sprint_id: null } : t),
      };
    case 'task.set_sprint':
      return {
        tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, sprint_id: op.sprint_id } : t),
      };
    case 'task.add_attachment':
      return {
        tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, attachments: [...(t.attachments ?? []), op.attachment] } : t)
      };
    case 'task.remove_attachment':
      return {
        tasks: s.tasks.map((t) => t.id === op.task_id ? { ...t, attachments: t.attachments.filter((a) => a.id != op.attachment.id)} : t)
      }
    case 'task.move_attachment':
      return {
        tasks: s.tasks.map((t) => {
          if (t.id === op.from_task_id) return { ...t, attachments: t.attachments.filter((a) => a.id !== op.attachment.id) };
          if (t.id === op.to_task_id) return { ...t, attachments: [...(t.attachments ?? []), op.attachment] };
          return t;
        }),
      };
    case 'project.create': {
      if (s.projects.some((p) => p.id === op.project.id)) return {};
      return {
        projects: [...s.projects, op.project].sort((a, b) => a.title.localeCompare(b.title)),
      };
    }
    case 'project.update': {
      // Visual fields only — membership is handled by project.set_members.
      // Upsert: if the project isn't in our local list yet (e.g., we were
      // just added as a member), insert it. We rely on a follow-up
      // project.set_members op (or the initial bootstrap on next reload)
      // for the authoritative member list.
      const exists = s.projects.some((p) => p.id === op.project.id);
      const next = exists
        ? s.projects.map((p) => p.id === op.project.id ? op.project : p)
        : [...s.projects, op.project];
      return {
        projects: next.sort((a, b) => a.title.localeCompare(b.title)),
      };
    }
    case 'project.time_visibility': {
      const privateTasks = new Set(op.private_task_ids);
      return { tasks: s.tasks.map((task) => task.project_id === op.project_id
        ? { ...task, has_private_time: privateTasks.has(task.id) } : task) };
    }
    case 'project.set_members': {
      // Workspace owners retain access independently of project membership.
      // Otherwise, absence from the member set means we were removed. The
      // change feed will deliver this op once and then fall silent for the
      // project — drop everything we have for it locally so the UI doesn't
      // linger on stale state.
      if (s.meId != null && s.myWorkspaceRole !== 'owner' && !op.members.some((m) => m.user_id === s.meId)) {
        const droppedTaskIds = new Set(
          s.tasks.filter((t) => t.project_id === op.project_id).map((t) => t.id),
        );
        const nextProjects = s.projects.filter((p) => p.id !== op.project_id);
        const listFilter = s.listFilter.project_id === op.project_id
          ? { ...s.listFilter, project_id: nextProjects[0]?.id ?? null, tag_ids: [], sprint_filter: 'all' }
          : s.listFilter;
        return {
          projects: nextProjects,
          tasks: s.tasks.filter((t) => t.project_id !== op.project_id),
          tracks: s.tracks.filter((e) => e.project_id !== op.project_id),
          sprints: s.sprints.filter((sp) => sp.project_id !== op.project_id),
          blocks: s.blocks.filter((b) => !droppedTaskIds.has(b.task_id)),
          projectScopeId: s.projectScopeId === op.project_id ? null : s.projectScopeId,
          ...(s.projectScopeId === op.project_id ? { planVersionAt: null, planVersionSeq: null } : {}),
          listFilter,
          openTaskId: s.openTaskId && droppedTaskIds.has(s.openTaskId)
            ? null
            : s.openTaskId,
        };
      }
      // Still a member — just sync the member list. Edge case: if the
      // project isn't in our local state (we were just added and our
      // bootstrap predates the project), the .map below is a no-op.
      // The applyRemoteOp wrapper handles that case and schedules a
      // hydrate after this returns.
      const projects = s.projects.map((p) => p.id === op.project_id ? { ...p, members: op.members } : p);
      return {
        projects,
        tasks: withPrivateTime(s.tasks, s.blocks, projects, s.meId),
        blocks: visibleProjectBlocks(s.blocks, s.tasks, projects, s.meId),
        linkedBlocks: visibleProjectBlocks(s.linkedBlocks, s.tasks, projects, s.meId),
      };
    }
    case 'project.delete': {
      const droppedTaskIds = new Set(
        s.tasks.filter((t) => t.project_id === op.project_id).map((t) => t.id),
      );
      const nextProjects = s.projects.filter((p) => p.id !== op.project_id);
      const listFilter = s.listFilter.project_id === op.project_id
        ? { ...s.listFilter, project_id: nextProjects[0]?.id ?? null, tag_ids: [], sprint_filter: 'all' }
        : s.listFilter;
      return {
        projects: nextProjects,
        tasks: s.tasks.filter((t) => t.project_id !== op.project_id),
        tracks: s.tracks.filter((e) => e.project_id !== op.project_id),
        sprints: s.sprints.filter((sp) => sp.project_id !== op.project_id),
        blocks: s.blocks.filter((b) => !droppedTaskIds.has(b.task_id)),
        projectScopeId: s.projectScopeId === op.project_id ? null : s.projectScopeId,
        ...(s.projectScopeId === op.project_id ? { planVersionAt: null, planVersionSeq: null } : {}),
        listFilter,
        openTaskId: s.openTaskId && droppedTaskIds.has(s.openTaskId)
          ? null
          : s.openTaskId,
        projectModal: s.projectModal && s.projectModal.kind === 'edit' && s.projectModal.id === op.project_id
          ? null
          : s.projectModal,
      };
    }
    case 'workspace.set_members': {
      // Membership change arrived via the change feed. Patch the
      // matching workspace's `members` in place so the editor modal
      // (and anything else reading workspace.members) reflects the new
      // set without a manual reload. The user-channel WS path also
      // calls reloadWorkspaces, but the change-feed delivery is the
      // more deterministic backstop.
      const wid = op.workspace_id as string;
      const next = (op.members as { user_id: string; role: WorkspaceRole }[]) ?? [];
      return {
        workspaces: s.workspaces.map((w) =>
          w.id === wid ? { ...w, members: next } : w,
        ),
      };
    }
    case 'workspace.set_member_role': {
      const wid = op.workspace_id as string;
      const uid = op.user_id as string;
      const role = op.role as WorkspaceRole;
      return {
        workspaces: s.workspaces.map((w) =>
          w.id === wid
            ? { ...w, members: w.members.map((m) => m.user_id === uid ? { ...m, role } : m) }
            : w,
        ),
      };
    }
    default:
      return {};
  }
}

/// Apply a fresh bootstrap response (real or playground) into the store.
/// Called from both hydrate paths so the bootstrap → state derivation
/// (project scope, listFilter defaults, view selection by project
/// count, role lookup) lives in one place.
function applyBootstrap(
  set: (partial: Partial<FiraState>) => void,
  get: () => FiraState,
  data: Bootstrap,
  me: User,
  active: Workspace,
  workspaces: Workspace[],
  playground: boolean,
): void {
  const sameWorkspace = get().activeWorkspaceId === active.id;
  const savedScope = sameWorkspace ? get().projectScopeId : null;
  const projectScopeId = data.projects.some((p) => p.id === savedScope) ? savedScope : null;
  const savedListProject = sameWorkspace ? get().listFilter.project_id : null;
  const firstProject = data.projects[0]?.id ?? null;
  const myMember = active.members.find((m) => m.user_id === me.id);
  set({
    authChecked: true,
    loaded: true,
    error: null,
    playgroundMode: playground,
    users: data.users,
    projects: data.projects,
    tracks: data.tracks,
    sprints: data.sprints,
    tasks: withPrivateTime(data.tasks.map(normalizeTask), data.blocks, data.projects, me.id),
    tags: data.tags ?? [],
    blocks: visibleProjectBlocks(data.blocks, data.tasks, data.projects, me.id),
    goals: data.goals ?? [],
    gcal: data.gcal,
    links: data.links ?? [],
    workspaceInvites: data.workspace_invites ?? [],
    accountBadge: data.settings?.account_badge ?? null,
    theme: data.settings?.theme ?? 'classic',
    gcalConnected: data.settings?.gcal_connected ?? false,
    gcalEmail: data.settings?.gcal_email ?? null,
    gcalLastSyncError: data.settings?.gcal_last_sync_error ?? null,
    jiraConnected: data.jira?.connected ?? false,
    jiraEmail: data.jira?.email ?? null,
    jiraLastSyncError: data.jira?.last_sync_error ?? null,
    jiraAutoSyncNewBlocks: data.jira?.auto_sync_new_blocks ?? false,
    cursor: data.cursor ?? 0,
    planHistoryVersions: Object.fromEntries(data.projects.map((p) => [p.id, data.cursor ?? 0])),
    meId: me.id,
    workspaces,
    activeWorkspaceId: active.id,
    myWorkspaceRole: (myMember?.role ?? 'member') as WorkspaceRole,
    selectedPersonIds: [me.id],
    activePersonId: me.id,
    projectScopeId,
    listFilter: {
      ...get().listFilter,
      project_id: projectScopeId ?? (data.projects.some((p) => p.id === savedListProject) ? savedListProject : firstProject),
      assignee_id: me.id,
      tag_ids: [],
      sprint_filter: 'all',
    },
    // Empty workspace lands on list: that view's empty state has the
    // owner-aware "Create your first project" / "ask an admin" CTA.
    // Calendar can't usefully render with zero projects. Otherwise
    // respect the persisted view preference so a refresh doesn't yank
    // the user out of list back into calendar.
    view: data.projects.length === 0 ? 'list' : get().view,
  });
  // The outbox is kept: what the person did and the server hasn't got is
  // theirs to keep or discard, not the snapshot's. Ops of another
  // workspace stay queued and are sent with that workspace's header.
  set(replayLocalOps(get(), data.cursor ?? 0, active.id));
}

// Calendar overlays behind the "Everywhere" toggle: the linked partner's
// calendar (when a link is accepted) and the opposite-side workspace
// projection (personal when in a team workspace, work when in personal).
// Each loader is silent on failure.
function loadOverlays(get: () => FiraState): Promise<unknown> {
  const s = get();
  const inTeamWorkspace = s.workspaces.find((w) => w.id === s.activeWorkspaceId)?.is_personal === false;
  const hasAcceptedLink = s.links.some((l) => l.status === 'accepted');
  return Promise.all([
    hasAcceptedLink ? s.loadLinkedCalendar() : Promise.resolve(),
    inTeamWorkspace ? s.loadPersonalCalendar() : s.loadWorkCalendar(),
  ]);
}

export const useFira = create<FiraState>()(persist((set, get) => ({
  authChecked: false,
  loaded: false,
  error: null,
  playgroundMode: false,

  users: [],
  projects: [],
  tracks: [],
  sprints: [],
  tasks: [],
  tags: [],
  blocks: [],
  gcal: [],

  outbox: [],
  syncStatus: { kind: 'idle' },
  lastSyncedAt: null,
  bootBuild: null,
  newBuildAvailable: false,
  cursor: 0,
  planHistoryVersions: {},
  appliedOpIds: new Map(),
  ackedOps: [],

  meId: null,
  workspaces: [],
  activeWorkspaceId: null,
  myWorkspaceRole: null,
  workspaceModal: null,
  links: [],
  workspaceInvites: [],
  linkedBlocks: [],
  linkedTasks: [],
  linkedGcal: [],
  showLinked: false,
  personalBlocks: [],
  personalTasks: [],
  showPersonal: false,
  workBlocks: [],
  workTasks: [],
  showWork: false,
  showListTimes: false,
  linkModalOpen: false,
  accountModalOpen: false,
  accountBadge: null,
  theme: 'classic',
  gcalConnected: false,
  gcalEmail: null,
  gcalLastSyncError: null,
  jiraConnected: false,
  jiraEmail: null,
  jiraLastSyncError: null,
  jiraAutoSyncNewBlocks: false,
  view: 'calendar',
  selectedPersonIds: [],
  activePersonId: null,
  weekOffset: 0,
  dayOffset: 0,
  monthOffset: 0,
  projectScopeId: null,
  planWeekOffset: -6,
  planWeekCount: 16,
  planWeekWidth: 'm',
  planShowInbox: true,
  planShowTasks: true,
  planShowRetro: true,
  planShowHistory: false,
  planVersionAt: null,
  planVersionSeq: null,
  goals: [],
  goalModal: null,
  sidebarOpen: false,
  creatingDraft: null,
  projectModal: null,
  toasts: [],
  listFilter: {
    project_id: null,
    track_id: null,
    sprint_filter: 'all',
    status: 'open' as const,
    assignee_id: null,
    assignee_scope: 'all',
    tag_ids: [],
    tag_mode: 'or',
  },
  openTaskId: null,

  hydrate: async () => {
    // Playground reads its bootstrap from the bundled snapshot JSON; real
    // auth fetches from /api/bootstrap. From there the two flows feed
    // identical state shape into `applyBootstrap`, so every downstream
    // component sees the same kind of data regardless of source.
    if (isPlayground()) {
      markPlayground();
      const snap = loadPlaygroundSnapshot();
      // Freeze "now" to the snapshot timestamp BEFORE applying state, so
      // the calendar's first render aligns with the snapshot's week.
      setFrozenNow(snap.snapshot_at);
      setActiveWorkspaceId(snap.workspace.id);
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem('fira:activeWorkspace', snap.workspace.id);
      }
      applyBootstrap(set, get, snap.bootstrap, snap.me, snap.workspace, [snap.workspace], true);
      return;
    }
    setFrozenNow(null);
    try {
      const me: User = await api.me();
      const workspaces = await api.listMyWorkspaces();
      // Per-account view snapshot wins over the legacy single-key
      // workspace pointer. The legacy key (`fira:activeWorkspace`)
      // remains as a fallback for users who had a session before
      // per-account snapshots existed.
      const lastView = loadLastView(me.id);
      const legacyWorkspace = typeof localStorage !== 'undefined'
        ? localStorage.getItem('fira:activeWorkspace')
        : null;
      const fallback = workspaces.find((w) => w.is_personal) ?? workspaces[0];
      const active =
        workspaces.find((w) => w.id === lastView?.workspaceId)
        ?? workspaces.find((w) => w.id === legacyWorkspace)
        ?? fallback;
      if (!active) {
        // Should never happen — every user has a personal workspace.
        set({ authChecked: true, error: 'No workspace available' });
        return;
      }
      setActiveWorkspaceId(active.id);
      const data: Bootstrap = await api.bootstrap();
      applyBootstrap(set, get, data, me, active, workspaces, false);
      // Pull the "Everywhere" overlays (linked account + other
      // workspaces) now that bootstrap has landed. The App-level effects
      // that also load them key off links / activeWorkspaceId, which are
      // persisted — so on a reload they fire against the cached snapshot
      // before bootstrap and never re-fire when bootstrap writes the same
      // values back, leaving the overlays empty until a manual refresh.
      void loadOverlays(get);
      // Restore this account's shared scope and List's last individual
      // project. A deleted or inaccessible project falls back to All.
      if (lastView) {
        const scopeId = data.projects.some((p) => p.id === lastView.projectScopeId)
          ? lastView.projectScopeId : null;
        const listId = scopeId ?? (data.projects.some((p) => p.id === lastView.projectId)
          ? lastView.projectId : data.projects[0]?.id ?? null);
        set((s) => ({
          view: data.projects.length === 0 ? 'list' : lastView.view,
          projectScopeId: scopeId,
          listFilter: { ...s.listFilter, project_id: listId, tag_ids: [], sprint_filter: 'all' },
        }));
      }
    } catch (e) {
      // 401 from /me means the session expired — drop cached data and
      // bounce to login. Anything else (network error, 5xx) is treated as
      // offline: if we have cached state from a previous session we boot
      // into offline mode so the user can keep working until connectivity
      // returns. The 2 s ticker keeps trying syncOutbox() / pollChanges()
      // in the background, so reconnection is automatic.
      if (e instanceof HttpError && e.status === 401) {
        set({
          authChecked: true,
          loaded: false,
          error: null,
          meId: null,
          users: [], projects: [], tracks: [], sprints: [], tasks: [], blocks: [], gcal: [],
          workspaces: [], activeWorkspaceId: null, myWorkspaceRole: null,
          outbox: [], cursor: 0, appliedOpIds: new Map(), ackedOps: [],
        });
        return;
      }
      const cached = get();
      if (cached.meId && cached.activeWorkspaceId && cached.projects.length >= 0) {
        // We have a usable cache. Render the app with whatever was
        // persisted; show the offline state in the sync pill.
        setActiveWorkspaceId(cached.activeWorkspaceId);
        set({
          authChecked: true,
          loaded: true,
          error: null,
          syncStatus: {
            kind: 'offline',
            message: e instanceof Error ? e.message : String(e),
          },
        });
        return;
      }
      set({ authChecked: true, error: e instanceof Error ? e.message : String(e) });
    }
  },

  // Ask the server which SPA build it ships, and compare against what it
  // said when this tab loaded.
  //
  // The first call establishes the baseline rather than asserting one: the
  // bundle can't know its own content hash at build time (it *is* the thing
  // being hashed), so "the build that was live when I loaded" is the honest
  // definition of this tab's version. Cache-Control: no-cache on index.html
  // is what keeps that definition true — without it a browser could boot a
  // cached old bundle against a new server and the baseline would be wrong.
  //
  // Failures are ignored on purpose. This is a nice-to-have running next to
  // the real sync path; a flaky /version must never surface an error to
  // someone whose app is working fine.
  checkBuildVersion: async () => {
    if (get().playgroundMode) return;
    let build: string;
    try {
      ({ build } = await api.version());
    } catch {
      return;
    }
    const known = get().bootBuild;
    if (known === null) {
      set({ bootBuild: build });
      return;
    }
    if (build !== known && !get().newBuildAvailable) {
      syncLog(`new build deployed (${known} → ${build}) — this tab is running old code`);
      set({ newBuildAvailable: true });
    }
  },

  rehydrate: async () => {
    // Lighter than `hydrate`: doesn't re-auth, doesn't re-list workspaces,
    // doesn't touch outbox / appliedOpIds / cursor watermark. Just re-fetches
    // the bootstrap for the active workspace and overlays the data fields.
    // Used by the "refresh" affordance next to the sync pill and by the
    // App-level 5-min interval that compensates for missed WS nudges.
    if (get().playgroundMode || !get().activeWorkspaceId) return;
    try {
      const data = await api.bootstrap();
      set((s) => ({
        users: data.users,
        projects: data.projects,
        projectScopeId: data.projects.some((p) => p.id === s.projectScopeId) ? s.projectScopeId : null,
        listFilter: data.projects.some((p) => p.id === s.listFilter.project_id)
          ? s.listFilter
          : { ...s.listFilter, project_id: data.projects[0]?.id ?? null, tag_ids: [], sprint_filter: 'all' },
        ...(s.projectScopeId && !data.projects.some((p) => p.id === s.projectScopeId)
          ? { planVersionAt: null, planVersionSeq: null } : {}),
        tracks: data.tracks,
        sprints: data.sprints,
        tasks: withPrivateTime(data.tasks.map(normalizeTask), data.blocks, data.projects, s.meId),
        tags: data.tags ?? [],
        blocks: visibleProjectBlocks(data.blocks, data.tasks, data.projects, s.meId),
        gcal: data.gcal,
        links: data.links ?? [],
        workspaceInvites: data.workspace_invites ?? [],
        accountBadge: data.settings?.account_badge ?? null,
        theme: data.settings?.theme ?? 'classic',
        gcalConnected: data.settings?.gcal_connected ?? false,
        gcalEmail: data.settings?.gcal_email ?? null,
        gcalLastSyncError: data.settings?.gcal_last_sync_error ?? null,
        jiraConnected: data.jira?.connected ?? false,
        jiraEmail: data.jira?.email ?? null,
        jiraLastSyncError: data.jira?.last_sync_error ?? null,
        jiraAutoSyncNewBlocks: data.jira?.auto_sync_new_blocks ?? false,
        // Cursor advances to the bootstrap watermark. appliedOpIds is kept:
        // the edits replayed below must not be applied twice when pulled.
        cursor: data.cursor ?? s.cursor,
        // Bootstrap can skip unseen feed rows; check cached revision lists
        // conservatively in this recovery path, using incremental requests.
        planHistoryVersions: data.cursor !== undefined && data.cursor !== s.cursor
          ? Object.fromEntries(data.projects.map((p) => [p.id, data.cursor])) : s.planHistoryVersions,
        lastSyncedAt: Date.now(),
      }));
      // Same as after a full bootstrap: the person's own edits that the
      // snapshot doesn't have go back on top of it.
      set((s) => s.activeWorkspaceId ? replayLocalOps(s, s.cursor, s.activeWorkspaceId) : {});
    } catch {
      // Silent — same posture as pollChanges. The next tick (or the
      // user's next manual refresh click) retries.
    }

    // Fan out to the side surfaces so a refresh click really means
    // "give me everything fresh", not just the active-workspace
    // bootstrap. Each helper is already idempotent and gated on its
    // own preconditions (link accepted, personal overlay applicable,
    // etc.) so calling them all unconditionally is safe.
    await Promise.all([
      get().reloadWorkspaces(),
      get().reloadLinks(),
      get().reloadWorkspaceInvites(),
      loadOverlays(get),
    ]);
  },

  enterPlayground: () => {
    // The Login button calls this to flip the flag and reload. After
    // reload, hydrate() sees `isPlayground()` and routes through the
    // shared bootstrap apply path. Implemented as flag-then-reload (not
    // an inline state poke) so the playground entry point goes through
    // the exact same code path as a "user already in playground" reload.
    markPlayground();
    window.location.assign('/');
  },

  switchWorkspace: async (id) => {
    const ws = get().workspaces.find((w) => w.id === id);
    if (!ws) return;
    const me = get().users.find((u) => u.id === get().meId);
    if (!me) return;
    setActiveWorkspaceId(id);
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem('fira:activeWorkspace', id);
    }
    // Re-bootstrap into the new workspace's data. We could try to be clever
    // and merge, but it's simpler and safer to re-fetch — the state shape
    // mirrors a fresh hydrate. Overlay caches that are per-workspace get
    // dropped here so a stale projection doesn't leak into the new context;
    // the App-level effects refetch them after applyBootstrap lands.
    //
    // Every *toggle* resets too, not just the caches — including showLinked,
    // whose overlay isn't workspace-scoped but whose flag is half of what
    // the calendar's "this one / everywhere" segment reads. Leaving it on
    // while showPersonal/showWork reset landed the new workspace in a
    // half-on state: the segment lit "this one" (not all sources on) while
    // the linked account's blocks still rendered over it.
    set({
      loaded: false,
      linkedBlocks: [],
      linkedTasks: [],
      linkedGcal: [],
      showLinked: false,
      personalBlocks: [],
      personalTasks: [],
      showPersonal: false,
      workBlocks: [],
      workTasks: [],
      showWork: false,
      // Clear the outgoing workspace's goals and scope before loading
      // the new workspace. Its views start at All projects.
      goals: [],
      projectScopeId: null,
      planVersionAt: null,
      planVersionSeq: null,
    });
    const data = await api.bootstrap();
    applyBootstrap(set, get, data, me, ws, get().workspaces, get().playgroundMode);
    void loadOverlays(get);
  },

  reloadWorkspaces: async () => {
    if (get().playgroundMode) return;
    const fresh = await api.listMyWorkspaces();
    const meId = get().meId;
    const activeId = get().activeWorkspaceId;
    const stillActive = activeId != null && fresh.some((w) => w.id === activeId);
    if (activeId != null && !stillActive) {
      // The active workspace is no longer in our list (deleted or we got
      // removed). Bounce to a fallback before any further reads fail.
      const fallback = fresh.find((w) => w.is_personal) ?? fresh[0];
      if (fallback) {
        // Pre-set workspaces so switchWorkspace can find the fallback row.
        set({ workspaces: fresh });
        await get().switchWorkspace(fallback.id);
        return;
      }
    }
    set((s) => {
      const active = stillActive ? fresh.find((w) => w.id === activeId) ?? null : null;
      const role: WorkspaceRole | null = active && meId
        ? ((active.members.find((m) => m.user_id === meId)?.role ?? 'member') as WorkspaceRole)
        : s.myWorkspaceRole;
      return { workspaces: fresh, myWorkspaceRole: role };
    });
  },

  createWorkspace: async (title) => {
    const playground = get().playgroundMode;
    const meId = get().meId;
    const ws: Workspace = playground
      ? {
          id: crypto.randomUUID(),
          title,
          is_personal: false,
          jira_site_url: null,
          members: meId ? [{ user_id: meId, role: 'owner' }] : [],
        }
      : await api.createWorkspace(title);
    set((s) => ({ workspaces: [...s.workspaces, ws] }));
    await get().switchWorkspace(ws.id);
    return ws;
  },

  renameWorkspace: async (id, title, jiraSiteUrl) => {
    const playground = get().playgroundMode;
    const existing = get().workspaces.find((w) => w.id === id);
    const ws: Workspace = playground && existing
      ? { ...existing, title, ...(jiraSiteUrl !== undefined ? { jira_site_url: jiraSiteUrl } : {}) }
      : await api.renameWorkspace(id, title, jiraSiteUrl);
    set((s) => ({ workspaces: s.workspaces.map((w) => w.id === id ? ws : w) }));
    return ws;
  },

  setWorkspaceMembers: async (id, members) => {
    const playground = get().playgroundMode;
    const existing = get().workspaces.find((w) => w.id === id);
    const ws: Workspace = playground && existing
      ? { ...existing, members }
      : await api.setWorkspaceMembers(id, members);
    const meId = get().meId;
    set((s) => ({
      workspaces: s.workspaces.map((w) => w.id === id ? ws : w),
      myWorkspaceRole: id === s.activeWorkspaceId
        ? ((ws.members.find((m) => m.user_id === meId)?.role ?? 'member') as WorkspaceRole)
        : s.myWorkspaceRole,
    }));
    return ws;
  },

  deleteWorkspace: async (id) => {
    const { playgroundMode, workspaces, activeWorkspaceId } = get();
    const target = workspaces.find((w) => w.id === id);
    if (!target) return;
    if (target.is_personal) {
      throw new Error("Personal workspaces can't be deleted.");
    }
    // Pick the fallback up front so we know we have somewhere to land, but
    // do NOT switch yet — switchWorkspace flips the x-workspace-id header,
    // and the server's delete handler requires that header to match the
    // workspace being deleted (owner-of-this-workspace check).
    const needsSwitch = activeWorkspaceId === id;
    const fallback = needsSwitch
      ? (workspaces.find((w) => w.id !== id && w.is_personal)
        ?? workspaces.find((w) => w.id !== id))
      : null;
    if (needsSwitch && !fallback) {
      throw new Error('No other workspace to switch to.');
    }
    if (!playgroundMode) await api.deleteWorkspace(id);
    if (needsSwitch && fallback) {
      await get().switchWorkspace(fallback.id);
    }
    // Local cleanup. Other clients learn about this through the user-channel
    // WS nudge (see workspaces::delete on the server) and reconcile via
    // reloadWorkspaces — there is no workspace-scoped op for this event.
    set((s) => ({
      workspaces: s.workspaces.filter((w) => w.id !== id),
      workspaceModal: s.workspaceModal && s.workspaceModal.kind === 'edit' && s.workspaceModal.id === id
        ? null
        : s.workspaceModal,
    }));
  },

  setWorkspaceMemberRole: async (id, userId, role) => {
    const playground = get().playgroundMode;
    const existing = get().workspaces.find((w) => w.id === id);
    const ws: Workspace = playground && existing
      ? {
          ...existing,
          members: existing.members.map((m) => m.user_id === userId ? { ...m, role } : m),
        }
      : await api.setWorkspaceMemberRole(id, userId, role);
    const meId = get().meId;
    set((s) => ({
      workspaces: s.workspaces.map((w) => w.id === id ? ws : w),
      myWorkspaceRole: id === s.activeWorkspaceId && userId === meId
        ? role
        : s.myWorkspaceRole,
    }));
    return ws;
  },

  removeWorkspaceMember: async (id, userId) => {
    const playground = get().playgroundMode;
    const existing = get().workspaces.find((w) => w.id === id);
    const ws: Workspace = playground && existing
      ? {
          ...existing,
          members: existing.members.filter((m) => m.user_id !== userId),
        }
      : await api.removeWorkspaceMember(id, userId);
    set((s) => ({
      workspaces: s.workspaces.map((w) => w.id === id ? ws : w),
    }));
    return ws;
  },

  loadWorkspaceUsers: async (id) => {
    if (get().playgroundMode) return;
    const all = await api.listWorkspaceUsers(id);
    set((s) => {
      const byId = new Map(s.users.map((u) => [u.id, u]));
      for (const u of all) byId.set(u.id, u);
      return { users: Array.from(byId.values()).sort((a, b) => a.name.localeCompare(b.name)) };
    });
  },

  openCreateWorkspace: () => set({ workspaceModal: { kind: 'new' } }),
  openEditWorkspace: (id) => set({ workspaceModal: { kind: 'edit', id } }),
  closeWorkspaceModal: () => set({ workspaceModal: null }),

  logout: async () => {
    // Playground "logout" is just an exit — there's no session to invalidate
    // server-side. Clear the flag so the next visit starts fresh on the
    // login screen.
    if (get().playgroundMode) {
      clearPlayground();
    } else {
      try { await api.logout(); } catch { /* best-effort */ }
    }
    // Drop the persisted snapshot so the next user's reload doesn't see
    // the previous session's projects/tasks. Hard reload after.
    await clearPersistedStore();
    window.location.assign('/');
  },

  switchToAccount: async (user_id) => {
    // Surface failure: if the server has no live session for that user
    // (group expired, sibling logged out from another device), the
    // caller should fall back to the OAuth flow rather than silently
    // reload onto the same account.
    await api.switchAccount(user_id);
    await clearPersistedStore();
    // Also drop the per-user "last active workspace" — the next user
    // has a different set of workspaces, so reusing the previous id
    // can briefly route through `fallback` and flicker.
    try { localStorage.removeItem('fira:activeWorkspace'); } catch { /* private mode */ }
    window.location.assign('/');
  },

  signOutEverywhere: async () => {
    if (get().playgroundMode) {
      clearPlayground();
    } else {
      try { await api.signOutEverywhere(); } catch { /* best-effort */ }
    }
    await clearPersistedStore();
    try { localStorage.removeItem('fira:activeWorkspace'); } catch { /* private mode */ }
    window.location.assign('/');
  },

  syncOutbox: async () => {
    const { outbox, syncStatus, playgroundMode } = get();
    if (syncStatus.kind === 'syncing') return;
    // Playground: there's no server. Mutations have already been applied
    // locally via pushOp; just clear the queue so the sync pill stays clean.
    if (playgroundMode) {
      if (outbox.length > 0) {
        set({ outbox: [], syncStatus: { kind: 'idle' }, lastSyncedAt: Date.now() });
      }
      return;
    }
    // Server-rejected ops block the queue: auto-sync stops until the user
    // resolves them via the SyncPill (Retry / Discard). Network failures
    // are different — that path puts ops back to 'queued' and keeps trying.
    if (outbox.some((o) => o.status === 'error')) return;
    // One workspace per request, sent with the header of the workspace the
    // ops were made in: after a switch, the old workspace's ops still go
    // to the old workspace. Oldest first, so ops keep their order.
    const firstQueued = outbox.find((o) => o.status === 'queued');
    if (!firstQueued) return;
    const batchWorkspace = firstQueued.workspace_id ?? get().activeWorkspaceId;
    const batch = outbox
      .filter((o) => o.status === 'queued' && (o.workspace_id ?? get().activeWorkspaceId) === batchWorkspace)
      .slice(0, SYNC_BATCH_SIZE);

    const batchIds = new Set(batch.map((o) => o.op_id));
    set((s) => ({
      syncStatus: { kind: 'syncing' },
      outbox: s.outbox.map((o) => batchIds.has(o.op_id) ? { ...o, status: 'syncing' as const } : o),
    }));

    try {
      const { results } = await api.postOps(batch, batchWorkspace);
      const byId = new Map(results.map((r) => [r.op_id, r]));
      const errored: UUID[] = [];
      let firstError: string | null = null;
      // Accepted ops are remembered with their seq until their row is
      // pulled, so a snapshot taken before them can be corrected. Without
      // a seq (an older server) the op's id leaves appliedOpIds instead:
      // its row is then applied when pulled, as it was before.
      const acked: AckedOp[] = [];
      const noSeq: string[] = [];
      for (const o of batch) {
        const r = byId.get(o.op_id);
        if (r?.status !== 'ok') continue;
        if (typeof r.seq === 'number') acked.push({ op: o, seq: r.seq, at: Date.now() });
        else noSeq.push(o.op_id);
      }
      set((s) => ({
        ackedOps: [...s.ackedOps, ...acked],
        ...(noSeq.length > 0 ? {
          appliedOpIds: new Map([...s.appliedOpIds].filter(([id]) => !noSeq.includes(id))),
        } : {}),
        outbox: s.outbox
          // Drop ops the server accepted; keep + flag the ones it rejected.
          // Ops that weren't part of this batch pass through untouched.
          .map((o) => {
            const r = byId.get(o.op_id);
            if (!r) return o;
            if (r.status === 'ok') return null;
            errored.push(o.op_id);
            if (!firstError) firstError = r.error ?? 'unknown error';
            return { ...o, status: 'error' as const };
          })
          .filter((o): o is Op => o !== null),
      }));
      if (errored.length > 0) {
        set({
          syncStatus: { kind: 'error', message: firstError ?? 'sync error', failedOpIds: errored },
        });
        // Surface the actual server message — the SyncPill counter alone
        // doesn't tell the user *why* the op was rejected.
        const fe: string = firstError ?? 'sync error';
        const summary = errored.length > 1
          ? `${errored.length} ops failed: ${fe}`
          : `Sync failed: ${fe}`;
        get().showToast(summary);
      } else {
        set({ syncStatus: { kind: 'idle' }, lastSyncedAt: Date.now() });
        // If the user retried failed ops and they just succeeded, the
        // queue is finally clean — same drain trigger as the discard path.
        if (syncStatus.kind === 'error') resyncIfDrained(get);
      }
    } catch (e) {
      // Network / 5xx — put the batch back to 'queued' for the next tick.
      const msg = e instanceof Error ? e.message : String(e);
      set((s) => ({
        syncStatus: { kind: 'offline', message: msg },
        outbox: s.outbox.map((o) =>
          batchIds.has(o.op_id) ? { ...o, status: 'queued' as const } : o,
        ),
      }));
    }
  },

  retryOp: (op_id) => set((s) => {
    const remaining = s.outbox.map((o) =>
      o.op_id === op_id && o.status === 'error' ? { ...o, status: 'queued' as const } : o,
    );
    const stillFailed = (s.syncStatus.kind === 'error'
      ? s.syncStatus.failedOpIds.filter((x) => x !== op_id)
      : []);
    return {
      outbox: remaining,
      syncStatus: stillFailed.length > 0
        ? { ...s.syncStatus as Extract<SyncStatus, { kind: 'error' }>, failedOpIds: stillFailed }
        : { kind: 'idle' as const },
    };
  }),

  discardOp: (op_id) => {
    set((s) => {
      const remaining = s.outbox.filter((o) => o.op_id !== op_id);
      const stillFailed = (s.syncStatus.kind === 'error'
        ? s.syncStatus.failedOpIds.filter((x) => x !== op_id)
        : []);
      return {
        outbox: remaining,
        syncStatus: stillFailed.length > 0
          ? { ...s.syncStatus as Extract<SyncStatus, { kind: 'error' }>, failedOpIds: stillFailed }
          : { kind: 'idle' as const },
      };
    });
    resyncIfDrained(get);
  },

  retryAllFailed: () => set((s) => ({
    outbox: s.outbox.map((o) => o.status === 'error' ? { ...o, status: 'queued' as const } : o),
    syncStatus: { kind: 'idle' as const },
  })),

  discardAllFailed: () => {
    set((s) => ({
      outbox: s.outbox.filter((o) => o.status !== 'error'),
      syncStatus: { kind: 'idle' as const },
    }));
    resyncIfDrained(get);
  },

  pollChanges: async () => {
    if (get().playgroundMode) return;
    // At most one pull in flight — overlapping callers would race on the
    // same stale cursor and re-apply identical rows.
    if (changesPollInFlight) return;
    changesPollInFlight = true;
    try {
      const { cursor, activeWorkspaceId, appliedOpIds, applyRemoteOp } = get();
      let resp;
      try {
        resp = await api.getChanges(cursor);
      } catch {
        // Pull failures are silent — the existing syncStatus already
        // reflects server reachability through the push side.
        return;
      }
      if (get().activeWorkspaceId !== activeWorkspaceId) return;
      const historyVersions = { ...get().planHistoryVersions };
      let historyChanged = false;
      for (const entry of resp.ops) {
        // Include our own acknowledged writes, even when their entity echo is skipped.
        if (entry.project_id && PLAN_HISTORY_KINDS.has(entry.kind)) {
          historyVersions[entry.project_id] = entry.seq;
          historyChanged = true;
        }
        // Read the live map: ops pushed while this request was in flight
        // are ours too, and applying their rows again would put an older
        // value over a newer local edit (a block jumping back mid-resize).
        if (get().appliedOpIds.has(entry.op_id)) continue;
        applyRemoteOp(entry);
      }
      // GC: drop appliedOpIds entries older than the TTL. After this much
      // wallclock time, any echo that was going to come back already did.
      const now = Date.now();
      const trimmed = new Map(appliedOpIds);
      let didTrim = false;
      for (const [id, ts] of trimmed) {
        if (now - ts > APPLIED_TTL_MS) { trimmed.delete(id); didTrim = true; }
      }
      set((s) => ({
        cursor: resp.cursor,
        ...(historyChanged ? { planHistoryVersions: historyVersions } : {}),
        // Merge rather than overwrite: ops pushed while this pull was in
        // flight added their ids, and losing them would apply our own
        // edits a second time when their rows arrive.
        appliedOpIds: didTrim
          ? new Map([...s.appliedOpIds].filter(([id]) => trimmed.has(id) || !appliedOpIds.has(id)))
          : s.appliedOpIds,
        ackedOps: s.ackedOps.filter((a) => now - a.at <= APPLIED_TTL_MS),
      }));
    } finally {
      changesPollInFlight = false;
    }
  },

  applyRemoteOp: (entry) => {
    // Dispatch on payload kind. Create kinds upsert (no-op if id exists),
    // update kinds patch in place, delete kinds tolerate the row being gone.
    const op = entry.payload as AnyOpKind;
    // "Newly added to a project I don't have" — detect before the
    // patch (so we can compare against pre-state) and schedule a
    // hydrate after. The patch itself is a no-op for an unknown
    // project; without the hydrate the new project never appears.
    let needHydrate = false;
    if (op.kind === 'project.set_members') {
      const meId = get().meId;
      const project = get().projects.find((p) => p.id === op.project_id);
      const previousRole = project?.members.find((m) => m.user_id === meId)?.role;
      const nextRole = op.members.find((m) => m.user_id === meId)?.role;
      if (nextRole && (!project || previousRole !== nextRole)) needHydrate = true;
    }
    set((s) => applyOpToState(s, op));
    set((s) => {
      const next = new Map(s.appliedOpIds);
      next.set(entry.op_id, Date.now());
      return { appliedOpIds: next };
    });
    if (needHydrate) {
      window.setTimeout(() => {
        void get().rehydrate().then(() => get().loadLinkedCalendar());
      }, 0);
    }
  },

  setView: (v, projectId) => {
    if (projectId) get().setProjectScope(projectId);
    set({ view: v });
  },
  addPerson: (id) => set((s) => ({
    selectedPersonIds: s.selectedPersonIds.includes(id)
      ? s.selectedPersonIds
      : [...s.selectedPersonIds, id],
    activePersonId: id,
  })),
  removePerson: (id) => set((s) => {
    const next = s.selectedPersonIds.filter((x) => x !== id);
    let active = s.activePersonId;
    if (active === id) {
      // Fall back to the closest remaining person, preferring me.
      const idx = s.selectedPersonIds.indexOf(id);
      active = next[Math.min(idx, next.length - 1)]
        ?? (s.meId && next.includes(s.meId) ? s.meId : next[0] ?? null);
    }
    return { selectedPersonIds: next, activePersonId: active };
  }),
  setActivePerson: (id) => set((s) => ({
    activePersonId: id,
    selectedPersonIds: s.selectedPersonIds.includes(id)
      ? s.selectedPersonIds
      : [...s.selectedPersonIds, id],
  })),
  setWeekOffset: (offset) => set({ weekOffset: offset }),
  setDayOffset: (offset) => set({ dayOffset: offset }),
  setMonthOffset: (offset) => set({ monthOffset: offset }),
  setProjectScope: (id) => set((s) => {
    if (id !== null && !s.projects.some((p) => p.id === id)) return {};
    return {
      projectScopeId: id,
      listFilter: id === null ? s.listFilter : {
        ...s.listFilter, project_id: id,
        ...(id !== s.listFilter.project_id ? { tag_ids: [], sprint_filter: 'all' } : {}),
      },
      ...(id !== s.projectScopeId ? { planVersionAt: null, planVersionSeq: null } : {}),
    };
  }),

  createGoal: (input) => {
    const name = input.name.trim();
    if (!name) return null;
    const goal: Goal = {
      id: crypto.randomUUID(),
      name,
      cadence: input.cadence,
      direction: input.direction,
      target_min: input.target_min,
      project_id: input.project_id,
      tag_id: input.tag_id,
      task_id: input.task_id,
      sort_key: input.sort_key ?? 'M',
    };
    set((s) => ({
      goals: [...s.goals, goal],
      ...pushOp(s, { kind: 'goal.create', goal }),
    }));
    return goal.id;
  },

  updateGoal: (goal) => set((s) => ({
    goals: s.goals.map((g) => g.id === goal.id ? goal : g),
    ...pushOp(s, { kind: 'goal.update', goal }),
  })),

  deleteGoal: (goalId) => set((s) => ({
    goals: s.goals.filter((g) => g.id !== goalId),
    ...pushOp(s, { kind: 'goal.delete', goal_id: goalId }),
  })),

  openGoalModal: (id) => set({ goalModal: { id } }),
  closeGoalModal: () => set({ goalModal: null }),
  setSidebarOpen: (open) => set({ sidebarOpen: open }),
  setListFilter: (patch) => set((s) => {
    const switchingProject = patch.project_id != null
      && patch.project_id !== s.listFilter.project_id;
    return {
      ...(patch.project_id != null ? {
        projectScopeId: patch.project_id,
        ...(patch.project_id !== s.projectScopeId ? { planVersionAt: null, planVersionSeq: null } : {}),
      } : {}),
      listFilter: {
        ...s.listFilter,
        ...patch,
        ...(switchingProject && patch.tag_ids === undefined ? { tag_ids: [], sprint_filter: 'all' } : {}),
      },
    };
  }),
  openTask: (id) => set({ openTaskId: id, creatingDraft: id ? null : get().creatingDraft }),
  openTaskByDeepLink: async (workspaceId, taskId) => {
    // Switch workspace first when the link points at one we're not in but
    // belong to — switchWorkspace re-bootstraps that workspace's tasks so
    // the lookup below can find the target. Unknown/foreign workspace ids
    // fall through to the not-found toast.
    if (workspaceId && workspaceId !== get().activeWorkspaceId) {
      const ws = get().workspaces.find((w) => w.id === workspaceId);
      if (ws) {
        try {
          await get().switchWorkspace(workspaceId);
        } catch {
          get().showToast("Couldn't open that task — failed to load its workspace.", 'error');
          return;
        }
      }
    }
    const task = get().tasks.find((t) => t.id === taskId);
    if (!task) {
      get().showToast(
        "That task link couldn't be opened — it may have been deleted, or you may not have access.",
        'error',
      );
      return;
    }
    // Align the list behind the modal to the task's project so closing the
    // modal leaves the user in the right context.
    if (get().listFilter.project_id !== task.project_id
        && get().projects.some((p) => p.id === task.project_id)) {
      get().setListFilter({ project_id: task.project_id });
    }
    get().openTask(taskId);
  },
  openCreate: (initial) => set((s) => ({
    creatingDraft: {
      // No fallback to the active list filter or the first project: the
      // Draft button should make the caller pick explicitly. Easy
      // mis-targeting otherwise — you draft "from Atlas" and it lands in
      // Atlas before you even glance at the project field.
      project_id: initial?.project_id ?? null,
      section: initial?.section ?? 'now',
      assignee_id: initial?.assignee_id ?? s.meId,
      block: initial?.block ?? null,
    },
    openTaskId: null,
  })),
  closeCreate: () => set({ creatingDraft: null }),
  openCreateProject: () => set({ projectModal: { kind: 'new' } }),
  openEditProject: (id) => set({ projectModal: { kind: 'edit', id } }),
  closeProjectModal: () => set({ projectModal: null }),

  showToast: (message, kind = 'error') => {
    const id = crypto.randomUUID();
    set((s) => ({ toasts: [...s.toasts, { id, kind, message }] }));
    // Auto-dismiss errors after 6s, info after 3s. Keep them clickable for
    // immediate dismissal in the meantime (handled by the Toasts component).
    const ttl = kind === 'error' ? 6000 : 3000;
    window.setTimeout(() => {
      set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
    }, ttl);
  },
  dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),

  reloadLinks: async () => {
    if (get().playgroundMode) return;
    try {
      const fresh = await api.listLinks();
      const accepted = fresh.find((l) => l.status === 'accepted');
      const hadAccepted = get().links.some((l) => l.status === 'accepted');
      set({ links: fresh });
      // Refresh the partner overlay if we became linked or stayed
      // linked. If the link disappeared, drop the cached overlay so a
      // stale partner snapshot can't leak after unlink.
      if (accepted) {
        await get().loadLinkedCalendar();
      } else if (hadAccepted) {
        set({ linkedBlocks: [], linkedTasks: [], linkedGcal: [], showLinked: false });
      }
    } catch {
      // Silent — same posture as pollChanges. The next user-channel
      // nudge or a manual modal-open will retry.
    }
  },

  requestLink: async (email) => {
    const link = await api.createLink(email);
    set((s) => ({ links: [...s.links.filter((l) => l.id !== link.id), link] }));
  },

  acceptLink: async (id) => {
    const link = await api.acceptLink(id);
    set((s) => ({ links: s.links.map((l) => l.id === id ? link : l) }));
    await get().loadLinkedCalendar();
  },

  cancelLink: async (id) => {
    await api.deleteLink(id);
    set((s) => ({
      links: s.links.filter((l) => l.id !== id),
      linkedBlocks: [],
      linkedTasks: [],
      linkedGcal: [],
      showLinked: false,
    }));
  },

  // ── workspace invites ─────────────────────────────────────────────
  // Mirrors the link actions: a single fetch refreshes the full pending
  // set; the WS user channel triggers reload on every state change so
  // both ends stay in sync without polling. Resolved invites (accepted /
  // declined / cancelled) drop out of the bootstrap query, so reload
  // also clears stale rows.
  reloadWorkspaceInvites: async () => {
    if (get().playgroundMode) return;
    try {
      const fresh = await api.listInvites();
      set({ workspaceInvites: fresh });
    } catch {
      // Silent — same posture as reloadLinks.
    }
  },

  inviteToWorkspace: async (workspace_id, email, role) => {
    const inv = await api.createInvite(workspace_id, email, role);
    set((s) => ({
      workspaceInvites: [
        ...s.workspaceInvites.filter((i) => i.id !== inv.id),
        inv,
      ],
    }));
  },

  cancelWorkspaceInvite: async (id) => {
    await api.cancelInvite(id);
    set((s) => ({
      workspaceInvites: s.workspaceInvites.filter((i) => i.id !== id),
    }));
  },

  acceptWorkspaceInvite: async (id) => {
    // Capture the invite's workspace_id before it disappears from the
    // local list — we need it to switch the user into the joined
    // workspace once acceptance commits. Without this the user lands
    // on their personal workspace and has to manually pick the new one
    // from the switcher.
    const invite = get().workspaceInvites.find((i) => i.id === id);
    const targetWorkspaceId = invite?.workspace_id ?? null;
    await api.acceptInvite(id);
    set((s) => ({
      workspaceInvites: s.workspaceInvites.filter((i) => i.id !== id),
    }));
    // Pull a fresh workspace list so the new workspace appears in the
    // switcher, then jump into it. switchWorkspace handles the
    // bootstrap re-load and active-workspace persistence.
    await get().reloadWorkspaces();
    if (targetWorkspaceId) {
      try {
        await get().switchWorkspace(targetWorkspaceId);
      } catch {
        // Switch failed — leave the user where they are; they can pick
        // the new workspace from the switcher manually.
      }
    }
  },

  declineWorkspaceInvite: async (id) => {
    await api.declineInvite(id);
    set((s) => ({
      workspaceInvites: s.workspaceInvites.filter((i) => i.id !== id),
    }));
  },

  loadLinkedCalendar: async () => {
    if (get().playgroundMode) return;
    try {
      const data = await api.linkedCalendar();
      set({
        linkedBlocks: visibleProjectBlocks(data.blocks, get().tasks, get().projects, get().meId),
        linkedTasks: data.tasks,
        linkedGcal: data.gcal,
      });
    } catch {
      // No-op — most likely "no accepted link", which can happen if a
      // partner unlinked between our state read and the request. The
      // overlay gets cleared when reloadLinks notices the change.
    }
  },

  setShowLinked: (v) => set({ showLinked: v }),
  setShowListTimes: (v) => set({ showListTimes: v }),

  loadPersonalCalendar: async () => {
    if (get().playgroundMode) return;
    try {
      const data = await api.personalCalendar();
      set({ personalBlocks: data.blocks, personalTasks: data.tasks });
    } catch {
      // Silent — same posture as loadLinkedCalendar.
    }
  },
  setShowPersonal: (v) => set({ showPersonal: v }),

  loadWorkCalendar: async () => {
    if (get().playgroundMode) return;
    try {
      const data = await api.workCalendar();
      set({ workBlocks: data.blocks, workTasks: data.tasks });
    } catch {
      // Silent — same posture as loadPersonalCalendar.
    }
  },
  setShowWork: (v) => set({ showWork: v }),
  openLinkModal: () => set({ linkModalOpen: true }),
  closeLinkModal: () => set({ linkModalOpen: false }),
  openAccountModal: () => set({ accountModalOpen: true }),
  closeAccountModal: () => set({ accountModalOpen: false }),
  setAccountBadge: (b) => {
    // Optimistic local update. In playground mode the in-memory store
    // is the only persistence layer, so we stop there. Otherwise PATCH
    // /me/settings; on failure revert and surface a toast.
    const prev = get().accountBadge;
    set({ accountBadge: b });
    if (get().playgroundMode) return;
    void api.patchMySettings({ account_badge: b }).catch((e) => {
      set({ accountBadge: prev });
      const msg = e instanceof Error ? e.message : 'Failed to save badge';
      get().showToast(msg);
    });
  },
  setTheme: (t) => {
    const prev = get().theme;
    set({ theme: t });
    if (get().playgroundMode) return;
    void api.patchMySettings({ theme: t }).catch((e) => {
      set({ theme: prev });
      const msg = e instanceof Error ? e.message : 'Failed to save theme';
      get().showToast(msg);
    });
  },
  disconnectGcal: async () => {
    if (get().playgroundMode) return;
    try {
      await api.disconnectGcal();
      // Server already cleared the cached events; mirror that locally
      // so the calendar drops them immediately.
      set({ gcalConnected: false, gcalEmail: null, gcalLastSyncError: null, gcal: [] });
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Failed to disconnect';
      get().showToast(msg);
    }
  },
  connectJira: async (email, apiToken) => {
    if (get().playgroundMode) return;
    // Let the error bubble — the form needs it to show "Jira auth
    // failed: ..." inline rather than as a toast the user might miss.
    const res = await api.connectJira(email, apiToken);
    set({
      jiraConnected: res.connected,
      jiraEmail: res.email,
      jiraLastSyncError: null,
      jiraAutoSyncNewBlocks: res.auto_sync_new_blocks,
    });
  },
  disconnectJira: async () => {
    if (get().playgroundMode) return;
    try {
      await api.disconnectJira();
      set({
        jiraConnected: false,
        jiraEmail: null,
        jiraLastSyncError: null,
        jiraAutoSyncNewBlocks: false,
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Failed to disconnect';
      get().showToast(msg);
    }
  },
  setJiraAutoSync: async (enabled) => {
    if (get().playgroundMode) return;
    // Optimistic — this is a plain preference flip, not a Jira API call,
    // so there's nothing worth waiting on round-trip before reflecting it.
    set({ jiraAutoSyncNewBlocks: enabled });
    try {
      await api.setJiraAutoSync(enabled);
    } catch (e) {
      set({ jiraAutoSyncNewBlocks: !enabled });
      const msg = e instanceof Error ? e.message : 'Failed to update auto-sync setting';
      get().showToast(msg);
    }
  },
  // Not available in playground — both hit the real Jira API through the
  // server, and there's nothing sensible to fake for "does this key exist
  // on your Jira site" or "here are your epics".
  resolveJiraProject: (key) => api.resolveJiraProject(key),
  listJiraEpics: (projectKey) => api.listJiraEpics(projectKey),
  pushTaskToJira: async (taskId, epicKey) => {
    const res = await api.pushTaskToJira(taskId, epicKey);
    set((s) => ({
      tasks: s.tasks.map((t) => t.id === taskId
        ? { ...t, external_id: res.external_id, external_url: res.external_url }
        : t),
    }));
  },
  // Single-click action, no extra input needed (unlike the task push's
  // epic picker) — logs against whatever Jira issue the task is already
  // linked to. Catches its own errors: sets jira_sync_error locally so the
  // row's status indicator reflects it immediately, same field the
  // background resync (server-side, after block.update) would set via a
  // synthesized op if this were a later resync instead of the first push.
  pushBlockToJira: async (blockId) => {
    try {
      const res = await api.pushBlockToJira(blockId);
      set((s) => ({
        blocks: s.blocks.map((b) => b.id === blockId
          ? { ...b, jira_worklog_id: res.jira_worklog_id, jira_sync_error: null }
          : b),
      }));
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Failed to log to Jira';
      set((s) => ({
        blocks: s.blocks.map((b) => b.id === blockId ? { ...b, jira_sync_error: msg } : b),
      }));
      get().showToast(msg);
    }
  },

  addProject: async (input) => {
    // Project create is rare and deliberate — a synchronous round-trip is
    // fine and avoids the "appears in sidebar then vanishes on error" jank
    // that an outbox-style optimistic insert would cause.
    const { playgroundMode, activeWorkspaceId, meId } = get();
    const project: Project = playgroundMode
      ? {
          id: crypto.randomUUID(),
          workspace_id: activeWorkspaceId ?? '',
          title: input.title,
          icon: input.icon,
          color: input.color,
          source: 'local',
          description: null,
          external_url_template: null,
          jira_project_key: null,
          members: meId ? [{ user_id: meId, role: 'owner' }] : [],
        }
      : await api.createProject(input);
    set((s) => {
      // Dedupe: the server's `project.create` synthesized op can race
      // back via the WS nudge path (pg_notify → pollChanges →
      // applyRemoteOp) before this REST response resolves. If
      // applyRemoteOp wins, the project is already in `s.projects`;
      // appending again would mint a duplicate React key (same id, two
      // entries) and the list renders blank until reload. Match the
      // pattern every other create handler already uses.
      const exists = s.projects.some((p) => p.id === project.id);
      return {
        projects: exists
          ? s.projects
          : [...s.projects, project].sort((a, b) => a.title.localeCompare(b.title)),
        projectScopeId: project.id,
        planVersionAt: null,
        planVersionSeq: null,
        // Switch into the new project's list so the user lands
        // somewhere useful instead of an empty calendar.
        view: 'list',
        listFilter: { ...s.listFilter, project_id: project.id, tag_ids: [], sprint_filter: 'all' },
        projectModal: null,
      };
    });
    return project;
  },

  updateProject: async (id, patch) => {
    const playground = get().playgroundMode;
    const existing = get().projects.find((p) => p.id === id);
    const updated: Project = playground && existing
      ? {
          ...existing,
          ...(patch.title !== undefined ? { title: patch.title } : {}),
          ...(patch.icon !== undefined ? { icon: patch.icon } : {}),
          ...(patch.color !== undefined ? { color: patch.color } : {}),
          ...(patch.external_url_template !== undefined
            ? { external_url_template: patch.external_url_template }
            : {}),
          ...(patch.jira_project_key !== undefined
            ? { jira_project_key: patch.jira_project_key }
            : {}),
        }
      : await api.updateProject(id, patch);
    set((s) => ({
      projects: s.projects
        .map((p) => p.id === id ? updated : p)
        .sort((a, b) => a.title.localeCompare(b.title)),
    }));
    return updated;
  },

  addProjectMember: async (id, userId) => {
    const current = get().projects.find((p) => p.id === id)?.members ?? [];
    const members = get().playgroundMode
      ? current.some((m) => m.user_id === userId) ? current : [...current, { user_id: userId, role: 'member' as const }]
      : await api.addProjectMember(id, userId);
    set((s) => applyOpToState(s, { kind: 'project.set_members', project_id: id, members }));
  },

  removeProjectMember: async (id, userId) => {
    if (userId === get().meId) throw new Error("You can't remove yourself");
    const members = get().playgroundMode
      ? (get().projects.find((p) => p.id === id)?.members ?? []).filter((m) => m.user_id !== userId)
      : await api.removeProjectMember(id, userId);
    set((s) => applyOpToState(s, { kind: 'project.set_members', project_id: id, members }));
  },

  setProjectMemberRole: async (id, userId, role) => {
    const members = get().playgroundMode
      ? (get().projects.find((p) => p.id === id)?.members ?? []).map((m) => m.user_id === userId ? { ...m, role } : m)
      : await api.setProjectMemberRole(id, userId, role);
    set((s) => applyOpToState(s, { kind: 'project.set_members', project_id: id, members }));
    if (!get().playgroundMode && userId === get().meId) {
      await get().rehydrate();
      await get().loadLinkedCalendar();
    }
  },

  deleteProject: async (id) => {
    if (!get().playgroundMode) await api.deleteProject(id);
    // applyOpToState handles the local cleanup symmetrically with the
    // change-feed echo; we share the path so a remote delete does the
    // same thing. projectModal close is handled in there too.
    set((s) => applyOpToState(s, { kind: 'project.delete', project_id: id }));
  },

  moveTaskToProject: async (taskId, toProjectId, acknowledgeAccessLoss) => {
    const state = get();
    const task = state.tasks.find((t) => t.id === taskId);
    if (!task || task.project_id === toProjectId) return;

    if (state.playgroundMode) {
      // No backend: mirror the server's writes locally. Same drops —
      // tags, track and sprint don't survive a move.
      set((s) => applyOpToState(s, {
        kind: 'task.move_project',
        from_project_id: task.project_id,
        to_project_id: toProjectId,
        task: { ...task, project_id: toProjectId, track_id: null, sprint_id: null, tag_ids: [] },
        blocks: s.blocks.filter((b) => b.task_id === taskId),
      }));
      return;
    }

    // The response is authoritative (post-move, tags dropped), so apply
    // it rather than writing optimistically. Blocks are omitted: the
    // mover can see both projects by construction, so theirs are
    // already in state and unchanged. The change-feed echo re-applies
    // the same upsert harmlessly.
    const { task: moved } = await api.moveTask(taskId, toProjectId, acknowledgeAccessLoss);
    set((s) => applyOpToState(s, {
      kind: 'task.move_project',
      from_project_id: task.project_id,
      to_project_id: toProjectId,
      task: moved,
      blocks: [],
    }));
  },

  loadAllUsers: async () => {
    if (get().playgroundMode) return; // user list is fixed by the seed
    const ws = get().activeWorkspaceId;
    if (!ws) return;
    const all = await api.listWorkspaceUsers(ws);
    set((s) => {
      const byId = new Map(s.users.map((u) => [u.id, u]));
      for (const u of all) byId.set(u.id, u);
      return { users: Array.from(byId.values()).sort((a, b) => a.name.localeCompare(b.name)) };
    });
  },

  addTask: (projectId, section, title, assigneeId, tagIds) => {
    const trimmed = title.trim();
    if (!trimmed) return null;
    const state = get();
    const project = state.projects.find((p) => p.id === projectId);
    if (!project) return null;
    const peers = state.tasks.filter((t) => t.project_id === projectId && t.section === section);
    const maxSort = peers.reduce((m, t) => (t.sort_key > m ? t.sort_key : m), '0');
    const newTask: Task = {
      id: crypto.randomUUID(),
      project_id: projectId,
      track_id: null,
      sprint_id: null,
      assignee_id: assigneeId !== undefined ? assigneeId : state.meId,
      title: trimmed,
      description_md: '',
      section,
      // Status follows section by default: now → in_progress, done →
      // done, everything else → todo. Caller can flip status manually
      // afterwards if they want a different starting state.
      status: section === 'done' ? 'done'
        : section === 'now' || section === 'recurring' ? 'in_progress'
        : 'todo',
      priority: null,
      source: project.source,
      external_id: null,
      external_url: null,
      estimate_min: null,
      spent_min: 0,
      // Auto-attach any tags the caller passes (list uses this to seed
      // a fresh task with the active filter so it doesn't immediately
      // disappear from the list it was just typed into). Defaults to
      // empty when omitted. Tag ids are validated server-side against
      // the task's project, so phantoms get rejected.
      tag_ids: tagIds ?? [],
      sort_key: `${maxSort}~`,
      created_at: new Date().toISOString(),
      created_by: state.meId,
      finished_at: section === 'done' ? new Date().toISOString() : null,
      subtasks: [],
      attachments: [],
    };
    set((s) => ({
      tasks: [...s.tasks, newTask],
      ...pushOp(s, { kind: 'task.create', task: newTask }),
    }));
    return newTask.id;
  },

  addTaskAfter: (afterTaskId, title) => {
    const state = get();
    const after = state.tasks.find((t) => t.id === afterTaskId);
    if (!after) return null;
    const siblings = state.tasks
      .filter((t) => t.project_id === after.project_id && t.section === after.section)
      .sort((a, b) => a.sort_key.localeCompare(b.sort_key));
    const idx = siblings.findIndex((t) => t.id === afterTaskId);
    const next = siblings[idx + 1] ?? null;
    const sortKey = midKey(after.sort_key, next?.sort_key ?? null);
    const newTask: Task = {
      id: crypto.randomUUID(),
      project_id: after.project_id,
      track_id: null,
      sprint_id: null,
      assignee_id: after.assignee_id,
      title: (title ?? '').trim(),
      description_md: '',
      section: after.section,
      status: after.section === 'done' ? 'done'
        : after.section === 'now' || after.section === 'recurring' ? 'in_progress'
        : 'todo',
      priority: null,
      source: after.source,
      external_id: null,
      external_url: null,
      estimate_min: null,
      spent_min: 0,
      tag_ids: [],
      sort_key: sortKey,
      created_at: new Date().toISOString(),
      created_by: state.meId,
      finished_at: after.section === 'done' ? new Date().toISOString() : null,
      subtasks: [],
      attachments: [],
    };
    set((s) => ({
      tasks: [...s.tasks, newTask],
      ...pushOp(s, { kind: 'task.create', task: newTask }),
    }));
    return newTask.id;
  },

  tickTask: (taskId) => set((s) => {
    const t = s.tasks.find((x) => x.id === taskId);
    if (!t) return {};
    const nextStatus = t.status === 'done' ? 'in_progress' : 'done';
    const done = nextStatus === 'done';
    const nowIso = new Date().toISOString();
    return {
      tasks: s.tasks.map((x) => x.id === taskId
        ? { ...x, status: nextStatus, finished_at: done ? nowIso : null }
        : x),
      ...pushOp(s, { kind: 'task.tick', task_id: taskId, done }),
    };
  }),

  setTaskStatus: (taskId, status) => set((s) => {
    const nowIso = new Date().toISOString();
    return {
      tasks: s.tasks.map((x) => x.id === taskId
        ? { ...x, status, finished_at: status === 'done' ? nowIso : null }
        : x),
      ...pushOp(s, { kind: 'task.set_status', task_id: taskId, status }),
    };
  }),

  setTaskSection: (taskId, section) => set((s) => {
    const cur = s.tasks.find((x) => x.id === taskId);
    // Auto-track status to section: moving into Now marks the task
    // in_progress (unless it's already done — Now is also where
    // recently-finished work lives until archived); moving out of Now
    // back to Later/Someday clears the in_progress badge to plain todo
    // so a parked task doesn't carry a stale "active" signal. Other
    // transitions leave status alone.
    let nextStatus: Status | null = null;
    if (cur) {
      if ((section === 'now' || section === 'recurring') && cur.status !== 'done') nextStatus = 'in_progress';
      else if ((section === 'later' || section === 'someday') && cur.status === 'in_progress') {
        nextStatus = 'todo';
      }
    }
    const tasks = s.tasks.map((x) => x.id === taskId
      ? { ...x, section, ...(nextStatus ? { status: nextStatus } : {}) }
      : x);
    let acc = pushOp(s, { kind: 'task.set_section', task_id: taskId, section });
    if (nextStatus) {
      acc = pushOp({ ...s, ...acc }, { kind: 'task.set_status', task_id: taskId, status: nextStatus });
    }
    return { tasks, ...acc };
  }),

  setTaskAssignee: (taskId, assigneeId) => set((s) => {
    // Unassigning a task that lives in Now flips it to Later — without an
    // owner, a "Now" task has no group to render under (it sits in the
    // "Unassigned" bucket which is for parked work, not active work).
    const cur = s.tasks.find((x) => x.id === taskId);
    const flipToLater = assigneeId === null && cur?.section === 'now';
    const tasks = s.tasks.map((x) => x.id === taskId
      ? { ...x, assignee_id: assigneeId, ...(flipToLater ? { section: 'later' as const } : {}) }
      : x);
    let acc = pushOp(s, { kind: 'task.set_assignee', task_id: taskId, assignee_id: assigneeId });
    if (flipToLater) {
      acc = pushOp({ ...s, ...acc }, { kind: 'task.set_section', task_id: taskId, section: 'later' });
    }
    return { tasks, ...acc };
  }),

  reorderTasks: (projectId, section, orderedIds) => set((s) => {
    // Re-number sort keys with wide spacing so future inserts can be done
    // without another full pass.
    const newKeyById = new Map<string, string>();
    orderedIds.forEach((id, i) => {
      newKeyById.set(id, String((i + 1) * 1000).padStart(8, '0'));
    });
    return {
      tasks: s.tasks.map((t) => {
        const k = newKeyById.get(t.id);
        return k != null ? { ...t, sort_key: k } : t;
      }),
      ...pushOp(s, { kind: 'task.reorder', project_id: projectId, section, ordered: orderedIds }),
    };
  }),

  setTaskTitle: (taskId, title) => set((s) => ({
    tasks: s.tasks.map((x) => x.id === taskId ? { ...x, title } : x),
    ...pushOp(s, { kind: 'task.set_title', task_id: taskId, title }),
  })),

  setTaskDescription: (taskId, description_md) => set((s) => ({
    tasks: s.tasks.map((x) => x.id === taskId ? { ...x, description_md } : x),
    ...pushOp(s, { kind: 'task.set_description', task_id: taskId, description_md }),
  })),

  setTaskEstimate: (taskId, estimate_min) => set((s) => ({
    tasks: s.tasks.map((x) => x.id === taskId ? { ...x, estimate_min } : x),
    ...pushOp(s, { kind: 'task.set_estimate', task_id: taskId, estimate_min }),
  })),

  setTaskExternalId: (taskId, external_id) => {
    // Empty string and null both mean "clear" — collapse to null on the wire.
    const trimmed = external_id?.trim() ?? '';
    const next = trimmed === '' ? null : trimmed;
    set((s) => ({
      tasks: s.tasks.map((x) => x.id === taskId ? { ...x, external_id: next } : x),
      ...pushOp(s, { kind: 'task.set_external_id', task_id: taskId, external_id: next }),
    }));
  },

  setTaskExternalUrl: (taskId, external_url) => {
    const trimmed = external_url?.trim() ?? '';
    const next = trimmed === '' ? null : trimmed;
    set((s) => ({
      tasks: s.tasks.map((x) => x.id === taskId ? { ...x, external_url: next } : x),
      ...pushOp(s, { kind: 'task.set_external_url', task_id: taskId, external_url: next }),
    }));
  },

  deleteTask: (taskId) => set((s) => ({
    tasks: s.tasks.filter((t) => t.id !== taskId),
    blocks: s.blocks.filter((b) => b.task_id !== taskId),
    openTaskId: s.openTaskId === taskId ? null : s.openTaskId,
    ...pushOp(s, { kind: 'task.delete', task_id: taskId }),
  })),

  mergeTaskInto: async (sourceId, targetId) => {
    if (sourceId === targetId) return;
    const before = get();
    const source = before.tasks.find((t) => t.id === sourceId);
    const target = before.tasks.find((t) => t.id === targetId);
    if (!source || !target) return;
    if (source.project_id !== target.project_id) return;
    const sourceBlocks = before.blocks.filter((b) => b.task_id === sourceId);
    const sourceAttachments = source.attachments;
    const actions = get();
    // 1. Source title becomes a new subtask of target. Inherits the
    //    "done" state from the source's status so a completed task
    //    merging in doesn't silently re-open work.
    const titleSubId = actions.addSubtask(targetId, source.title);
    if (titleSubId && source.status === 'done') actions.tickSubtask(targetId, titleSubId);
    // 2. Source's own subtasks come along, preserving title + done.
    for (const sub of source.subtasks) {
      const newSubId = actions.addSubtask(targetId, sub.title);
      if (newSubId && sub.done) actions.tickSubtask(targetId, newSubId);
    }
    // 3. Description merge: target's existing description, then a
    //    `## ${sourceTitle}` heading, then the source's description.
    //    Skip when source has nothing to add — avoids leaving an
    //    empty heading behind.
    if (source.description_md.trim()) {
      const heading = `## ${source.title}`;
      // Tight join between the heading and the merged-in body — no
      // blank line — so the section reads as one block rather than a
      // heading floating above its paragraph. A blank line still
      // separates the *new* section from the existing description so
      // adjacent merges don't run together.
      const merged = target.description_md.trim()
        ? `${target.description_md}\n\n${heading}\n${source.description_md}`
        : `${heading}\n${source.description_md}`;
      actions.setTaskDescription(targetId, merged);
    }
    // 4. Estimate sum (null-safe).
    if (source.estimate_min != null && source.estimate_min > 0) {
      const next = (target.estimate_min ?? 0) + source.estimate_min;
      actions.setTaskEstimate(targetId, next);
    }
    // 5. Tag union.
    const newTags = Array.from(new Set([...target.tag_ids, ...source.tag_ids]));
    if (newTags.length !== target.tag_ids.length) {
      actions.setTaskTags(targetId, newTags);
    }
    // 6. Re-create source's blocks under target. The server's
    //    block.update op doesn't accept a task_id change, so we mint
    //    new block ids on target — the originals get cascade-deleted
    //    when the source task is removed in step 7. Identity changes,
    //    but the calendar slot stays put.
    for (const block of sourceBlocks) {
      actions.upsertBlock({
        id: crypto.randomUUID(),
        task_id: targetId,
        user_id: block.user_id,
        start_at: block.start_at,
        end_at: block.end_at,
        state: block.state,
        // New block identity (see comment above) — any Jira worklog link
        // stays with the old, soon-to-be-deleted block id rather than
        // following the merge. Re-push manually if needed.
        jira_worklog_id: null,
        jira_sync_error: null,
      });
    }
    // 7. Move source's attachments onto target. Unlike the steps above,
    //    attachments live outside the outbox/op system — each move is a
    //    direct server call, and it must finish before we delete the
    //    source below, since task.delete purges whatever attachments are
    //    still attached to the source task at that point.
    if (sourceAttachments.length) {
      await Promise.all(sourceAttachments.map((a) => actions.moveAttachment(a.id, targetId)));
      await actions.pollChanges();
    }
    // 8. Drop the source. Cascades remove its old blocks server-side;
    //    the local store mirrors the cascade in deleteTask.
    actions.deleteTask(sourceId);
  },

  addTag: (projectId, title, color) => {
    const trimmed = title.trim();
    if (!trimmed) return null;
    const state = get();
    // Reject case-insensitive duplicates within the project — same rule
    // the server enforces via the unique index on lower(title).
    const exists = state.tags.some(
      (t) => t.project_id === projectId && t.title.toLowerCase() === trimmed.toLowerCase(),
    );
    if (exists) return null;
    const tag: Tag = { id: crypto.randomUUID(), project_id: projectId, title: trimmed, color };
    set((s) => ({
      tags: [...s.tags, tag],
      ...pushOp(s, { kind: 'tag.create', tag }),
    }));
    return tag.id;
  },

  setTagTitle: (tagId, title) => set((s) => ({
    tags: s.tags.map((t) => t.id === tagId ? { ...t, title } : t),
    ...pushOp(s, { kind: 'tag.set_title', tag_id: tagId, title }),
  })),

  setTagColor: (tagId, color) => set((s) => ({
    tags: s.tags.map((t) => t.id === tagId ? { ...t, color } : t),
    ...pushOp(s, { kind: 'tag.set_color', tag_id: tagId, color }),
  })),

  deleteTag: (tagId) => set((s) => ({
    tags: s.tags.filter((t) => t.id !== tagId),
    sprints: s.sprints.map(sp => ({ ...sp, default_tag_ids: sp.default_tag_ids?.filter(id => id !== tagId) })),
    // Mirror the server-side cascade: every local task loses this tag id
    // immediately so the UI doesn't render a chip pointing at a tombstone.
    tasks: s.tasks.map((t) => t.tag_ids.includes(tagId)
      ? { ...t, tag_ids: t.tag_ids.filter((id) => id !== tagId) }
      : t),
    listFilter: s.listFilter.tag_ids.includes(tagId)
      ? { ...s.listFilter, tag_ids: s.listFilter.tag_ids.filter((id) => id !== tagId) }
      : s.listFilter,
    ...pushOp(s, { kind: 'tag.delete', tag_id: tagId }),
  })),

  setTaskTags: (taskId, tagIds) => set((s) => ({
    tasks: s.tasks.map((t) => t.id === taskId ? { ...t, tag_ids: tagIds } : t),
    ...pushOp(s, { kind: 'task.set_tags', task_id: taskId, tag_ids: tagIds }),
  })),

  // --- plan board ---

  setPlanVersionAt: (at, seq = null) => set({ planVersionAt: at, planVersionSeq: at ? seq : null, ...(at ? { planShowHistory: true } : {}) }),
  setPlanWindow: (weekOffset, weekCount) => set({
    planWeekOffset: weekOffset,
    planWeekCount: Math.max(1, Math.min(52, weekCount)),
  }),
  setPlanWeekWidth: (w) => set({ planWeekWidth: w }),
  togglePlanInbox: () => set((s) => ({ planShowInbox: !s.planShowInbox })),
  togglePlanTasks: () => set((s) => ({ planShowTasks: !s.planShowTasks })),
  togglePlanRetro: () => set((s) => ({ planShowRetro: !s.planShowRetro })),
  togglePlanHistory: () => set((s) => ({
    planShowHistory: !s.planShowHistory,
    planVersionAt: s.planShowHistory ? null : s.planVersionAt,
    planVersionSeq: s.planShowHistory ? null : s.planVersionSeq,
  })),

  addTrack: (projectId, title, color) => {
    const trimmed = title.trim();
    if (!trimmed) return null;
    const state = get();
    if (!state.projects.some((p) => p.id === projectId)) return null;
    // Append: the highest existing key plus a suffix, the same
    // fractional scheme the rest of the schema uses.
    const peers = state.tracks.filter((t) => t.project_id === projectId);
    const maxSort = peers.reduce((m, t) => (t.sort_key > m ? t.sort_key : m), '0');
    const track: Track = {
      id: crypto.randomUUID(),
      project_id: projectId,
      title: trimmed,
      color: color ?? '#6E7A8F',
      sort_key: `${maxSort}~`,
      created_at: new Date().toISOString(),
    };
    set((s) => ({
      tracks: [...s.tracks, track],
      ...pushOp(s, { kind: 'track.create', track }),
    }));
    return track.id;
  },

  setTrackTitle: (trackId, title) => set((s) => ({
    tracks: s.tracks.map((t) => t.id === trackId ? { ...t, title } : t),
    ...pushOp(s, { kind: 'track.set_title', track_id: trackId, title }),
  })),

  setTrackColor: (trackId, color) => set((s) => ({
    tracks: s.tracks.map((t) => t.id === trackId ? { ...t, color } : t),
    ...pushOp(s, { kind: 'track.set_color', track_id: trackId, color }),
  })),

  reorderTracks: (projectId, ordered) => set((s) => {
    const at = new Map(ordered.map((id, i) => [id, `M${String(i).padStart(3, '0')}`]));
    return {
      tracks: s.tracks.map((t) => at.has(t.id) ? { ...t, sort_key: at.get(t.id)! } : t),
      ...pushOp(s, { kind: 'track.reorder', project_id: projectId, ordered }),
    };
  }),

  deleteTrack: (trackId) => set((s) => ({
    tracks: s.tracks.filter((t) => t.id !== trackId),
    // Mirror the server's ON DELETE SET NULL, as deleteTag mirrors its
    // cascade. Nothing is destroyed: the sprints appear under "No track"
    // and the tasks return to the inbox.
    sprints: s.sprints.map((sp) => sp.track_id === trackId ? { ...sp, track_id: null } : sp),
    tasks: s.tasks.map((t) => t.track_id === trackId ? { ...t, track_id: null } : t),
    ...pushOp(s, { kind: 'track.delete', track_id: trackId }),
  })),

  addSprint: (projectId, trackId, title, startsOn, endsOn) => {
    const trimmed = title.trim();
    if (!trimmed) return null;
    const state = get();
    if (!state.projects.some((p) => p.id === projectId)) return null;
    if (endsOn <= startsOn) return null;
    const peers = state.sprints.filter((sp) => sp.project_id === projectId);
    const maxSort = peers.reduce((m, sp) => (sp.sort_key > m ? sp.sort_key : m), '0');
    const sprint: Sprint = {
      id: crypto.randomUUID(),
      project_id: projectId,
      track_id: trackId,
      title: trimmed,
      starts_on: startsOn,
      ends_on: endsOn,
      // Legacy column; nothing writes it. `active` likewise: the board
      // reads the span against its "now" marker instead.
      dates: null,
      active: false,
      sort_key: `${maxSort}~`,
      created_at: new Date().toISOString(),
    };
    set((s) => ({
      sprints: [...s.sprints, sprint],
      ...pushOp(s, { kind: 'sprint.create', sprint }),
    }));
    return sprint.id;
  },

  setSprintTitle: (sprintId, title) => set((s) => ({
    sprints: s.sprints.map((sp) => sp.id === sprintId ? { ...sp, title } : sp),
    ...pushOp(s, { kind: 'sprint.set_title', sprint_id: sprintId, title }),
  })),

  setSprintDates: (sprintId, startsOn, endsOn) => set((s) => {
    // Guard rather than emit: the server has CHECKs for both of these,
    // and a rejected op surfaces as a sync error the user can't act on.
    if (endsOn <= startsOn) return {};
    return {
      sprints: s.sprints.map((sp) => sp.id === sprintId
        ? { ...sp, starts_on: startsOn, ends_on: endsOn }
        : sp),
      ...pushOp(s, { kind: 'sprint.set_dates', sprint_id: sprintId, starts_on: startsOn, ends_on: endsOn }),
    };
  }),

  setSprintDescription: (sprintId, description_md) => set((s) => ({
    sprints: s.sprints.map((sp) => sp.id === sprintId ? { ...sp, description_md } : sp),
    ...pushOp(s, { kind: 'sprint.set_description', sprint_id: sprintId, description_md }),
  })),

  setSprintDefaults: (sprintId, assigneeId, tagIds) => set(s => {
    const ids = [...new Set(tagIds)];
    return {
      sprints: s.sprints.map(sp => sp.id === sprintId ? { ...sp, default_assignee_id: assigneeId, default_tag_ids: ids } : sp),
      ...pushOp(s, { kind: 'sprint.set_defaults', sprint_id: sprintId, default_assignee_id: assigneeId, default_tag_ids: ids }),
    };
  }),

  setSprintTrack: (sprintId, trackId) => set((s) => ({
    sprints: s.sprints.map((sp) => sp.id === sprintId ? { ...sp, track_id: trackId } : sp),
    ...pushOp(s, { kind: 'sprint.set_track', sprint_id: sprintId, track_id: trackId }),
  })),

  deleteSprint: (sprintId) => set((s) => ({
    sprints: s.sprints.filter((sp) => sp.id !== sprintId),
    tasks: s.tasks.map((t) => t.sprint_id === sprintId ? { ...t, sprint_id: null } : t),
    ...pushOp(s, { kind: 'sprint.delete', sprint_id: sprintId }),
  })),

  setTaskSprint: (taskId, sprintId) => set((s) => ({
    tasks: s.tasks.map((t) => t.id === taskId ? { ...t, sprint_id: sprintId } : t),
    ...pushOp(s, { kind: 'task.set_sprint', task_id: taskId, sprint_id: sprintId }),
  })),

  addSubtask: (taskId, title, afterId) => {
    const trimmed = title.trim();
    // Empty title is only allowed for "insert after" — that path seeds
    // a row in edit mode (Enter on a subtask creates the next one to
    // type into). Plain append still requires content.
    if (!trimmed && !afterId) return null;
    const state = get();
    const task = state.tasks.find((t) => t.id === taskId);
    if (!task) return null;
    let sortKey: string;
    let insertIdx: number = task.subtasks.length;
    if (afterId) {
      const ordered = [...task.subtasks].sort((a, b) => a.sort_key.localeCompare(b.sort_key));
      const idx = ordered.findIndex((s) => s.id === afterId);
      if (idx === -1) {
        const maxSort = ordered.length ? ordered[ordered.length - 1].sort_key : '0';
        sortKey = `${maxSort}~`;
      } else {
        const cur = ordered[idx].sort_key;
        const next = ordered[idx + 1]?.sort_key ?? null;
        sortKey = midKey(cur, next);
      }
      // Splice into the in-memory array at the right index too — render
      // iterates `task.subtasks` directly, so a fresh row needs to land
      // between its neighbours regardless of where bootstrap originally
      // placed them. The sort_key still drives server-side ordering.
      const arrIdx = task.subtasks.findIndex((s) => s.id === afterId);
      insertIdx = arrIdx === -1 ? task.subtasks.length : arrIdx + 1;
    } else {
      const maxSort = task.subtasks.reduce((m, s) => (s.sort_key > m ? s.sort_key : m), '0');
      sortKey = `${maxSort}~`;
    }
    const sub: Subtask = {
      id: crypto.randomUUID(),
      task_id: taskId,
      title: trimmed,
      done: false,
      sort_key: sortKey,
    };
    set((s) => ({
      tasks: s.tasks.map((t) => {
        if (t.id !== taskId) return t;
        const next = [...t.subtasks];
        next.splice(insertIdx, 0, sub);
        return { ...t, subtasks: next };
      }),
      ...pushOp(s, { kind: 'subtask.create', subtask: sub }),
    }));
    return sub.id;
  },

  setSubtaskTitle: (taskId, subId, title) => set((s) => ({
    tasks: s.tasks.map((t) => t.id !== taskId ? t : {
      ...t,
      subtasks: t.subtasks.map((st) => st.id === subId ? { ...st, title } : st),
    }),
    ...pushOp(s, { kind: 'subtask.set_title', subtask_id: subId, title }),
  })),

  deleteSubtask: (taskId, subId) => set((s) => ({
    tasks: s.tasks.map((t) => t.id !== taskId ? t : {
      ...t,
      subtasks: t.subtasks.filter((st) => st.id !== subId),
    }),
    ...pushOp(s, { kind: 'subtask.delete', subtask_id: subId }),
  })),

  reorderSubtasks: (taskId, orderedIds) => set((s) => {
    const tasks = s.tasks.map((t) => {
      if (t.id !== taskId) return t;
      const byId = new Map(t.subtasks.map((st) => [st.id, st]));
      const reordered = orderedIds
        .map((id, i) => {
          const existing = byId.get(id);
          if (!existing) return null;
          byId.delete(id);
          return { ...existing, sort_key: `M${String(i).padStart(3, '0')}` };
        })
        .filter((x): x is NonNullable<typeof x> => x != null);
      return { ...t, subtasks: [...reordered, ...Array.from(byId.values())] };
    });
    return {
      tasks,
      ...pushOp(s, { kind: 'subtask.reorder', task_id: taskId, ordered: orderedIds }),
    };
  }),

  tickSubtask: (taskId, subId) => set((s) => {
    let nextDone = false;
    const tasks = s.tasks.map((t) => {
      if (t.id !== taskId) return t;
      return {
        ...t,
        subtasks: t.subtasks.map((st) => {
          if (st.id !== subId) return st;
          nextDone = !st.done;
          return { ...st, done: nextDone };
        }),
      };
    });
    return { tasks, ...pushOp(s, { kind: 'subtask.tick', subtask_id: subId, done: nextDone }) };
  }),

  upsertBlock: (block) => set((s) => {
    if (visibleProjectBlocks([block], s.tasks, s.projects, s.meId).length === 0) return {};
    const exists = s.blocks.some((b) => b.id === block.id);
    return {
      blocks: exists ? s.blocks.map((b) => b.id === block.id ? block : b) : [...s.blocks, block],
      ...pushOp(s, { kind: 'block.create', block }),
    };
  }),

  updateBlock: (blockId, patch) => set((s) => ({
    blocks: s.blocks.map((b) => b.id === blockId ? { ...b, ...patch } : b),
    ...pushOp(s, { kind: 'block.update', block_id: blockId, patch }),
  })),

  duplicateBlock: (blockId) => {
    const orig = get().blocks.find((b) => b.id === blockId);
    if (!orig) return null;
    const startMs = Date.parse(orig.start_at);
    const endMs = Date.parse(orig.end_at);
    const dur = endMs - startMs;
    // Place duplicate immediately after the original. Clamp to end-of-day so
    // dragging across midnight doesn't blow past day 6.
    const dayMs = 24 * 60 * 60 * 1000;
    const dayStart = Math.floor(startMs / dayMs) * dayMs;
    const newStart = Math.min(startMs, dayStart + dayMs - dur);
    const newBlock: TimeBlock = {
      ...orig,
      id: crypto.randomUUID(),
      start_at: new Date(newStart).toISOString(),
      end_at: new Date(newStart + dur).toISOString(),
      state: 'planned',
      // A duplicate is a new block server-side (block.create ignores these
      // fields on insert) — carrying the original's over here would show
      // it as already-synced/errored in the UI before anything was ever
      // pushed for it.
      jira_worklog_id: null,
      jira_sync_error: null,
    };
    set((s) => ({
      blocks: [...s.blocks, newBlock],
      ...pushOp(s, { kind: 'block.create', block: newBlock }),
    }));
    return newBlock.id;
  },

  deleteBlock: (blockId) => set((s) => ({
    blocks: s.blocks.filter((b) => b.id !== blockId),
    ...pushOp(s, { kind: 'block.delete', block_id: blockId }),
  })),

  addAttachment: async (taskId, file) => {
    const { attachment_id } = await api.uploadAttachment(file, taskId);
    return attachment_id;
  },

  getAttachment: async (attachment_id, signal) => {
    const url = await api.getAttachmentBlobUrl(attachment_id, signal);
    return url;
  },

  deleteAttachment: async (attachment_id) => {
    await api.deleteAttachment(attachment_id);
  },

  moveAttachment: async (attachment_id, taskId) => {
    await api.moveAttachment(attachment_id, taskId);
  }

}), {
  name: 'fira:store-v1',
  // IndexedDB, not localStorage: the snapshot outgrew localStorage's ~5MB
  // quota (sprint 27 §4). See persistStorage.ts for migration + fallback.
  storage: createIdbStorage<FiraState>(),
  // Persist only data we want to recover offline. Skip transient UI state
  // (modals, drag draft) and ephemeral flags (authChecked, loaded, error,
  // syncStatus). View is persisted as a UX preference so a refresh keeps
  // the user on whichever surface they were last using. Re-bootstrap will
  // overwrite the data fields when the network is back.
  partialize: (s) => ({
    users: s.users,
    projects: s.projects,
    tracks: s.tracks,
    sprints: s.sprints,
    tasks: s.tasks,
    tags: s.tags,
    blocks: s.blocks,
    goals: s.goals,
    gcal: s.gcal,
    outbox: s.outbox,
    cursor: s.cursor,
    appliedOpIds: s.appliedOpIds,
    lastSyncedAt: s.lastSyncedAt,
    meId: s.meId,
    workspaces: s.workspaces,
    activeWorkspaceId: s.activeWorkspaceId,
    myWorkspaceRole: s.myWorkspaceRole,
    selectedPersonIds: s.selectedPersonIds,
    activePersonId: s.activePersonId,
    playgroundMode: s.playgroundMode,
    links: s.links,
    workspaceInvites: s.workspaceInvites,
    showLinked: s.showLinked,
    showPersonal: s.showPersonal,
    showWork: s.showWork,
    // showListTimes intentionally omitted — the list should default to
    // hidden timings every session. Persisting "on" across reloads
    // surprised users who had toggled it in a one-off planning session
    // and didn't expect every later visit to show estimates.
    listFilter: s.listFilter,
    accountBadge: s.accountBadge,
    // theme must stay in this allowlist — the flash-prevention inline
    // script in index.html reads it straight out of this localStorage
    // snapshot before React/Zustand hydrate, to set data-theme pre-paint.
    theme: s.theme,
    gcalConnected: s.gcalConnected,
    gcalEmail: s.gcalEmail,
    gcalLastSyncError: s.gcalLastSyncError,
    // jiraConnected/jiraEmail/jiraLastSyncError/jiraAutoSyncNewBlocks
    // intentionally omitted — unlike gcal these are workspace-scoped, so
    // persisting them across reloads would flash the previous workspace's
    // connection state before the next hydrate's Bootstrap.jira overwrites it.
    view: s.view,
    // Scope survives refresh, as do each view's independent date controls.
    projectScopeId: s.projectScopeId,
    monthOffset: s.monthOffset,
    planWeekOffset: s.planWeekOffset,
    planWeekCount: s.planWeekCount,
    planWeekWidth: s.planWeekWidth,
    planShowInbox: s.planShowInbox,
    planShowTasks: s.planShowTasks,
    planShowRetro: s.planShowRetro,
    planShowHistory: s.planShowHistory,
  // partialize is loosely typed — zustand expects S but we're returning a
  // subset of fields. Cast through unknown is the canonical workaround.
  }) as unknown as FiraState,
  onRehydrateStorage: () => (state) => {
    if (!state) return;
    // After hydration, re-arm the api wrapper with the persisted active
    // workspace so the very first request after reload carries the
    // X-Workspace-Id header even before /me runs.
    if (state.activeWorkspaceId) setActiveWorkspaceId(state.activeWorkspaceId);
    // The outbox survives a reload now (a bootstrap no longer clears it).
    // An op saved while its push was in flight would stay 'syncing' and
    // never be sent: queue it again. Sending it twice is safe, the server
    // drops a repeated op_id. Ops from before ops carried their workspace
    // were made in the workspace the tab was in.
    state.outbox = (state.outbox ?? []).map((o) => ({
      ...o,
      status: o.status === 'syncing' ? 'queued' as const : o.status,
      workspace_id: o.workspace_id ?? state.activeWorkspaceId,
    }));
    // Same rename fixup as loadLastView: a blob written by a pre-rename
    // build persists view: 'inbox', which matches neither branch and
    // leaves the sidebar with nothing highlighted.
    if ((state.view as string) === 'inbox') state.view = 'list';
    // Heal tasks persisted before create-op normalization existed: an
    // applied remote `task.create` with a partial payload could leave a
    // task with no `sort_key`, which crashes every section sort. Cheap to
    // run once on load; a no-op for already-well-formed tasks.
    state.tasks = withPrivateTime((state.tasks ?? []).map(normalizeTask), state.blocks ?? [], state.projects ?? [], state.meId);
    state.blocks = visibleProjectBlocks(state.blocks ?? [], state.tasks, state.projects ?? [], state.meId);
  },
}));

// Per-account view snapshot writer. Fires on every store change but
// short-circuits unless the snapshot fields actually moved — saves a
// localStorage write on each keystroke / drag / sync tick. The point is
// that a fast account switch reloads to wherever the user just was,
// not to their personal-workspace list.
//
// Skipped in playground mode (no real account to key on) and while the
// store is still empty (meId not set yet means hydrate hasn't landed).
{
  let prev: { meId: UUID | null; ws: UUID | null; view: string; project: UUID | null; scope: UUID | null } = {
    meId: null,
    ws: null,
    view: 'calendar',
    project: null,
    scope: null,
  };
  useFira.subscribe((s) => {
    if (s.playgroundMode || !s.meId) return;
    const next = {
      meId: s.meId,
      ws: s.activeWorkspaceId,
      view: s.view,
      project: s.listFilter.project_id,
      scope: s.projectScopeId,
    };
    if (
      next.meId === prev.meId
      && next.ws === prev.ws
      && next.view === prev.view
      && next.project === prev.project
      && next.scope === prev.scope
    ) return;
    prev = next;
    saveLastView(s.meId, {
      workspaceId: s.activeWorkspaceId,
      view: s.view,
      projectId: s.listFilter.project_id,
      projectScopeId: s.projectScopeId,
    });
  });
}

// Keep documentElement's data-theme attribute in sync with the store.
// Covers in-tab picks and a bootstrap/rehydrate pulling in a value set
// from another device. The inline script in index.html only handles the
// very first paint before this module runs; this takes over for every
// change after that. 'classic' (light) drops the attribute so the bare
// `:root` block is the default.
//
// Also mirrors the theme into its own small localStorage key: the
// persisted snapshot lives in IndexedDB now, which the pre-paint script
// can't read synchronously.
{
  let lastTheme: Theme | null = null;
  useFira.subscribe((s) => {
    if (s.theme === lastTheme) return;
    lastTheme = s.theme;
    const root = document.documentElement;
    if (s.theme === 'classic') root.removeAttribute('data-theme');
    else root.setAttribute('data-theme', s.theme);
    try { localStorage.setItem('fira:theme', s.theme); } catch { /* private mode */ }
  });
}

// Selectors that components subscribe to. Putting these here keeps the
// component code uncluttered with `useFira((s) => ...)` boilerplate.
export const selectMe = (s: FiraState): User | null =>
  s.users.find((u) => u.id === s.meId) ?? null;
export const selectProject = (id: UUID | null) => (s: FiraState): Project | null =>
  id ? s.projects.find((p) => p.id === id) ?? null : null;
export const selectTasksForProject = (id: UUID | null) => (s: FiraState): Task[] =>
  id ? s.tasks.filter((t) => t.project_id === id) : [];
