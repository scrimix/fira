import type { AccountSummary, Attachment, Bootstrap, LinkedCalendar, PersonalCalendar, Theme, User, UserLink, UUID, WorkCalendar, Workspace, WorkspaceInvite, WorkspaceRole } from './types';

// Always go through the Vite dev proxy at /api. The proxy target is
// configured server-side in vite.config.ts (env: VITE_API_PROXY_TARGET),
// which means the browser sees a same-origin URL regardless of whether
// the api is on localhost or behind a docker service name.
const BASE = '/api';

export interface AutomationToken {
  id: string;
  name: string;
  token_prefix: string;
  can_write: boolean;
  created_at: string;
  last_used_at: string | null;
}

export class HttpError extends Error {
  constructor(public status: number, public path: string, body?: string) {
    super(body && body.length > 0 ? body : `${path} -> ${status}`);
  }
}

// Module-level mutable header. Routes that need a workspace context (every
// scoped read + every write) ride on this. The store sets it after the user
// picks a workspace (default: their personal one).
let activeWorkspaceId: string | null = null;
export function setActiveWorkspaceId(id: string | null) {
  activeWorkspaceId = id;
}

async function parseJsonResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let msg: string | undefined;
    try {
      const body = await res.text();
      try {
        const parsed = JSON.parse(body) as { error?: unknown };
        if (parsed && typeof parsed.error === 'string') msg = parsed.error;
        else if (body.length > 0) msg = body;
      } catch {
        if (body.length > 0) msg = body;
      }
    } catch { /* body read failed; fall through to default message */ }
    throw new HttpError(res.status, res.url, msg);
  }
  if (res.status === 204) {
    return undefined as unknown as T;
  }
  const text = await res.text();
  if (text.length === 0) {
    return undefined as unknown as T;
  }
  return JSON.parse(text) as T;
}

async function parseBlobResponse(res: Response): Promise<Blob> {
  if (!res.ok) {
    let msg: string | undefined;
    try {
      const body = await res.text();
      try {
        const parsed = JSON.parse(body) as { error?: unknown };
        if (parsed && typeof parsed.error === 'string') msg = parsed.error;
        else if (body.length > 0) msg = body;
      } catch {
        if (body.length > 0) msg = body;
      }
    } catch { /* body read failed; fall through to default message */ }
    throw new HttpError(res.status, res.url, msg);
  }
  return res.blob() as Promise<Blob>;
}

async function req<T>(method: string, path: string, body?: unknown, workspaceId?: string | null): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  const ws = workspaceId ?? activeWorkspaceId;
  if (ws) headers['x-workspace-id'] = ws;
  const res = await fetch(`${BASE}${path}`, {
    method,
    credentials: 'same-origin',
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return parseJsonResponse<T>(res);
}

async function uploadAttachment(file: File, task_id: UUID): Promise<{ attachment_id: UUID, storage_path: string }> {
  const formData = new FormData();
  formData.append('file', file);
  
  const headers: Record<string, string> = {};
  if (activeWorkspaceId) headers['x-workspace-id'] = activeWorkspaceId;

  const res = await fetch(`${BASE}/attachments/upload/${task_id}`, {
    method: 'POST',
    credentials: 'same-origin',
    body: formData,
    headers,
  });

  return parseJsonResponse<{ attachment_id: UUID, storage_path: string }>(res);
}

async function getAttachmentBlobUrl(attachment_id: UUID, signal?: AbortSignal): Promise<string> {
  const headers: Record<string, string> = {};
  if (activeWorkspaceId) headers['x-workspace-id'] = activeWorkspaceId;

  const res = await fetch(`${BASE}/attachments/${attachment_id}`, {
    signal,
    method: 'GET',
    credentials: 'same-origin',
    headers,
  });

  let blob = await parseBlobResponse(res);
  let url = URL.createObjectURL(blob);
  return url;
}

function triggerDownloadAttachment(attachment: Attachment, content: string) {
  const link = document.createElement('a')
  link.href = content;
  link.download = attachment.filename;
  document.body.appendChild(link);
  link.click();

  document.body.removeChild(link);
  URL.revokeObjectURL(content);
}

function getAttachmentUrl(attachment_id: UUID): string {
  const params = new URLSearchParams();
  if (activeWorkspaceId) params.append('workspace_id', activeWorkspaceId);
  const query = params.toString();
  const path = `/api/attachments/${attachment_id}${query ? '?' + query : ''}`;
  return `${window.location.origin}${path}`;
}

export interface OpResult {
  op_id: string;
  status: 'ok' | 'error';
  error?: string;
  // The op's row in the change log (absent from older servers).
  seq?: number;
}

export interface ChangesResponse {
  ops: import('./store/outbox').ChangeEntry[];
  cursor: number;
}

export const api = {
  planHistory: (projectId: UUID, since = 0) =>
    req<import('./planHistory').PlanRevisionList>('GET', `/plan/history?${new URLSearchParams({ project_id: projectId, since: String(since) })}`),
  planAt: (projectId: UUID, at: string | null = null, seq: number | null = null) =>
    req<import('./planHistory').PlanHistory>('GET', `/plan/at?${new URLSearchParams({ project_id: projectId, ...(at ? { t: at } : {}), ...(seq !== null ? { seq: String(seq) } : {}) })}`),
  me: () => req<User>('GET', '/me'),
  bootstrap: () => req<Bootstrap>('GET', '/bootstrap'),
  /// Which SPA build the server currently ships. Unauthenticated, and the
  /// response is a few dozen bytes — cheap enough to poll on a timer.
  version: () => req<{ build: string }>('GET', '/version'),
  authConfig: () => req<{ dev_auth: boolean }>('GET', '/auth/config'),
  /// Dev-only: drop a session for an existing fixture user. Doesn't touch
  /// data — re-seeding is a separate CLI step (`cargo run --bin seed -- --drop`).
  devLogin: (email: string) =>
    fetch(`${BASE}/auth/dev-login?email=${encodeURIComponent(email)}`, {
      credentials: 'same-origin',
      redirect: 'manual',
    }),
  logout: () => req<void>('POST', '/auth/logout'),
  /// Accounts that have a live session in this browser's session group
  /// (the `sg` cookie). Used by the login picker and the in-app
  /// "Switch to Personal/Work" affordance to skip the Google round-trip.
  /// Returns [] when there's no group cookie or no live siblings.
  listAccounts: () => req<AccountSummary[]>('GET', '/auth/accounts'),
  /// Rotate the `sid` cookie to point at the latest live session for
  /// `user_id` in the current group. 404 if there's no live session
  /// (caller should fall back to /auth/google/login).
  switchAccount: (user_id: string) =>
    req<void>('POST', '/auth/switch', { user_id }),
  /// Hard sign-out: deletes every session in the group and clears `sg`.
  /// Use for "leaving this device" — plain `logout()` only kills the
  /// current session and leaves siblings around for the picker.
  signOutEverywhere: () =>
    req<void>('POST', '/auth/sign-out-everywhere'),
  createProject: (input: { title: string; icon: string; color: string }) =>
    req<import('./types').Project>('POST', '/projects', input),
  updateProject: (
    id: string,
    // external_url_template / jira_project_key are intentionally
    // `string | null` (not optional): null clears the field, string sets,
    // omitting the key leaves it alone.
    patch: Partial<{
      title: string;
      icon: string;
      color: string;
      external_url_template: string | null;
      jira_project_key: string | null;
    }>,
  ) => req<import('./types').Project>('PATCH', `/projects/${id}`, patch),
  addProjectMember: (id: string, userId: string) =>
    req<import('./types').ProjectMember[]>('PUT', `/projects/${id}/members/${userId}`),
  removeProjectMember: (id: string, userId: string) =>
    req<import('./types').ProjectMember[]>('DELETE', `/projects/${id}/members/${userId}`),
  setProjectMemberRole: (id: string, userId: string, role: import('./types').ProjectRole) =>
    req<import('./types').ProjectMember[]>('PATCH', `/projects/${id}/members/${userId}`, { role }),
  deleteProject: (id: string) => req<void>('DELETE', `/projects/${id}`),
  // REST rather than an outbox op: the move needs a confirm gate before
  // the write, and it spans two project scopes, which an op envelope's
  // single project_id can't carry. `acknowledge_access_loss` is the
  // server's guard — without it a move that strands anyone is refused
  // with 409, so a client running stale code can't skip the dialog.
  moveTask: (
    taskId: string,
    toProjectId: string,
    acknowledgeAccessLoss: boolean,
  ) => req<{ task: import('./types').Task }>('POST', `/tasks/${taskId}/move`, {
    to_project_id: toProjectId,
    acknowledge_access_loss: acknowledgeAccessLoss,
  }),
  listMyWorkspaces: () => req<Workspace[]>('GET', '/workspaces'),
  createWorkspace: (title: string) =>
    req<Workspace>('POST', '/workspaces', { title }),
  // jira_site_url is intentionally `string | null` (not optional): null
  // clears the field, string sets, omitting the key leaves it alone.
  renameWorkspace: (id: string, title: string, jira_site_url?: string | null) =>
    req<Workspace>('PATCH', `/workspaces/${id}`, {
      title,
      ...(jira_site_url !== undefined ? { jira_site_url } : {}),
    }),
  setWorkspaceMembers: (
    id: string,
    members: { user_id: string; role: WorkspaceRole }[],
  ) => req<Workspace>('PUT', `/workspaces/${id}/members`, { members }),
  setWorkspaceMemberRole: (id: string, userId: string, role: WorkspaceRole) =>
    req<Workspace>('PATCH', `/workspaces/${id}/members/${userId}`, { role }),
  removeWorkspaceMember: (id: string, userId: string) =>
    req<Workspace>('DELETE', `/workspaces/${id}/members/${userId}`),
  deleteWorkspace: (id: string) => req<void>('DELETE', `/workspaces/${id}`),
  listWorkspaceUsers: (id: string) =>
    req<User[]>('GET', `/workspaces/${id}/users`),
  /// Owner-only: every user in the system, including ones not yet in any
  /// shared workspace — needed when adding a brand-new Google sign-in.
  listAllUsersForWorkspace: (id: string) =>
    req<User[]>('GET', `/workspaces/${id}/all-users`),
  // Sent with the ops' own workspace, which may not be the active one.
  postOps: (ops: import('./store/outbox').Op[], workspaceId?: string | null) =>
    req<{ results: OpResult[] }>('POST', '/ops', { ops }, workspaceId),
  getChanges: (since: number) =>
    req<ChangesResponse>('GET', `/changes?since=${since}`),
  // Automation tokens for task-cli (sprint 34). Scoped to the active
  // workspace; the plaintext `token` comes back only from create.
  listAutomationTokens: () => req<AutomationToken[]>('GET', '/automation-tokens'),
  createAutomationToken: (name: string, can_write: boolean) =>
    req<AutomationToken & { token: string }>('POST', '/automation-tokens', { name, can_write }),
  revokeAutomationToken: (id: string) => req<void>('DELETE', `/automation-tokens/${id}`),
  listLinks: () => req<UserLink[]>('GET', '/links'),
  createLink: (email: string) =>
    req<UserLink>('POST', '/links', { email }),
  acceptLink: (id: string) =>
    req<UserLink>('POST', `/links/${id}/accept`),
  deleteLink: (id: string) => req<void>('DELETE', `/links/${id}`),
  linkedCalendar: () => req<LinkedCalendar>('GET', '/linked/calendar'),
  personalCalendar: () => req<PersonalCalendar>('GET', '/personal/calendar'),
  workCalendar: () => req<WorkCalendar>('GET', '/work/calendar'),
  listInvites: () => req<WorkspaceInvite[]>('GET', '/invites'),
  createInvite: (workspace_id: string, email: string, role?: WorkspaceRole) =>
    req<WorkspaceInvite>('POST', '/invites', { workspace_id, email, role }),
  cancelInvite: (id: string) =>
    req<WorkspaceInvite>('DELETE', `/invites/${id}`),
  acceptInvite: (id: string) =>
    req<WorkspaceInvite>('POST', `/invites/${id}/accept`),
  declineInvite: (id: string) =>
    req<WorkspaceInvite>('POST', `/invites/${id}/decline`),
  /// Patch the caller's account-scoped settings. Pass an explicit `null`
  /// to clear a field; omit a field to leave it unchanged.
  patchMySettings: (patch: { account_badge?: 'personal' | 'work' | null; theme?: Theme }) =>
    req<import('./types').UserSettings>('PATCH', '/me/settings', patch),
  disconnectGcal: () => req<void>('POST', '/gcal/disconnect'),
  /// Validates the pasted email/token against Jira before the server
  /// persists them. Throws (HttpError) on a bad pair.
  connectJira: (email: string, api_token: string) =>
    req<{ connected: boolean; email: string | null; auto_sync_new_blocks: boolean }>(
      'POST', '/jira/connect', { email, api_token },
    ),
  disconnectJira: () => req<void>('POST', '/jira/disconnect'),
  /// Toggles whether a newly created time block on a Jira-linked task gets
  /// its worklog pushed automatically, instead of waiting for the manual
  /// "Log to Jira" click.
  setJiraAutoSync: (enabled: boolean) =>
    req<{ connected: boolean; email: string | null; auto_sync_new_blocks: boolean }>(
      'POST', '/jira/auto_sync', { enabled },
    ),
  /// Resolves a Jira project by key — used by the project-settings field
  /// to confirm the key exists and show its name before saving.
  resolveJiraProject: (key: string) =>
    req<{ key: string; name: string }>('GET', `/jira/projects/${encodeURIComponent(key)}`),
  /// Epics in one Jira project, newest first, for the "create in Jira"
  /// epic picker.
  listJiraEpics: (projectKey: string) =>
    req<{ key: string; summary: string }[]>('GET', `/jira/epics?project_key=${encodeURIComponent(projectKey)}`),
  /// Creates a Jira issue for an existing task and returns the resulting
  /// external_id/external_url (same fields the manual issue-link editor
  /// writes) so the caller can merge them into local task state directly.
  pushTaskToJira: (taskId: string, epicKey?: string | null) =>
    req<{ external_id: string; external_url: string }>('POST', `/jira/tasks/${taskId}`, {
      epic_key: epicKey ?? undefined,
    }),
  /// Creates (first push) or updates (every push after) a Jira worklog for
  /// a time block. Returns the worklog id so the caller can merge it into
  /// local block state directly.
  pushBlockToJira: (blockId: string) =>
    req<{ jira_worklog_id: string }>('POST', `/jira/blocks/${blockId}`),

  uploadAttachment,
  getAttachmentBlobUrl,
  getAttachmentUrl,
  deleteAttachment: (attachment_id: string) =>
    req<void>('DELETE', `/attachments/${attachment_id}`),
  moveAttachment: (attachment_id: string, task_id: string) =>
    req<void>('POST', `/attachments/${attachment_id}/move/${task_id}`),
  triggerDownloadAttachment,
};

// Server-driven; the browser navigates here so cookies and the OAuth redirect
// chain work without us re-implementing them on the client.
export const loginUrl = `${BASE}/auth/google/login`;
// Connect flow: full-page redirect to Google's incremental-authorization
// consent screen for `calendar.readonly`. The server stores credentials
// on the callback and redirects back to the SPA.
export const gcalConnectUrl = `${BASE}/gcal/connect`;
