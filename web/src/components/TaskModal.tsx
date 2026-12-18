import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import ReactMarkdown, { defaultUrlTransform, type Components } from 'react-markdown';
import remarkBreaks from 'remark-breaks';
import remarkGfm from 'remark-gfm';
import { AlertTriangle, ArrowLeft, Check, ChevronRight, Copy, Download, FilePlus2, Link, Loader2, PanelRightClose, PanelRightOpen, Paperclip, Pencil, Plus, RefreshCw, Ticket, Trash2, X } from 'lucide-react';
import { useFira } from '../store';
import { useAutosizeTextarea, useIsMobile } from '../hooks';
import { ConfirmDelete } from './ConfirmDelete';
import { MoveTaskModal } from './MoveTaskModal';
import {
  AttachmentComposer, MAX_ATTACHMENT_BYTES, draftFromPaste, emptyTextDraft, formatBytes,
  type AttachmentDraft,
} from './AttachmentComposer';
import { Select } from './Select';
import {
  fmtMin, fmtClockShort, parseEstimate,
  taskCompletedMin, taskPlannedMin, taskTimeLeft,
  blockToGrid, parseDateKey,
} from '../time';
import type { Section, Status, Tag, Attachment, Project, Task, TimeBlock, User, UUID } from '../types';
import { api, HttpError } from '@/api';
import { buildTaskLink } from '../deeplink';
import { computeMoveImpact } from '../moveImpact';

interface Props { taskId: string }

const ACCEPT_FILES = "image/*,video/*,.pdf,.txt,.zip,.tar,.md,.markdown,.mdx,.log,.csv,.json,.xml," + 
  ".doc,.docx,.xls,.xlsx,.ppt,.pptx,.py,.cpp,.cc,.cxx,.c,.h,.hpp,.rs,.go,.java,.kt,.cs"+
  ",.swift,.php,.rb,.sh,.sql,.yml,.yaml,.ts,.tsx,.js,.jsx,.css,.scss,.html";

const TEXT_EXTENSIONS = new Set([
  'txt','log','csv','json','xml','yml','yaml','toml','ini','env',
  'ts','tsx','js','jsx','mjs','cjs','py','rb','go','rs','c','h','cpp',
  'hpp','cc','cxx','cs','java','kt','kts','swift','php','sh','bash',
  'zsh','sql','css','scss','less','html','htm','vue','svelte',
]);
const MARKDOWN_EXTENSIONS = new Set(['md', 'markdown', 'mdx']);
const VIDEO_EXTENSIONS = new Set(['mp4', 'webm', 'ogv', 'ogg', 'mov', 'm4v']);

function previewKind(a: Attachment): 'image' | 'video' | 'pdf' | 'markdown' | 'text' | 'other' {
  const ct = a.content_type || '';
  if (ct.startsWith('image/')) return 'image';
  if (ct.startsWith('video/')) return 'video';
  if (ct === 'application/pdf') return 'pdf';
  const ext = a.filename.split('.').pop()?.toLowerCase() ?? '';
  if (MARKDOWN_EXTENSIONS.has(ext)) return 'markdown';
  // Fallback for uploads that arrived without a content_type.
  if (VIDEO_EXTENSIONS.has(ext)) return 'video';
  if (ct.startsWith('text/') || ct === 'application/json' || TEXT_EXTENSIONS.has(ext)) {
    return 'text';
  }
  return 'other';
}

export function TaskModal({ taskId }: Props) {
  const task = useFira((s) => s.tasks.find((t) => t.id === taskId) ?? null);
  const project = useFira((s) =>
    task ? s.projects.find((p) => p.id === task.project_id) ?? null : null
  );
  const blocks = useFira((s) => s.blocks);
  const allTags = useFira((s) => s.tags);
  // Move-to-project needs the whole visible project set plus the
  // project-scoped things a move drops (tracks, sprints) so the confirm
  // dialog can name them.
  const projects = useFira((s) => s.projects);
  const tracks = useFira((s) => s.tracks);
  const sprints = useFira((s) => s.sprints);
  const workspaceMembers = useFira((s) =>
    s.workspaces.find((w) => w.id === s.activeWorkspaceId)?.members ?? null);
  const moveTaskToProject = useFira((s) => s.moveTaskToProject);
  const hydrate = useFira((s) => s.hydrate);
  const users = useFira((s) => s.users);
  const meId = useFira((s) => s.meId);
  const assigneeUsers = useMemo(() => {    const memberIds = new Set(      (project?.members ?? []).filter((m) => m.role !== 'inactive').map((m) => m.user_id),    );    return users.filter((u) => memberIds.has(u.id));  }, [project, users]);
  const close = useFira((s) => s.openTask);
  const tickSubtask = useFira((s) => s.tickSubtask);
  const addSubtask = useFira((s) => s.addSubtask);
  const setSubtaskTitle = useFira((s) => s.setSubtaskTitle);
  const deleteSubtask = useFira((s) => s.deleteSubtask);
  const reorderSubtasks = useFira((s) => s.reorderSubtasks);
  const setTaskDescription = useFira((s) => s.setTaskDescription);
  const setTaskTitle = useFira((s) => s.setTaskTitle);
  const setTaskEstimate = useFira((s) => s.setTaskEstimate);
  const setTaskStatus = useFira((s) => s.setTaskStatus);
  const setTaskSection = useFira((s) => s.setTaskSection);
  const setTaskSprint = useFira((s) => s.setTaskSprint);
  const setTaskExternalId = useFira((s) => s.setTaskExternalId);
  const setTaskExternalUrl = useFira((s) => s.setTaskExternalUrl);
  const setTaskAssignee = useFira((s) => s.setTaskAssignee);
  const setTaskTags = useFira((s) => s.setTaskTags);
  const deleteTask = useFira((s) => s.deleteTask);
  const updateBlock = useFira((s) => s.updateBlock);
  const deleteBlock = useFira((s) => s.deleteBlock);
  const upsertBlock = useFira((s) => s.upsertBlock);
  const pushBlockToJira = useFira((s) => s.pushBlockToJira);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  // Move dialog: `moveOpen` is the dialog, `pendingMoveTo` is the target
  // chosen inside it (null until the user picks, so the dialog can never
  // commit a move nobody selected).
  const [moveOpen, setMoveOpen] = useState(false);
  const [pendingMoveTo, setPendingMoveTo] = useState<UUID | null>(null);
  const [moveBusy, setMoveBusy] = useState(false);
  const [moveError, setMoveError] = useState<string | null>(null);
  useEffect(() => {
    setMoveOpen(false);
    setPendingMoveTo(null);
    setMoveError(null);
  }, [taskId]);
  // Description edit mode is lifted here so the Pencil button in the
  // section heading can toggle it — the editor itself no longer enters
  // edit mode on a body click.
  const [descEditing, setDescEditing] = useState(false);
  // Sidebar collapsible — gives the description / subtasks / time-blocks
  // pane the full modal width, which matters most on phones where the
  // 220 px sidebar otherwise eats two-thirds of the viewport. Default
  // closed on narrow viewports, open on desktop.
  const [sideOpen, setSideOpen] = useState(() =>
    typeof window === 'undefined'
      ? true
      : !window.matchMedia('(max-width: 700px)').matches,
  );

  const [attachmentPreview, setAttachmentPreview] = useState<{
    a: Attachment;
    content: string | null;
    text: string | null;
    error: string | null;
  } | null>(null);
  const getAttachment = useFira((s) => s.getAttachment);
  const [attachmentForDelete, setDeleteAttachment] = useState<Attachment | null>(null);
  const deleteAttachment = useFira((s) => s.deleteAttachment);
  const pollChanges = useFira((s) => s.pollChanges);
  const previewAttachment = attachmentPreview?.a;
  useEffect(() => { setAttachmentPreview(null); }, [taskId]);
  useEffect(() => {
    if (!previewAttachment) return;
    const controller = new AbortController();
    let cancelled = false;
    let content: string | null = null;
    const load = async () => {
      try {
        content = await getAttachment(previewAttachment.id, controller.signal);
        if (cancelled) {
          URL.revokeObjectURL(content);
          return;
        }
        const kind = previewKind(previewAttachment);
        const text = kind === 'text' || kind === 'markdown'
          ? await fetch(content, { signal: controller.signal }).then((response) => {
            if (!response.ok) throw new Error('Could not load preview.');
            return response.text();
          })
          : null;
        if (!cancelled) {
          setAttachmentPreview({ a: previewAttachment, content, text, error: null });
        }
      } catch {
        if (!cancelled) {
          setAttachmentPreview({
            a: previewAttachment, content: null, text: null,
            error: 'Could not load preview. Please close it and try again.',
          });
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
      controller.abort();
      if (content) URL.revokeObjectURL(content);
    };
  }, [previewAttachment, getAttachment]);
  // Markdown previews resolve relative image/link paths to this task's other
  // attachments; linked attachments open in this same preview.
  const taskAttachments = task?.attachments;
  const previewMdComponents = useMemo(
    () => attachmentComponents(taskAttachments ?? [], (a) =>
      setAttachmentPreview({ a, content: null, text: null, error: null })),
    [taskAttachments],
  );
  const [attachmentError, setAttachmentError] = useState<string | null>(null);
  // Direct attachments: a typed note or a paste (image / file / text) becomes
  // a draft that the composer names and uploads — no file picker involved.
  const [composerDraft, setComposerDraft] = useState<AttachmentDraft | null>(null);
  useEffect(() => { setComposerDraft(null); }, [taskId]);
  useEffect(() => {
    if (composerDraft || attachmentPreview || confirmingDelete || attachmentForDelete) return;
    const onPaste = (e: ClipboardEvent) => {
      const draft = draftFromPaste(e);
      if (!draft) return;
      e.preventDefault();
      setComposerDraft(draft);
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  }, [composerDraft, attachmentPreview, confirmingDelete, attachmentForDelete]);
  // Reset description edit mode when the modal is reused for another task.
  useEffect(() => { setDescEditing(false); }, [taskId]);

  // Everywhere this task could go: the caller's visible projects, minus
  // where it already is.
  const moveCandidates = useMemo(
    () => projects.filter((p) => p.id !== task?.project_id),
    [projects, task?.project_id],
  );
  const taskSprintLabel = useMemo(() => {
    const sp = task?.sprint_id ? sprints.find((x) => x.id === task.sprint_id) : null;
    return sp ? sp.title : null;
  }, [task?.sprint_id, sprints]);
  const sprintOptions = useMemo(() => {
    const projectTracks = tracks.filter(t => t.project_id === task?.project_id)
      .sort((a, b) => a.sort_key.localeCompare(b.sort_key));
    const ordered = projectTracks.map(t => ({ id: t.id as UUID | null, title: t.title, color: t.color as string | undefined }));
    ordered.push({ id: null, title: 'No track', color: undefined });
    const date = (ms: number) => new Date(ms).toLocaleDateString('en-US', {
      day: 'numeric', month: 'short',
    });
    return [
      { value: '', label: 'No sprint' },
      ...ordered.flatMap(track => sprints
        .filter(s => s.project_id === task?.project_id && s.track_id === track.id)
        .sort((a, b) => (a.starts_on ?? '9999').localeCompare(b.starts_on ?? '9999') || a.sort_key.localeCompare(b.sort_key))
        .map(s => {
          // Sprint end dates are exclusive; show the last included date.
          const last = s.ends_on ? new Date(parseDateKey(s.ends_on)) : null;
          if (last) last.setDate(last.getDate() - 1);
          return { value: s.id, label: s.title, group: track.title, groupColor: track.color,
            dot: track.color ?? '',
            hint: s.starts_on && last ? `${date(parseDateKey(s.starts_on))} – ${date(last.getTime())}` : 'No dates' };
        })),
    ];
  }, [tracks, sprints, task?.project_id]);
  const moveTarget = useMemo(
    () => (pendingMoveTo ? projects.find((p) => p.id === pendingMoveTo) ?? null : null),
    [pendingMoveTo, projects],
  );
  // Everything the move costs, from local state — the store already
  // holds members, blocks, tags, tracks and sprints, correctly scoped, so
  // the dialog renders on picker change with no preflight round trip.
  const moveImpact = useMemo(() => {
    if (!task || !moveTarget) return null;
    const workspaceOwnerIds = new Set(
      (workspaceMembers ?? []).filter((m) => m.role === 'owner').map((m) => m.user_id),
    );
    return computeMoveImpact(task, moveTarget, {
      users, blocks, tags: allTags, tracks, sprints, workspaceOwnerIds,
    });
  }, [task, moveTarget, users, blocks, allTags, tracks, sprints, workspaceMembers]);

  const isMobile = useIsMobile();

  if (!task || !project) return null;

  const completed = taskCompletedMin(task, blocks);
  const planned = taskPlannedMin(task, blocks);
  const left = taskTimeLeft(task, blocks);
  const total = task.estimate_min ?? (completed + planned);
  const compPct = total ? (completed / total) * 100 : 0;
  const planPct = total ? (planned / total) * 100 : 0;

  // Newest first — the block you just added (or are most likely to be
  // editing) lands at the top of the list instead of the bottom.
  const taskBlocks = blocks
    .filter((b) => b.task_id === task.id)
    .map((b) => ({ b, ...blockToGrid(b.start_at, b.end_at) }))
    .sort((a, c) => Date.parse(c.b.start_at) - Date.parse(a.b.start_at));

  // Per-task external_url wins over the project's template — it's the
  // escape hatch for trackers (Notion, GitHub, design docs) where there's
  // no stable {key} pattern. Falls back to template-fill of external_id.
  const resolvedUrl: string | null = task.external_url
    ? task.external_url
    : task.external_id && project.external_url_template
      ? (project.external_url_template.includes('{key}')
          ? project.external_url_template.replace('{key}', encodeURIComponent(task.external_id))
          : project.external_url_template + encodeURIComponent(task.external_id))
      : null;

  // Only close when *both* the mousedown and the click landed on the
  // backdrop itself. A drag that starts on text inside the modal and
  // releases outside (text selection that overshoots) would otherwise
  // synthesize a click on the backdrop and dismiss the modal.
  const downOnBackdropRef = useRef(false);
  const previewContentType = attachmentPreview?.a?.content_type ?? '';
  const isImagePreview = previewContentType.startsWith('image/');
  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => { downOnBackdropRef.current = e.target === e.currentTarget; }}
      onClick={(e) => {
        const onBackdrop = e.target === e.currentTarget;
        if (onBackdrop && downOnBackdropRef.current) close(null);
        downOnBackdropRef.current = false;
      }}
    >
      <div className="modal" data-side={sideOpen ? 'open' : 'closed'} onClick={(e) => e.stopPropagation()}
          style={{ display: attachmentPreview == null ? 'flex' : 'none', ['--proj-color' as string]: project.color }}>
        <div className="modal-head">
          <span className="modal-proj-chip">
            <span className="proj-dot" style={{ background: project.color }} />
            {project.title}
          </span>
          {taskSprintLabel && (
            <>
              <ChevronRight size={12} strokeWidth={1.5} className="modal-crumb-sep" aria-hidden />
              <span className="modal-crumb">{taskSprintLabel}</span>
            </>
          )}
          <span className="grow" />
          {/* Grouped so the head's trailing controls can carry the side
              pane's tint and sit directly above it as one column —
              see .modal-head-actions. */}
          <div className="modal-head-actions">
            <CopyTaskLinkButton taskId={task.id} />
            <button
              className="icon-btn modal-head-danger"
              onClick={() => setConfirmingDelete(true)}
              title="Delete task"
              aria-label="Delete task"
            >
              <Trash2 size={15} strokeWidth={1.75} />
            </button>
            <button
              className="icon-btn"
              onClick={() => setSideOpen((v) => !v)}
              title={sideOpen ? 'Hide details' : 'Show details'}
              aria-label={sideOpen ? 'Hide details' : 'Show details'}
              aria-pressed={sideOpen}
            >
              {sideOpen
                ? <PanelRightClose size={15} strokeWidth={1.75} />
                : <PanelRightOpen size={15} strokeWidth={1.75} />}
            </button>
            <button className="icon-btn" onClick={() => close(null)} title="Close (Esc)" aria-label="Close">
              <X size={15} strokeWidth={1.75} />
            </button>
          </div>
        </div>
        <div className="modal-body" data-side={sideOpen ? 'open' : 'closed'}>
          <div className="modal-main">
            <TitleEditor key={task.id} value={task.title} onSave={(v) => setTaskTitle(task.id, v)} />
            {task.estimate_min != null && (
              <>
                <div className="est-bar" style={{ display: task.has_private_time ? 'none' : undefined }}>
                  <div className="seg-spent" style={{ width: `${Math.min(100, compPct)}%` }} />
                  <div className="seg-planned" style={{ width: `${Math.min(100 - compPct, planPct)}%` }} />
                </div>
                <div className="est-meta">
                  <span><strong>{fmtMin(completed)}</strong> {task.has_private_time ? 'visible done' : 'done'}</span>
                  <span className="est-meta-dot" aria-hidden>·</span>
                  <span><strong>{fmtMin(planned)}</strong> {task.has_private_time ? 'visible planned' : 'planned'}</span>
                  <span className="est-meta-dot" aria-hidden>·</span>
                  <span><strong>{fmtMin(task.estimate_min)}</strong> estimate</span>
                  <span className="est-meta-dot" aria-hidden>·</span>
                  {task.has_private_time ? <span title="Time left cannot be calculated from visible blocks">Private time excluded</span>
                    : left != null && left < 0
                      ? <span className="est-over"><strong>+{fmtMin(-left)}</strong> over</span>
                      : <span><strong>{fmtMin(Math.max(0, left ?? 0))}</strong> left</span>}
                </div>
              </>
            )}


            <SectionHeading
              title="Description"
              trailing={
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  {!descEditing && (
                    <button
                      type="button"
                      className="tm-section-btn"
                      onClick={() => setDescEditing(true)}
                      title="Edit description"
                      aria-label="Edit description"
                    >
                      <Pencil size={14} strokeWidth={1.75} />
                    </button>
                  )}
                  <CopyMarkdownButton task={task} />
                </span>
              }
            />
            <DescriptionEditor
              taskId={task.id}
              attachments={task.attachments}
              value={task.description_md}
              editing={descEditing}
              setEditing={setDescEditing}
              onSave={(v) => setTaskDescription(task.id, v)}
            />

            <SectionHeading
              title="Subtasks"
              hint={task.subtasks.length > 0
                ? `${task.subtasks.filter((s) => s.done).length}/${task.subtasks.length}`
                : undefined}
            />
            <SubtaskList
              subtasks={task.subtasks}
              onTick={(sid) => tickSubtask(task.id, sid)}
              onSetTitle={(sid, v) => setSubtaskTitle(task.id, sid, v)}
              onDelete={(sid) => deleteSubtask(task.id, sid)}
              onReorder={(ids) => reorderSubtasks(task.id, ids)}
              onAdd={(title, afterId) => addSubtask(task.id, title, afterId)}
            />

            <SectionHeading
              title="Attachments"
              trailing={
                <span className="task-attachment-actions">
                  <button
                    className="tm-section-btn"
                    type="button"
                    onClick={() => setComposerDraft(emptyTextDraft())}
                    title="Create attachment (or paste one anywhere in this task)"
                    aria-label="Create attachment"
                  >
                    <FilePlus2 size={14} strokeWidth={1.75} />
                  </button>
                  {AddAttachmentButton({task, setError: setAttachmentError})}
                </span>
              }
            />
            <AttachmentList
              attachments={task.attachments}
              error={attachmentError}
              onDownload={async (attachment) => {
                let content = await api.getAttachmentBlobUrl(attachment.id);
                api.triggerDownloadAttachment(attachment, content);
              }}
              onCopyLink={async (attachment) => {
                const url = api.getAttachmentUrl(attachment.id);
                try {
                  await navigator.clipboard.writeText(url);
                } catch {
                  // Clipboard unavailable (insecure context / denied) — fail silently.
                }
              }}
              onDelete={(attachment) => setDeleteAttachment(attachment)}
              onPreview={(attachment) => {
                setAttachmentPreview({ a: attachment, content: null, text: null, error: null });
              }}
            />

            <SectionHeading
              title="Time blocks"
              hint={taskBlocks.length > 0 ? String(taskBlocks.length) : undefined}
              trailing={
                meId ? (
                  <button
                    className="btn btn-ghost btn-sm tm-section-add"
                    type="button"
                    onClick={() => {
                      // New block defaults: assignee = me, ends at the
                      // next 15-min boundary (so 22:16 → 22:30), runs
                      // back one hour. Multi-day blocks aren't a thing
                      // here yet, so if "end − 1h" would cross midnight
                      // we clamp the start to 00:00 of end's day —
                      // 00:16 produces [00:00, 00:30], not [23:30, 00:30].
                      const end = new Date();
                      end.setSeconds(0, 0);
                      const m = end.getMinutes();
                      end.setMinutes(Math.ceil(m / 15) * 15);
                      const dayStart = new Date(end.getFullYear(), end.getMonth(), end.getDate());
                      const start = new Date(Math.max(end.getTime() - 60 * 60 * 1000, dayStart.getTime()));
                      upsertBlock({
                        id: crypto.randomUUID(),
                        task_id: task.id,
                        user_id: meId,
                        start_at: start.toISOString(),
                        end_at: end.toISOString(),
                        state: 'planned',
                        jira_worklog_id: null,
                        jira_sync_error: null,
                      });
                    }}
                    title="Add a 1h block ending now"
                    aria-label="Add time block"
                  >
                    <Plus size={12} strokeWidth={2} aria-hidden />
                    Add block
                  </button>
                ) : undefined
              }
            />
            {taskBlocks.length === 0 ? (
              <div className="tm-section-empty"></div>
            ) : <div className="tm-block-list">{taskBlocks.map(({ b, start_min, dur_min }) => (
                <BlockRow
                  key={b.id}
                  startAt={b.start_at}
                  state={b.state}
                  userId={b.user_id}
                  startMin={start_min}
                  durMin={dur_min}
                  taskDone={task.status === 'done'}
                  users={users}
                  meId={meId}
                  color={project.color}
                  onSave={(patch) => updateBlock(b.id, patch)}
                  onDelete={() => deleteBlock(b.id)}
                  jiraLinked={!!(project.jira_project_key && task.external_id)}
                  jiraWorklogId={b.jira_worklog_id}
                  jiraSyncError={b.jira_sync_error}
                  onPushJira={() => pushBlockToJira(b.id)}
                />
              ))}</div>}
          </div>
          <div className="modal-side">
            <div className="field">
              <h5>Project</h5>
              <ProjectEditor
                key={task.id}
                project={project}
                canMove={moveCandidates.length > 0}
                onEdit={() => { setMoveError(null); setPendingMoveTo(null); setMoveOpen(true); }}
              />
              {moveError && !moveOpen && <div className="move-error">{moveError}</div>}
            </div>
            <div className="field">
              <h5>Assignee</h5>
              <AssigneeEditor
                key={task.id}
                value={task.assignee_id}
                users={assigneeUsers}
                meId={meId}
                onChange={(uid) => setTaskAssignee(task.id, uid)}
              />
            </div>
            <div className="field">
              <h5>Status</h5>
              <StatusEditor
                key={task.id}
                value={task.status}
                onChange={(v) => setTaskStatus(task.id, v)}
              />
            </div>
            <div className="field">
              <h5>Estimate</h5>
              <EstimateEditor
                key={task.id}
                value={task.estimate_min}
                onSave={(v) => setTaskEstimate(task.id, v)}
              />
            </div>
            {(
              <div className="field">
                <h5>Tags</h5>
                <TagEditor
                  key={task.id}
                  compact
                  projectId={project.id}
                  selected={task.tag_ids}
                  allTags={allTags}
                  onChange={(ids) => setTaskTags(task.id, ids)}
                />
              </div>
            )}
            <div className="field">
              <h5>Issue link</h5>
              <ExternalLinkEditor
                key={task.id}
                label={task.external_id}
                url={task.external_url}
                resolvedUrl={resolvedUrl}
                hasTemplate={!!project.external_url_template}
                onSaveLabel={(v) => setTaskExternalId(task.id, v)}
                onSaveUrl={(v) => setTaskExternalUrl(task.id, v)}
              />
              {project.jira_project_key && !task.external_id && (
                <JiraPushControl key={task.id} taskId={task.id} jiraProjectKey={project.jira_project_key} />
              )}
            </div>
            <div className="field">
              <h5>Section</h5>
              <SectionEditor
                key={task.id}
                value={task.section}
                onChange={(v) => setTaskSection(task.id, v)}
              />
            </div>
            <div className="field">
              <h5>Sprint</h5>
              <Select key={task.id} value={task.sprint_id ?? ''} options={sprintOptions}
                title="Sprint" menuMinWidth={340} variant="inline"
                onChange={value => {
                  if (value !== (task.sprint_id ?? '')) setTaskSprint(task.id, value || null);
                }} />
            </div>
            <div className="modal-side-meta">
              <CreatorDisplay userId={task.created_by} users={users} meId={meId} createdAt={task.created_at} />
            </div>
          </div>
        </div>
        {moveOpen && (
          <MoveTaskModal
            taskTitle={task.title}
            fromProjectTitle={project.title}
            candidates={moveCandidates}
            toProject={moveTarget}
            onSelectProject={(id) => { setMoveError(null); setPendingMoveTo(id); }}
            impact={moveImpact}
            busy={moveBusy}
            error={moveError}
            onCancel={() => { setMoveOpen(false); setPendingMoveTo(null); }}
            onConfirm={async () => {
              if (!moveTarget || !moveImpact) return;
              setMoveBusy(true);
              try {
                // Acknowledge only what the dialog actually showed. A
                // 409 then means the server found someone stranded that
                // we didn't — our membership state is stale, so
                // re-hydrate and let the user look at the real list
                // before deciding again.
                await moveTaskToProject(
                  task.id, moveTarget.id, moveImpact.stranded.length > 0,
                );
                setMoveOpen(false);
                setPendingMoveTo(null);
              } catch (e) {
                const stale = e instanceof HttpError && e.status === 409;
                setMoveError(
                  stale
                    ? `${e.message}. The list above is now up to date — confirm again to proceed.`
                    : e instanceof Error ? e.message : 'Move failed.',
                );
                if (stale) await hydrate();
                else { setMoveOpen(false); setPendingMoveTo(null); }
              } finally {
                setMoveBusy(false);
              }
            }}
          />
        )}
        {confirmingDelete && (
          <ConfirmDelete
            title="Delete task?"
            body={
              <p>
                <strong>{task.title}</strong> and all its subtasks and time blocks will be removed. This can't be undone.
              </p>
            }
            onCancel={() => setConfirmingDelete(false)}
            onConfirm={() => {
              setConfirmingDelete(false);
              deleteTask(task.id);
              close(null);
            }}
          />
        )}
      </div>
      {composerDraft && (
        <AttachmentComposer
          taskId={task.id}
          draft={composerDraft}
          crumb={`${project.title} / ${task.title}`}
          projectColor={project.color}
          onClose={() => setComposerDraft(null)}
        />
      )}
      <div>
        {attachmentForDelete && (
          <ConfirmDelete
            title="Delete attachment?"
            body={
              <p>
                <strong>{attachmentForDelete.filename}</strong> the file will be removed from storage and from task.
              </p>
            }
            onCancel={() => setDeleteAttachment(null)}
            onConfirm={async () => {
              setDeleteAttachment(null);
              await deleteAttachment(attachmentForDelete.id);
              await pollChanges();
            }}
          />
        )}
      </div>
      <div
        className="modal attachment-preview-modal"
        style={{ display: attachmentPreview ? 'flex' : 'none' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-head">
          <span className="proj-dot" style={{ background: project.color }} />
          <span className="ext">{project.title} / {task.title} / {attachmentPreview?.a?.filename}</span>
          <span className="grow" />
          <button className="icon-btn" title="Close (Esc)" aria-label="Close" onClick={() => setAttachmentPreview(null)}>
            <ArrowLeft size={15} strokeWidth={1.75} />
          </button>
        </div>
        <div className="attachment-preview-body">
          {(() => {
            if (!attachmentPreview) return null;
            if (attachmentPreview.error) {
              return <div role="alert">{attachmentPreview.error}</div>;
            }
            if (!attachmentPreview.content) {
              return (
                <div className="attachment-preview-loading" role="status">
                  <Loader2 size={24} strokeWidth={1.75} className="attachment-spin" aria-hidden="true" />
                  <span>Loading preview…</span>
                </div>
              );
            }
            const kind = previewKind(attachmentPreview.a);
            if (kind === 'image') {
              return (
                <img
                  src={attachmentPreview?.content}
                  alt={attachmentPreview?.a?.filename ?? 'Attachment preview'}
                  className="attachment-preview-asset attachment-preview-image"
                />
              );
            }
            if (kind === 'markdown') {
              return (
                <div className="desc-md attachment-preview-markdown">
                  {attachmentPreview.text != null ? (
                    <ReactMarkdown
                      remarkPlugins={[remarkGfm, remarkBreaks]}
                      urlTransform={attachmentUrlTransform}
                      components={previewMdComponents}
                    >
                      {attachmentPreview.text}
                    </ReactMarkdown>
                  ) : 'Loading…'}
                </div>
              );
            }
            if (kind === 'text') {
              return (
                <pre className="attachment-preview-text">
                  <code>{attachmentPreview.text}</code>
                </pre>
              );
            }
            if (kind === 'video') {
              return (
                <video
                  src={attachmentPreview?.content}
                  controls
                  className="attachment-preview-asset attachment-preview-video"
                />
              );
            }
            if (kind === 'pdf') {
              return (
                <embed
                  src={attachmentPreview?.content}
                  title={attachmentPreview?.a?.filename ?? 'Attachment preview'}
                  className="attachment-preview-asset attachment-preview-iframe"
                />
              );
            }
            return <div className="attachment-preview-unsupported">No preview available for this file type — use the download button instead.</div>;
          })()}
        </div>
      </div>
    </div>
  );
}

const MONTH_ABBR = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];

function SectionHeading({ title, hint, trailing }: {
  title: string;
  hint?: string;
  trailing?: React.ReactNode;
}) {
  return (
    <h5 className="tm-section-h">
      <span className="tm-section-h-title">{title}</span>
      {hint != null && <span className="tm-section-h-hint">· {hint}</span>}
      {trailing != null && <span className="tm-section-h-trailing">{trailing}</span>}
    </h5>
  );
}


// Editable + deletable row for a single time block in the task modal's
// "Time blocks" section. Click any of the date / time / duration cells
// to swap that cell into an input; blur or Enter commits, Escape
// reverts. The trash button removes the block. Date-time edits round-
// trip through ISO so the calendar (which renders from the same store)
// re-lays the block out without a refresh.
function BlockRow({
  startAt, state, userId, startMin, durMin, taskDone,
  users, meId, color, onSave, onDelete,
  jiraLinked, jiraWorklogId, jiraSyncError, onPushJira,
}: {
  startAt: string;
  state: 'planned' | 'completed';
  userId: UUID;
  startMin: number;
  durMin: number;
  taskDone: boolean;
  users: User[];
  meId: UUID | null;
  /// Project colour: the state toggle's dot is filled when completed,
  /// a ring when planned — the same reading as a calendar block.
  color: string;
  onSave: (patch: { start_at?: string; end_at?: string; state?: TimeBlock['state'] }) => void;
  onDelete: () => void;
  // Jira worklog sync — only rendered when the task is linked to a Jira
  // issue (project has a key + task has an external_id) *and* the block is
  // mine: the push authenticates as the block's owner, so logging someone
  // else's block would write a worklog into their Jira account (the server
  // rejects it too). Reruns of onPushJira after the first (jiraWorklogId
  // already set) update the existing worklog rather than creating a
  // duplicate.
  jiraLinked: boolean;
  jiraWorklogId: string | null;
  jiraSyncError: string | null;
  onPushJira: () => Promise<void>;
}) {
  const [jiraPushing, setJiraPushing] = useState(false);
  const isMine = userId === meId;
  const pushJira = async () => {
    if (jiraPushing || !isMine) return;
    setJiraPushing(true);
    try {
      await onPushJira();
    } finally {
      setJiraPushing(false);
    }
  };
  const stale = taskDone && state === 'planned';
  const startDate = new Date(startAt);
  const dateLabel = `${['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][startDate.getDay()]}, ${MONTH_ABBR[startDate.getMonth()]} ${startDate.getDate()}`;
  const u = users.find((x) => x.id === userId);

  // Each edit patches *only* the endpoint it owns so duration falls out
  // of the difference on the next render (parent re-derives durMin from
  // start_at / end_at). Multi-day blocks are a separate feature — for
  // now end must stay strictly after start on the same day.
  const ymd = { y: startDate.getFullYear(), m: startDate.getMonth(), d: startDate.getDate() };

  const saveDate = (yyyyMmDd: string) => {
    const [y, m, d] = yyyyMmDd.split('-').map((s) => parseInt(s, 10));
    if (!y || !m || !d) return;
    const newStart = new Date(y, m - 1, d, Math.floor(startMin / 60), startMin % 60, 0, 0);
    const endLocalMin = startMin + durMin;
    const newEnd = new Date(y, m - 1, d, Math.floor(endLocalMin / 60), endLocalMin % 60, 0, 0);
    onSave({ start_at: newStart.toISOString(), end_at: newEnd.toISOString() });
  };
  const saveStart = (hhmm: string) => {
    const [h, mi] = hhmm.split(':').map((s) => parseInt(s, 10));
    if (Number.isNaN(h) || Number.isNaN(mi)) return;
    const newStartMin = h * 60 + mi;
    if (newStartMin === startMin) return;
    if (newStartMin >= startMin + durMin) return;
    const newStart = new Date(ymd.y, ymd.m, ymd.d, h, mi, 0, 0);
    onSave({ start_at: newStart.toISOString() });
  };
  const saveEnd = (hhmm: string) => {
    const [h, mi] = hhmm.split(':').map((s) => parseInt(s, 10));
    if (Number.isNaN(h) || Number.isNaN(mi)) return;
    const newEndMin = h * 60 + mi;
    // 00:00 is a special case meaning "end of day" — saved as the next
    // day's 00:00 timestamp so duration runs out to the day boundary.
    // Native <input type="time"> only emits 00:00–23:59, so this is the
    // only way for the user to express "block runs to midnight".
    if (newEndMin === 0) {
      const newEnd = new Date(ymd.y, ymd.m, ymd.d + 1, 0, 0, 0, 0);
      if (newEnd.getTime() === Date.parse(startAt) + durMin * 60000) return;
      onSave({ end_at: newEnd.toISOString() });
      return;
    }
    if (newEndMin === startMin + durMin) return;
    if (newEndMin <= startMin) return;
    const newEnd = new Date(ymd.y, ymd.m, ymd.d, h, mi, 0, 0);
    onSave({ end_at: newEnd.toISOString() });
  };

  const startIsoVal = `${String(startMin / 60 | 0).padStart(2, '0')}:${String(startMin % 60).padStart(2, '0')}`;
  const endMin = startMin + durMin;
  // End-of-day blocks live as endMin === 1440 (next day's 00:00). The
  // native time input only accepts 00:00–23:59, so we feed it "00:00"
  // for that case and the saveEnd handler reads "00:00" right back as
  // "end of day". Display still reads "24:00" so the row stays
  // unambiguous.
  const endIsoVal = endMin >= 1440
    ? '00:00'
    : `${String(endMin / 60 | 0).padStart(2, '0')}:${String(endMin % 60).padStart(2, '0')}`;
  const dateInputVal = `${ymd.y}-${String(ymd.m + 1).padStart(2, '0')}-${String(ymd.d).padStart(2, '0')}`;

  return (
    <div className="tm-block-row" data-state={state}>
      <span className="avatar tm-block-ava" data-me={isMine} title={u?.name ?? '?'}>
        {u?.initials ?? '?'}
      </span>
      <BlockCell
        className="tm-block-date"
        display={dateLabel}
        inputType="date"
        inputValue={dateInputVal}
        onCommit={saveDate}
        title="Edit date"
      />
      <span className="tm-block-time">
        <BlockCell
          className="tm-block-time-cell"
          display={fmtClockShort(startMin)}
          inputType="time"
          inputValue={startIsoVal}
          onCommit={saveStart}
          title="Edit start time"
        />
        <span className="tm-block-time-sep"> – </span>
        <BlockCell
          className="tm-block-time-cell"
          display={fmtClockShort(endMin)}
          inputType="time"
          inputValue={endIsoVal}
          onCommit={saveEnd}
          title="Edit end time"
        />
      </span>
      <span className="tm-block-dur" title="Computed from start + end">{fmtMin(durMin)}</span>
      <button type="button" className="tm-block-state" data-state={state}
              style={{ ['--block-color' as string]: color }}
              aria-label={state === 'completed' ? 'Completed — mark as planned' : 'Planned — mark as completed'}
              title={state === 'completed' ? 'Mark as planned' : 'Mark as completed'}
              onClick={() => onSave({ state: state === 'completed' ? 'planned' : 'completed' })}>
        {stale && (
          <AlertTriangle size={12} strokeWidth={2} className="tm-block-warn" aria-label="Task is marked done, but this block is still planned." />
        )}
        <span className="tm-block-state-dot" aria-hidden />
        {/* Phones show the dot alone (filled = completed, ring = planned). */}
        <span className="tm-block-state-label">{state === 'completed' ? 'Completed' : 'Planned'}</span>
      </button>
      {/* Only your own blocks get the Jira control; others keep an empty
          slot so the columns still line up row to row. */}
      {jiraLinked && !isMine && <span className="tm-block-jira" aria-hidden />}
      {jiraLinked && isMine && (
        <button
          className="tm-section-btn tm-block-jira"
          data-tone={jiraSyncError ? 'error' : jiraWorklogId ? 'ok' : undefined}
          onClick={pushJira}
          disabled={jiraPushing || !isMine}
          title={
            !isMine
              ? jiraSyncError
                ? `${u?.name ?? 'This person'}'s block — sync failed: ${jiraSyncError}`
                : `Logged to Jira by ${u?.name ?? 'someone else'}`
              : jiraPushing
                ? 'Logging to Jira…'
                : jiraSyncError
                  ? `Sync failed: ${jiraSyncError} — click to retry`
                  : jiraWorklogId
                    ? 'Synced to Jira — click to re-sync'
                    : 'Log this block to Jira'
          }
        >
          {jiraPushing
            ? <Loader2 size={12} strokeWidth={1.75} className="sync-pill-spin" />
            : jiraSyncError
              ? <AlertTriangle size={12} strokeWidth={1.75} />
              : jiraWorklogId
                ? <Ticket size={12} strokeWidth={1.75} />
                : <RefreshCw size={12} strokeWidth={1.75} />}
        </button>
      )}
      <button
        className="tm-section-btn tm-block-del"
        data-danger
        onClick={onDelete}
        title="Delete block"
        aria-label="Delete block"
      >
        <Trash2 size={14} strokeWidth={1.75} />
      </button>
    </div>
  );
}

// One inline-editable cell. Click → swaps in a native input of the
// requested type, autofocuses it. Blur or Enter commits via onCommit;
// Escape reverts. Stays a span when not editing so the row layout is
// unchanged.
function BlockCell({
  className, display, inputType, inputValue, onCommit, title, placeholder,
}: {
  className: string;
  display: React.ReactNode;
  inputType: 'date' | 'time' | 'text';
  inputValue: string;
  onCommit: (v: string) => void;
  title: string;
  placeholder?: string;
}) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(inputValue);
  const ref = useRef<HTMLInputElement>(null);

  // Only resync draft from props while the cell is *not* being edited,
  // so an external store update mid-edit doesn't clobber the in-flight
  // draft.
  useEffect(() => { if (!editing) setDraft(inputValue); }, [inputValue, editing]);
  useEffect(() => { if (editing) ref.current?.focus(); }, [editing]);

  const commit = () => {
    setEditing(false);
    if (draft && draft !== inputValue) onCommit(draft);
    else setDraft(inputValue);
  };

  if (!editing) {
    return (
      <span className={`${className} tm-block-cell`}
            onClick={() => setEditing(true)}
            title={title}>
        {display}
      </span>
    );
  }
  return (
    <input
      ref={ref}
      className={`${className} tm-block-cell-input`}
      type={inputType}
      value={draft}
      placeholder={placeholder}
      onChange={(e) => setDraft(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => {
        if (e.key === 'Enter') { e.preventDefault(); commit(); }
        else if (e.key === 'Escape') { setDraft(inputValue); setEditing(false); }
      }}
    />
  );
}

function TitleEditor({ value, onSave }: { value: string; onSave: (v: string) => void }) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value);
  const ref = useRef<HTMLTextAreaElement>(null);

  useEffect(() => { setDraft(value); setEditing(false); }, [value]);
  useEffect(() => {
    if (!editing) return;
    const el = ref.current;
    if (!el) return;
    el.focus();
    el.setSelectionRange(el.value.length, el.value.length);
  }, [editing]);

  const commit = () => {
    const v = draft.trim();
    if (v && v !== value) onSave(v);
    else setDraft(value);
    setEditing(false);
  };

  if (!editing) {
    return (
      <h2 className="task-title-big" onClick={() => setEditing(true)} style={{ cursor: 'text' }}>
        {value}
      </h2>
    );
  }
  return (
    <textarea
      ref={ref}
      rows={1}
      className="task-title-big task-title-input"
      value={draft}
      onChange={(e) => setDraft(e.target.value)}
      onBlur={commit}
      name="task_title"
      autoComplete="off"
      autoCorrect="off"
      autoCapitalize="sentences"
      spellCheck={false}
      onKeyDown={(e) => {
        if (e.key === 'Enter') { e.preventDefault(); commit(); }
        else if (e.key === 'Escape') { setDraft(value); setEditing(false); }
      }}
    />
  );
}

// `attachment:<filename>` links in descriptions (written by task-cli, or by
// hand) resolve to the task's attachment with that filename. Raster images
// render inline; anything else is a link the server serves as a download.
const ATTACHMENT_SCHEME = 'attachment:';
const INLINE_IMAGE_EXTENSIONS = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp']);

function attachmentUrlTransform(url: string): string {
  return url.startsWith(ATTACHMENT_SCHEME) ? url : defaultUrlTransform(url);
}

// Returns the attachment a URL names, `null` for an `attachment:` URL that
// names nothing (shown as missing), or `undefined` when the URL isn't ours.
// Besides `attachment:<filename>`, plain relative paths (`data-flow.png`,
// `./img/data-flow.png`) resolve to a sibling attachment on the same task, so
// Markdown files written next to their images preview as intended.
function findAttachment(attachments: Attachment[], url: string | undefined): Attachment | null | undefined {
  if (!url) return undefined;
  if (url.startsWith(ATTACHMENT_SCHEME)) {
    let name = url.slice(ATTACHMENT_SCHEME.length);
    try { name = decodeURIComponent(name); } catch { /* keep as written */ }
    return attachments.find((a) => a.filename === name) ?? null;
  }
  return findRelativeAttachment(attachments, url) ?? undefined;
}

function findRelativeAttachment(attachments: Attachment[], url: string): Attachment | null {
  // Anything with a scheme (https:, data:, mailto:), absolute or
  // protocol-relative paths and in-page anchors are left alone.
  if (/^[a-z][a-z0-9+.-]*:/i.test(url) || /^[/#?]/.test(url)) return null;
  let path = url.replace(/[?#].*$/, '').replace(/^(\.\/)+/, '');
  try { path = decodeURIComponent(path); } catch { /* keep as written */ }
  if (!path) return null;
  const exact = attachments.find((a) => a.filename === path);
  if (exact) return exact;
  const unique = (pred: (a: Attachment) => boolean) => {
    const hits = attachments.filter(pred);
    return hits.length === 1 ? hits[0] : null;
  };
  const lower = path.toLowerCase();
  const base = lower.split('/').pop()!;
  return unique((a) => a.filename.toLowerCase() === lower)
    ?? unique((a) => a.filename.toLowerCase() === base);
}

function isInlineImage(a: Attachment): boolean {
  const ext = a.filename.split('.').pop()?.toLowerCase() ?? '';
  return INLINE_IMAGE_EXTENSIONS.has(ext);
}

function MissingAttachment({ url, children }: { url: string; children?: React.ReactNode }) {
  return (
    <span className="desc-attachment-missing" title={`No attachment named ${url.slice(ATTACHMENT_SCHEME.length)} on this task`}>
      <AlertTriangle size={12} strokeWidth={1.75} aria-hidden="true" />
      {children || url.slice(ATTACHMENT_SCHEME.length)}
    </span>
  );
}

// `onOpen`, when given, opens linked attachments in the in-app preview
// instead of a new tab.
function attachmentComponents(attachments: Attachment[], onOpen?: (a: Attachment) => void): Components {
  return {
    img: ({ src, alt }) => {
      const url = typeof src === 'string' ? src : undefined;
      const a = findAttachment(attachments, url);
      if (a === undefined) return <img src={url} alt={alt ?? ''} />;
      if (a === null) return <MissingAttachment url={url!}>{alt}</MissingAttachment>;
      const href = api.getAttachmentUrl(a.id);
      if (isInlineImage(a)) return <img src={href} alt={alt ?? a.filename} className="desc-attachment-image" />;
      return <a href={href} target="_blank" rel="noopener noreferrer">{alt || a.filename}</a>;
    },
    a: ({ href, children }) => {
      const a = findAttachment(attachments, href);
      if (a === undefined) return <a href={href}>{children}</a>;
      if (a === null) return <MissingAttachment url={href!}>{children}</MissingAttachment>;
      const url = api.getAttachmentUrl(a.id);
      if (onOpen) {
        return (
          <a href={url} onClick={(e) => {
            if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
            e.preventDefault();
            onOpen(a);
          }}>{children}</a>
        );
      }
      return <a href={url} target="_blank" rel="noopener noreferrer">{children}</a>;
    },
  };
}

function DescriptionEditor({ taskId, attachments, value, editing, setEditing, onSave }: {
  taskId: string;
  attachments: Attachment[];
  value: string;
  editing: boolean;
  setEditing: (v: boolean) => void;
  onSave: (v: string) => void;
}) {
  const ref = useRef<HTMLTextAreaElement>(null);
  const [draft, setDraft] = useState(value);
  const components = useMemo(() => attachmentComponents(attachments), [attachments]);

  // Keep the draft synced with the store while *not* editing, so an
  // external update (or task switch) refreshes it without clobbering an
  // in-flight edit.
  useEffect(() => { if (!editing) setDraft(value); }, [taskId, value, editing]);

  useLayoutEffect(() => {
    if (editing && ref.current) {
      const ta = ref.current;
      const scrollContainer =
        (ta.closest('.modal-main') as HTMLElement | null) ??
        (ta.closest('.modal') as HTMLElement | null);
      const prevScrollTop = scrollContainer?.scrollTop ?? 0;
      const prevScrollLeft = scrollContainer?.scrollLeft ?? 0;

      ta.focus({ preventScroll: true });
      ta.setSelectionRange(ta.value.length, ta.value.length);
      autosize(ta, { scrollTop: prevScrollTop, scrollLeft: prevScrollLeft });
    }
  }, [editing]);

  const commit = () => {
    if (draft !== value) onSave(draft);
    setEditing(false);
  };

  if (!editing) {
    return (
      <div className="desc-md" data-empty={!value}>
        {value ? (
          <ReactMarkdown
            remarkPlugins={[remarkGfm, remarkBreaks]}
            urlTransform={attachmentUrlTransform}
            components={components}
          >
            {value}
          </ReactMarkdown>
        ) : 'No description. Use the edit icon to add one.'}
      </div>
    );
  }
  return (
    <textarea
      ref={ref}
      className="desc-md desc-md-edit"
      value={draft}
      onChange={(e) => { setDraft(e.target.value); autosize(e.currentTarget); }}
      onBlur={commit}
      onKeyDown={(e) => {
        if (e.key === 'Escape') { setDraft(value); setEditing(false); }
        if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); commit(); }
      }}
      placeholder="Add a description…"
    />
  );
}

function autosize(ta: HTMLTextAreaElement, restoreScroll?: {scrollTop: number; scrollLeft: number}) {
  const scrollContainer =
    (ta.closest('.modal-main') as HTMLElement | null) ??
    (ta.closest('.modal') as HTMLElement | null);
  const prevParentScrollTop = restoreScroll?.scrollTop ?? scrollContainer?.scrollTop ?? 0;
  const prevParentScrollLeft = restoreScroll?.scrollLeft ?? scrollContainer?.scrollLeft ?? 0;
  const prevCursorTop = ta.scrollTop;
  const prevCursorLeft = ta.scrollLeft;
  const prevSelectionStart = ta.selectionStart;
  const prevSelectionEnd = ta.selectionEnd;

  ta.style.height = 'auto';
  ta.style.height = `${Math.max(ta.scrollHeight, 150)}px`;

  requestAnimationFrame(() => {
    if (scrollContainer) {
      scrollContainer.scrollTop = prevParentScrollTop;
      scrollContainer.scrollLeft = prevParentScrollLeft;
    }
    ta.scrollTop = prevCursorTop;
    ta.scrollLeft = prevCursorLeft;
    if (prevSelectionStart != null && prevSelectionEnd != null) {
      ta.setSelectionRange(prevSelectionStart, prevSelectionEnd);
    }
  });
}

// Build a markdown rendering of the task suitable for pasting into Notion,
// Jira (which accepts markdown-ish), Linear, etc. Keeps title + description
// + subtasks because that's the chunk a person typically wants to share —
// not estimates, blocks, or assignee.
function taskToMarkdown(task: Task): string {
  const lines: string[] = [];
  lines.push(`# ${task.title}`);
  if (task.description_md.trim()) {
    lines.push('');
    lines.push(task.description_md.trim());
  }
  if (task.subtasks.length > 0) {
    lines.push('');
    lines.push('## Subtasks');
    for (const s of task.subtasks) {
      lines.push(`- [${s.done ? 'x' : ' '}] ${s.title}`);
    }
  }
  return lines.join('\n');
}

function CopyMarkdownButton({ task }: { task: Task }) {
  const [copied, setCopied] = useState(false);
  const onClick = async () => {
    try {
      await navigator.clipboard.writeText(taskToMarkdown(task));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable (insecure context, permission denied) — fail
      // silently. Could fall back to a hidden textarea + execCommand, but
      // every browser we care about supports the async clipboard on https.
    }
  };
  return (
    <button
      type="button"
      className="tm-section-btn"
      data-copied={copied || undefined}
      onClick={onClick}
      title={copied ? 'Copied' : 'Copy title, description, and subtasks as markdown'}
    >
      {copied ? <Check size={14} strokeWidth={2} /> : <Copy size={14} strokeWidth={1.75} />}
    </button>
  );
}

// Copies a shareable deep link to this task (hash URL encoding the active
// workspace + task id). Lives in the modal header next to Delete — the
// "task-level actions" cluster. Uses the header's .icon-btn idiom.
function CopyTaskLinkButton({ taskId }: { taskId: UUID }) {
  const activeWorkspaceId = useFira((s) => s.activeWorkspaceId);
  const [copied, setCopied] = useState(false);
  const onClick = async () => {
    try {
      await navigator.clipboard.writeText(buildTaskLink(activeWorkspaceId, taskId));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable (insecure context / denied) — fail silently,
      // same posture as the copy-as-markdown button.
    }
  };
  return (
    <button
      className="icon-btn"
      onClick={onClick}
      title={copied ? 'Link copied' : 'Copy link to this task'}
      aria-label="Copy link to this task"
    >
      {copied
        ? <Check size={15} strokeWidth={2} />
        : <Link size={15} strokeWidth={1.75} />}
    </button>
  );
}

function AddAttachmentButton({ task, setError }: { task: Task, setError: (err: string | null) => void }) {
  const addAttachment = useFira((s) => s.addAttachment);
  const [uploading, setUploading] = useState(false);

  const onInput = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;
    const file = files[0];
    e.target.value = ''; // reset so re-picking the same file (e.g. after a swap) re-fires onChange

    if (file.size > MAX_ATTACHMENT_BYTES) {
      setError(`"${file.name}" is ${formatBytes(file.size)} — max is ${formatBytes(MAX_ATTACHMENT_BYTES)}.`);
      return;
    }

    setError(null);
    setUploading(true);
    try {
      await addAttachment(task.id, file);
    } finally {
      setUploading(false);
    }
  };

  return (
    <span className="task-attachment-wrap">
      <label
        className="task-attachment-label tm-section-btn"
        data-uploading={uploading || undefined}
        title={uploading ? 'Uploading…' : 'Add attachment'}
      >
        {uploading
          ? <Loader2 size={14} strokeWidth={2} className="attachment-spin" />
          : <Paperclip size={14} strokeWidth={1.75} />}
        <input
          id="task-attachment-input"
          type="file"
          accept={ACCEPT_FILES}
          style={{ display: 'none' }}
          disabled={uploading}
          onChange={onInput}
        />
      </label>
    </span>
  );
}

function AttachmentList({ attachments, onDownload, onCopyLink, onDelete, onPreview, error }: 
  { attachments: Array<Attachment>;
    onDownload: (attachment: Attachment) => void,
    onCopyLink: (attachment: Attachment) => Promise<void> | void,
    onDelete: (attachment: Attachment) => void,
    onPreview: (attachment: Attachment) => void,
    error: string | null }) {
  return (
    <div>
      {attachments.length === 0 ? (
        <span></span>
      ) : attachments.map((a) => (
        <AttachmentRow key={a.id} attachment={a}
          onDownload={() => onDownload(a)} onCopyLink={() => onCopyLink(a)} onPreview={() => onPreview(a)} onDelete={() => onDelete(a)} />
      ))}
      {error && <span className="task-attachment-error">{error}</span>}
    </div>
  );
}

function AttachmentRow({ attachment, onDownload, onCopyLink, onPreview, onDelete }:
  { attachment: Attachment; onDownload: () => void; onCopyLink: () => Promise<void> | void; onPreview: () => void; onDelete: () => void }) {
  const [copied, setCopied] = useState(false);

  const onCopy = async () => {
    try {
      await onCopyLink();
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Fail silently, mirroring the task link copy handling.
    }
  };

  return (
    <div className="attachment-item">
      <span className="attachment-item-text" onClick={onPreview}>
        {attachment.filename}
      </span>
      <button className="tm-section-btn attachment-item-btn" onClick={onDownload} title="Download">
        <Download size={14} strokeWidth={1.75} />
      </button>
      <button
        className="tm-section-btn attachment-item-btn"
        data-copied={copied || undefined}
        onClick={onCopy}
        title={copied ? 'Copied' : 'Copy link'}
      >
        {copied ? <Check size={14} strokeWidth={2} /> : <Link size={14} strokeWidth={1.75} />}
      </button>
      <button className="tm-section-btn attachment-item-btn" data-danger onClick={onDelete} title="Remove">
        <X size={14} strokeWidth={1.75} />
      </button>
    </div>
  );
}

// Reusable. The list is intentionally taskId-agnostic so it can drive
// either store-backed subtasks (TaskModal) or local-state subtasks
// (TaskModalDraft) — callers bind their own backing through the per-id
// callbacks. Reorder is handed back as an ordered array of ids; the
// caller decides how to apply it (store op vs. local setState).
export function SubtaskList({
  subtasks, onTick, onSetTitle, onDelete, onReorder, onAdd,
}: {
  subtasks: Array<{ id: string; title: string; done: boolean }>;
  onTick: (subId: string) => void;
  onSetTitle: (subId: string, v: string) => void;
  onDelete: (subId: string) => void;
  onReorder: (orderedIds: string[]) => void;
  onAdd: (title: string, afterId?: string) => string | null;
}) {
  const [draggedId, setDraggedId] = useState<string | null>(null);
  const [dropAt, setDropAt] = useState<{ id: string; pos: 'before' | 'after' } | null>(null);
  // The id of a row that should mount in edit mode. Set when Enter on
  // a subtask creates the next one — that next row reads the focusId
  // once on mount and self-edits, then we clear so future renders are
  // unaffected.
  const [focusId, setFocusId] = useState<string | null>(null);

  const reorderTo = (draggedSubId: string, dropAtVal: { id: string; pos: 'before' | 'after' }) => {
    if (!draggedSubId || draggedSubId === dropAtVal.id) return;
    const ids = subtasks.map((s) => s.id);
    const from = ids.indexOf(draggedSubId);
    const targetIdx = ids.indexOf(dropAtVal.id);
    if (from === -1 || targetIdx === -1) return;
    ids.splice(from, 1);
    let insertAt = targetIdx;
    if (from < targetIdx) insertAt -= 1;
    if (dropAtVal.pos === 'after') insertAt += 1;
    ids.splice(insertAt, 0, draggedSubId);
    onReorder(ids);
  };

  const commitReorder = () => {
    if (draggedId && dropAt) reorderTo(draggedId, dropAt);
    setDraggedId(null);
    setDropAt(null);
  };

  // Touch-only pointer-events flow on the grip — same shape as the
  // list task-grip drag. setPointerCapture so subsequent moves come
  // back to the grip even when the finger leaves the row.
  const touchDraggedRef = useRef<string | null>(null);
  const touchDropAtRef = useRef<{ id: string; pos: 'before' | 'after' } | null>(null);
  const onGripTouchStart = (subId: string) => {
    touchDraggedRef.current = subId;
    touchDropAtRef.current = null;
    setDraggedId(subId);
    setDropAt(null);
  };
  const onGripTouchMove = (clientX: number, clientY: number) => {
    const dragged = touchDraggedRef.current;
    if (!dragged) return;
    const el = document.elementFromPoint(clientX, clientY) as HTMLElement | null;
    const rowEl = el?.closest('[data-subtask-id]') as HTMLElement | null;
    if (rowEl && rowEl.dataset.subtaskId && rowEl.dataset.subtaskId !== dragged) {
      const rect = rowEl.getBoundingClientRect();
      const pos: 'before' | 'after' = clientY < rect.top + rect.height / 2 ? 'before' : 'after';
      const next = { id: rowEl.dataset.subtaskId, pos };
      touchDropAtRef.current = next;
      setDropAt(next);
    }
  };
  const onGripTouchEnd = () => {
    const dragged = touchDraggedRef.current;
    const dropAtVal = touchDropAtRef.current;
    touchDraggedRef.current = null;
    touchDropAtRef.current = null;
    if (dragged && dropAtVal) reorderTo(dragged, dropAtVal);
    setDraggedId(null);
    setDropAt(null);
  };

  return (
    <div
      className="modal-subtasks"
      // Container-level drop target: the gaps between rows aren't covered
      // by any SubtaskRow, so without this the cursor flickers to the
      // "no-drop" glyph there and a release lands nowhere. Keep the whole
      // list droppable and commit against the last-hovered row marker.
      onDragOver={draggedId ? (e) => {
        if (!e.dataTransfer.types.includes('text/plain')) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
      } : undefined}
      onDrop={draggedId ? (e) => { e.preventDefault(); commitReorder(); } : undefined}
    >
      {subtasks.map((s) => (
        <SubtaskRow
          key={s.id}
          id={s.id}
          title={s.title}
          done={s.done}
          autoEdit={focusId === s.id}
          onAutoEditConsumed={() => setFocusId(null)}
          onEnterAdd={() => {
            const newId = onAdd('', s.id);
            if (newId) setFocusId(newId);
          }}
          onToggle={() => onTick(s.id)}
          onSave={(v) => onSetTitle(s.id, v)}
          onDelete={() => onDelete(s.id)}
          onDragStart={(id) => setDraggedId(id)}
          onDragOver={(id, pos) => setDropAt((cur) =>
            cur?.id === id && cur.pos === pos ? cur : { id, pos }
          )}
          onDragLeave={() => { /* keep last marker until pointer enters another row */ }}
          onDrop={commitReorder}
          // Always fires on the drag source when the gesture ends, even on
          // a cancelled/off-target release — the reliable place to clear
          // the dragged id and drop marker so the blue line can't stick.
          onDragEnd={() => { setDraggedId(null); setDropAt(null); }}
          onGripTouchStart={onGripTouchStart}
          onGripTouchMove={onGripTouchMove}
          onGripTouchEnd={onGripTouchEnd}
          dropMark={dropAt?.id === s.id ? dropAt.pos : null}
        />
      ))}
      <AddSubtaskRow
        onAdd={(title) => onAdd(title)}
        bare={subtasks.length === 0}
      />
    </div>
  );
}

function SubtaskRow({
  id, title, done, autoEdit, onAutoEditConsumed, onEnterAdd,
  onToggle, onSave, onDelete,
  onDragStart, onDragOver, onDragLeave, onDrop, onDragEnd,
  onGripTouchStart, onGripTouchMove, onGripTouchEnd,
  dropMark,
}: {
  id: string;
  title: string;
  done: boolean;
  autoEdit: boolean;
  onAutoEditConsumed: () => void;
  onEnterAdd: () => void;
  onToggle: () => void;
  onSave: (v: string) => void;
  onDelete: () => void;
  onDragStart: (id: string) => void;
  onDragOver: (id: string, pos: 'before' | 'after') => void;
  onDragLeave: () => void;
  onDrop: () => void;
  onDragEnd: () => void;
  onGripTouchStart: (id: string) => void;
  onGripTouchMove: (clientX: number, clientY: number) => void;
  onGripTouchEnd: () => void;
  dropMark: 'before' | 'after' | null;
}) {
  const [editing, setEditing] = useState(autoEdit);
  const [draft, setDraft] = useState(title);
  // Where the last mouse press landed — a drag that starts on the
  // checkbox, the remove button or the edit field is cancelled.
  const downTarget = useRef<HTMLElement | null>(null);
  const ref = useAutosizeTextarea(draft, editing);

  useEffect(() => { setDraft(title); }, [title]);
  useEffect(() => {
    if (!editing) return;
    const el = ref.current;
    if (!el) return;
    el.focus();
    el.setSelectionRange(el.value.length, el.value.length);
  }, [editing]);
  // One-shot: when the parent flags this row as the just-created
  // "next subtask" (Enter-on-previous), drop into edit mode and tell
  // the parent to clear its focusId so future re-renders aren't
  // affected.
  useEffect(() => {
    if (autoEdit) {
      setEditing(true);
      onAutoEditConsumed();
    }
  }, [autoEdit, onAutoEditConsumed]);

  const commit = () => {
    const v = draft.trim();
    if (!v) {
      onDelete();
      return;
    }
    if (v !== title) onSave(v);
    setEditing(false);
  };

  // Long-press-to-drag anywhere on the row. Same shape as the list
  // version: pointer events drive pre-lock state, but once locked we
  // attach a non-passive document touchmove listener — the only way
  // iOS Safari lets us suppress scroll mid-gesture.
  const rowTouchRef = useRef<{
    startX: number; startY: number;
    timer: number | null;
    locked: boolean;
    suppressClick: boolean;
    cleanup: (() => void) | null;
  } | null>(null);
  const lockRowDrag = () => {
    const t = rowTouchRef.current;
    if (!t) return;
    t.locked = true;
    t.timer = null;
    navigator.vibrate?.(8);
    onGripTouchStart(id);
    const onMove = (ev: TouchEvent) => {
      const touch = ev.touches[0];
      if (!touch) return;
      ev.preventDefault();
      onGripTouchMove(touch.clientX, touch.clientY);
    };
    const onEnd = () => {
      const ref = rowTouchRef.current;
      if (!ref) return;
      ref.cleanup?.();
      ref.cleanup = null;
      onGripTouchEnd();
      ref.suppressClick = true;
      window.setTimeout(() => { rowTouchRef.current = null; }, 50);
    };
    document.addEventListener('touchmove', onMove, { passive: false });
    document.addEventListener('touchend', onEnd);
    document.addEventListener('touchcancel', onEnd);
    t.cleanup = () => {
      document.removeEventListener('touchmove', onMove);
      document.removeEventListener('touchend', onEnd);
      document.removeEventListener('touchcancel', onEnd);
    };
  };
  const onRowPointerDown = (e: React.PointerEvent) => {
    if (e.pointerType !== 'touch') return;
    const targetEl = e.target as HTMLElement;
    if (targetEl.closest('.sc, .subtask-del, input, textarea')) return;
    if (editing) return;
    rowTouchRef.current = {
      startX: e.clientX, startY: e.clientY,
      timer: null, locked: false, suppressClick: false, cleanup: null,
    };
    rowTouchRef.current.timer = window.setTimeout(lockRowDrag, 220);
  };
  const onRowPointerMove = (e: React.PointerEvent) => {
    if (e.pointerType !== 'touch') return;
    const t = rowTouchRef.current;
    if (!t || t.locked) return;
    const dx = Math.abs(e.clientX - t.startX);
    const dy = Math.abs(e.clientY - t.startY);
    if (dx > 8 || dy > 8) {
      if (t.timer != null) window.clearTimeout(t.timer);
      rowTouchRef.current = null;
    }
  };
  const finishRowTouch = () => {
    const t = rowTouchRef.current;
    if (!t) return;
    if (t.timer != null) window.clearTimeout(t.timer);
    if (t.locked) return;
    t.cleanup?.();
    rowTouchRef.current = null;
  };

  return (
    <div
      className="subtask subtask-edit"
      data-done={done}
      data-drop-mark={dropMark ?? undefined}
      data-subtask-id={id}
      // Like a task row: drag the row itself with a mouse (no grip);
      // touch keeps the long-press below.
      draggable={!editing}
      onMouseDownCapture={(e) => { downTarget.current = e.target as HTMLElement; }}
      onDragStart={(e) => {
        if (downTarget.current?.closest('.sc, .subtask-del, textarea, input')) { e.preventDefault(); return; }
        e.dataTransfer.effectAllowed = 'move';
        e.dataTransfer.setData('text/plain', id);
        onDragStart(id);
      }}
      onDragEnd={onDragEnd}
      onDragOver={(e) => {
        if (!e.dataTransfer.types.includes('text/plain')) return;
        e.preventDefault();
        // Explicit move effect keeps the cursor from flickering to the
        // "no-drop" (blocked) glyph while hovering a valid row.
        e.dataTransfer.dropEffect = 'move';
        const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
        const pos: 'before' | 'after' = e.clientY < rect.top + rect.height / 2 ? 'before' : 'after';
        onDragOver(id, pos);
      }}
      onDragLeave={onDragLeave}
      onDrop={(e) => { e.preventDefault(); e.stopPropagation(); onDrop(); }}
      onPointerDown={onRowPointerDown}
      onPointerMove={onRowPointerMove}
      onPointerUp={(e) => { if (e.pointerType === 'touch') finishRowTouch(); }}
      onPointerCancel={(e) => { if (e.pointerType === 'touch') finishRowTouch(); }}
      onClickCapture={(e) => {
        // After a drag, suppress the click that would otherwise switch
        // the row into edit mode via .sname's onClick.
        if (rowTouchRef.current?.suppressClick) {
          e.stopPropagation();
          e.preventDefault();
        }
      }}
    >
      <span className="sc" onClick={onToggle} aria-label={done ? 'Mark not done' : 'Mark done'}>
        {done && <Check size={11} strokeWidth={3} />}
      </span>
      {editing ? (
        <textarea
          ref={ref}
          rows={1}
          className="subtask-edit-input"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={commit}
          name="subtask_title"
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="sentences"
          spellCheck={false}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              const v = draft.trim();
              // Enter on a blank row commits-to-delete (matches the
              // existing trim-empty contract). On a non-blank row,
              // commit the title and spawn a new subtask after this
              // one — matches the rich-text-editor convention where
              // Enter creates the next item.
              if (!v) { onDelete(); return; }
              if (v !== title) onSave(v);
              setEditing(false);
              onEnterAdd();
            }
            else if (e.key === 'Escape') { setDraft(title); setEditing(false); }
            else if (e.key === 'Backspace' && !draft) { e.preventDefault(); onDelete(); }
          }}
        />
      ) : (
        <span className="sname" onClick={() => setEditing(true)} style={{ cursor: 'text' }}>
          {title}
        </span>
      )}
      <button className="tm-section-btn subtask-del" data-danger onClick={onDelete} title="Remove">
        <X size={14} strokeWidth={1.75} />
      </button>
    </div>
  );
}

function AddSubtaskRow({ onAdd, bare }: { onAdd: (title: string) => void; bare: boolean }) {
  const [value, setValue] = useState('');
  const inputRef = useAutosizeTextarea(value);

  const commit = () => {
    const v = value.trim();
    if (v) onAdd(v);
    setValue('');
    inputRef.current?.focus();
  };

  return (
    <div className="subtask-add" data-editing="true" data-bare={bare || undefined}
         onClick={() => inputRef.current?.focus()}>
      {!bare && (
        <>
          <span className="sc-spacer" aria-hidden="true">
            <Plus size={11} strokeWidth={2} />
          </span>
        </>
      )}
      <textarea
        ref={inputRef}
        rows={1}
        className="subtask-add-input"
        value={value}
        onChange={(e) => setValue(e.target.value)}
        onBlur={() => {
          const v = value.trim();
          if (v) onAdd(v);
          setValue('');
        }}
        onKeyDown={(e) => {
          if (e.key === 'Enter') { e.preventDefault(); commit(); }
          else if (e.key === 'Escape') { setValue(''); inputRef.current?.blur(); }
        }}
        placeholder="Add subtask…"
        name="subtask_title"
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="sentences"
        spellCheck={false}
      />
    </div>
  );
}

function EstimateEditor({ value, onSave }: {
  value: number | null;
  onSave: (v: number | null) => void;
}) {
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState(value != null ? fmtMin(value) : '');
  const ref = useRef<HTMLInputElement>(null);

  useEffect(() => { setText(value != null ? fmtMin(value) : ''); }, [value]);
  useEffect(() => { if (editing) ref.current?.focus(); }, [editing]);

  const commit = () => {
    if (text.trim() === '') {
      if (value != null) onSave(null);
    } else {
      const parsed = parseEstimate(text);
      if (parsed != null && parsed !== value) onSave(parsed);
      else if (parsed == null) setText(value != null ? fmtMin(value) : '');
    }
    setEditing(false);
  };

  if (!editing) {
    return (
      <button type="button" className="field-btn" onClick={() => setEditing(true)} title="Edit estimate">
        <span className={`field-btn-text${value == null ? ' field-btn-empty' : ''}`}>
          {value != null ? fmtMin(value) : 'Set estimate'}
        </span>
      </button>
    );
  }

  return (
    <input
      ref={ref}
      className="side-input"
      value={text}
      onChange={(e) => setText(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => {
        if (e.key === 'Enter') { e.preventDefault(); commit(); }
        else if (e.key === 'Escape') {
          setText(value != null ? fmtMin(value) : '');
          setEditing(false);
        }
      }}
      placeholder="e.g. 1h 30m or 90m"
    />
  );
}

// Section tones reuse the status palette so the trigger pill colors land
// on the same accents users already learned from the Status picker:
// `now` → in-progress accent, `later` → todo, `recurring` → its own
// accent (ongoing commitments are visually distinct from one-shot work),
// `someday` → grey, `done` → done.
const SECTION_OPTIONS: Array<{ value: Section; label: string; tone: string }> = [
  { value: 'now', label: 'Now', tone: 'now' },
  { value: 'later', label: 'Later', tone: 'todo' },
  { value: 'recurring', label: 'Recurring', tone: 'recurring' },
  { value: 'someday', label: 'Someday', tone: 'someday' },
  { value: 'done', label: 'Done', tone: 'done' },
];

const STATUS_OPTIONS: Array<{ id: Status; label: string; tone: string }> = [
  { id: 'todo', label: 'Todo', tone: 'todo' },
  { id: 'in_progress', label: 'In progress', tone: 'now' },
  { id: 'done', label: 'Done', tone: 'done' },
];

// Generic toned-pill picker. Renders a button with a tone-colored label
// and a popover of toned options. The popover is portaled to the body
// with `position: fixed`, anchored under the trigger — same pattern as
// TagEditor — so it escapes the modal sidebar's overflow:auto and can
// stay visible without forcing the user to scroll the modal.
function TonedPicker<V extends string>({ value, options, onChange }: {
  value: V;
  options: Array<{ value: V; label: string; tone: string }>;
  onChange: (v: V) => void;
}) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);
  const popoverRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ top: number; left: number; width: number } | null>(null);
  const current = options.find((o) => o.value === value) ?? options[0];

  useLayoutEffect(() => {
    if (!open || !wrapRef.current) {
      setPos(null);
      return;
    }
    const place = () => {
      const a = wrapRef.current!.getBoundingClientRect();
      const m = popoverRef.current;
      const mh = m ? m.getBoundingClientRect().height : 0;
      const mw = m ? m.getBoundingClientRect().width : Math.max(a.width, 120);
      const spaceBelow = window.innerHeight - a.bottom;
      const flipUp = mh > 0 && spaceBelow < mh + 8 && a.top > mh + 8;
      const top = flipUp ? Math.max(8, a.top - mh - 4) : a.bottom + 4;
      const width = Math.max(a.width, mw);
      const left = Math.max(8, Math.min(a.left, window.innerWidth - width - 8));
      setPos({ top, left, width });
    };
    place();
    const raf = requestAnimationFrame(place);
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', place, true);
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: PointerEvent) => {
      const t = e.target as Node;
      if (
        (wrapRef.current && wrapRef.current.contains(t))
        || (popoverRef.current && popoverRef.current.contains(t))
      ) return;
      setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('pointerdown', onDoc);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onDoc);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  return (
    <div className="status-editor" ref={wrapRef}>
      <button className="status-trigger"
              data-tone={current.tone}
              onClick={() => setOpen((v) => !v)}>
        {current.label}
      </button>
      {open && createPortal(
        <div ref={popoverRef}
             className="status-popover"
             style={pos
               ? { position: 'fixed', top: pos.top, left: pos.left, width: pos.width }
               : { visibility: 'hidden', position: 'fixed', top: 0, left: 0 }}>
          {options.map((o) => (
            <button key={o.value}
                    className="status-option"
                    data-tone={o.tone}
                    data-selected={o.value === value}
                    onClick={() => { onChange(o.value); setOpen(false); }}>
              {o.label}
            </button>
          ))}
        </div>,
        document.body,
      )}
    </div>
  );
}

function StatusEditor({ value, onChange }: {
  value: Status;
  onChange: (v: Status) => void;
}) {
  const opts = useMemo(
    () => STATUS_OPTIONS.map((o) => ({ value: o.id, label: o.label, tone: o.tone })),
    [],
  );
  return <TonedPicker<Status> value={value} options={opts} onChange={onChange} />;
}

export function SectionEditor({ value, onChange }: {
  value: Section;
  onChange: (v: Section) => void;
}) {
  return <TonedPicker<Section> value={value} options={SECTION_OPTIONS} onChange={onChange} />;
}

function ExternalLinkEditor({ label, url, resolvedUrl, hasTemplate, onSaveLabel, onSaveUrl }: {
  label: string | null;
  url: string | null;
  resolvedUrl: string | null;
  hasTemplate: boolean;
  onSaveLabel: (v: string | null) => void;
  onSaveUrl: (v: string | null) => void;
}) {
  const [editing, setEditing] = useState(false);
  const [labelDraft, setLabelDraft] = useState(label ?? '');
  const [urlDraft, setUrlDraft] = useState(url ?? '');
  const labelRef = useRef<HTMLInputElement>(null);

  useEffect(() => { setLabelDraft(label ?? ''); }, [label]);
  useEffect(() => { setUrlDraft(url ?? ''); }, [url]);
  useEffect(() => { if (editing) labelRef.current?.focus(); }, [editing]);

  const commit = () => {
    const nextLabel = labelDraft.trim() === '' ? null : labelDraft.trim();
    const nextUrl = urlDraft.trim() === '' ? null : urlDraft.trim();
    if (nextLabel !== label) onSaveLabel(nextLabel);
    if (nextUrl !== url) onSaveUrl(nextUrl);
    setEditing(false);
  };
  const cancel = () => {
    setLabelDraft(label ?? '');
    setUrlDraft(url ?? '');
    setEditing(false);
  };

  if (editing) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
        <input
          ref={labelRef}
          className="side-input"
          value={labelDraft}
          onChange={(e) => setLabelDraft(e.target.value)}
          placeholder={hasTemplate ? 'Label (e.g. BDS-345)' : 'Label (e.g. Design doc)'}
          onKeyDown={(e) => {
            if (e.key === 'Enter') { e.preventDefault(); commit(); }
            else if (e.key === 'Escape') cancel();
          }}
        />
        <input
          className="side-input"
          value={urlDraft}
          onChange={(e) => setUrlDraft(e.target.value)}
          placeholder={hasTemplate ? 'URL (overrides template)' : 'URL (https://…)'}
          onKeyDown={(e) => {
            if (e.key === 'Enter') { e.preventDefault(); commit(); }
            else if (e.key === 'Escape') cancel();
          }}
        />
        <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
          <button className="btn" style={{ padding: '2px 8px', fontSize: 'var(--fs-12)' }} onClick={cancel}>Cancel</button>
          <button className="btn" style={{ padding: '2px 8px', fontSize: 'var(--fs-12)' }} onClick={commit}>Save</button>
        </div>
      </div>
    );
  }

  if (!label && !url) {
    return (
      <button type="button" className="field-btn" onClick={() => setEditing(true)}>
        <span className="field-btn-text field-btn-empty">Add link</span>
      </button>
    );
  }

  // Display: prefer label if set, otherwise the URL itself.
  const display = label ? `[${label}]` : url!;
  // The whole row edits; the link itself still opens in a new tab.
  return (
    <div className="field-btn" role="button" tabIndex={0} title="Edit link"
         onClick={() => setEditing(true)}
         onKeyDown={(e) => { if (e.key === 'Enter') setEditing(true); }}>
      {resolvedUrl ? (
        <a href={resolvedUrl} target="_blank" rel="noopener noreferrer"
           onClick={(e) => e.stopPropagation()}
           className="ext-link field-btn-text"
           title={resolvedUrl}>
          {display}
        </a>
      ) : (
        <span className="field-btn-text" title="No URL — add one here or set a template on the project.">
          {display}
        </span>
      )}
    </div>
  );
}

// "Create in Jira" affordance — only rendered when the project has a Jira
// project key configured and the task has no issue link yet (once pushed,
// the result lands in external_id/external_url and ExternalLinkEditor takes
// over the display, same as a manually-pasted link). Just a trigger button;
// the epic picker + confirm lives in its own modal (JiraCreateIssueModal)
// rather than expanding inline in the narrow sidebar field.
function JiraPushControl({ taskId, jiraProjectKey }: { taskId: UUID; jiraProjectKey: string }) {
  const jiraConnected = useFira((s) => s.jiraConnected);
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        type="button"
        className="jira-create-btn"
        onClick={() => setOpen(true)}
        title={jiraConnected ? 'Create a Jira issue for this task' : 'Connect Jira in Account Settings first'}
        disabled={!jiraConnected}
      >
        <Ticket size={14} strokeWidth={1.75} /> Create in Jira
      </button>
      {open && (
        <JiraCreateIssueModal
          taskId={taskId}
          jiraProjectKey={jiraProjectKey}
          onClose={() => setOpen(false)}
        />
      )}
    </>
  );
}

// Standalone modal: pick an epic (optional) and confirm the Jira issue
// create. Epics load lazily on mount, not preloaded on the field itself —
// most tasks never get pushed, so there's no reason to hit Jira's search
// endpoint until the user actually opens this.
function JiraCreateIssueModal({ taskId, jiraProjectKey, onClose }: {
  taskId: UUID;
  jiraProjectKey: string;
  onClose: () => void;
}) {
  const listJiraEpics = useFira((s) => s.listJiraEpics);
  const pushTaskToJira = useFira((s) => s.pushTaskToJira);
  const users = useFira((s) => s.users);
  const meId = useFira((s) => s.meId);
  // The issue is created with *my* Jira credentials, and the server assigns
  // it to whoever those belong to (jira.rs `create_issue`) — so the assignee
  // isn't a choice, it's a consequence. Shown read-only so that's obvious
  // before pressing Create, rather than a surprise in Jira afterwards.
  const me = users.find((u) => u.id === meId) ?? null;
  const [epics, setEpics] = useState<{ key: string; summary: string }[]>([]);
  const [loadingEpics, setLoadingEpics] = useState(true);
  const [epicKey, setEpicKey] = useState('');
  const [pushing, setPushing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    listJiraEpics(jiraProjectKey)
      .then((res) => { if (!cancelled) setEpics(res); })
      .catch((e) => { if (!cancelled) setError(e instanceof Error ? e.message : 'Failed to load epics'); })
      .finally(() => { if (!cancelled) setLoadingEpics(false); });
    return () => { cancelled = true; };
  }, [jiraProjectKey, listJiraEpics]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [onClose]);

  const confirm = async () => {
    setPushing(true);
    setError(null);
    try {
      await pushTaskToJira(taskId, epicKey || null);
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to create Jira issue');
      setPushing(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal np-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <span className="ext">Create in Jira</span>
          <span className="grow" />
          <button className="icon-btn" onClick={onClose} title="Close (Esc)" aria-label="Close">
            <X size={15} strokeWidth={1.75} />
          </button>
        </div>
        <div className="np-body">
          <label className="np-label">Epic</label>
          <Select
            value={epicKey}
            onChange={setEpicKey}
            disabled={loadingEpics || pushing}
            options={[
              { value: '', label: loadingEpics ? 'Loading epics…' : 'No epic' },
              ...epics.map((e) => ({ value: e.key, label: `${e.key} — ${e.summary}` })),
            ]}
          />
          <label className="np-label">Assignee</label>
          <div className="np-readonly-row" title="The issue is created with your Jira account, so it's assigned to you">
            <div className="avatar" data-me={!!me}>{me?.initials ?? '?'}</div>
            <span>{me ? `${me.name} (you)` : 'You'}</span>
            <span className="np-readonly-note">assigned automatically</span>
          </div>
          {error && <div className="np-error">{error}</div>}
          <div className="np-actions">
            <button className="btn" onClick={onClose} disabled={pushing}>Cancel</button>
            <button
              className="btn np-create"
              onClick={confirm}
              disabled={pushing || loadingEpics}
            >
              {pushing ? 'Creating…' : 'Create'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// Click-to-edit assignee picker — same affordance pattern as
// ExternalLinkEditor: read-only display with a pencil affordance,
// click pencil to open a searchable popover. Pressing Esc or clicking
// outside cancels; picking a row commits.
// Project display + a pencil that opens the move dialog.
//
// Deliberately dumb: it shows the current project and reports the click.
// The picker itself lives inside MoveTaskModal, not here — a <Select>
// in this sidebar would need its own click-away handling, and its menu
// portals to document.body, so the two compete and the option click
// gets eaten before it can fire.
function ProjectEditor({ project, canMove, onEdit }: {
  project: Project;
  canMove: boolean;
  onEdit: () => void;
}) {
  // Nowhere to move to in a one-project workspace, so it's static then.
  return (
    <button type="button" className="field-btn" disabled={!canMove}
            onClick={canMove ? onEdit : undefined}
            title={canMove ? 'Move to another project' : undefined}>
      <span className="proj-dot" style={{ background: project.color }} />
      <span className="field-btn-text">{project.title}</span>
    </button>
  );
}

function AssigneeEditor({ value, users, meId, onChange }: {
  value: UUID | null;
  users: User[];
  meId: UUID | null;
  onChange: (id: UUID | null) => void;
}) {
  const [editing, setEditing] = useState(false);
  const [query, setQuery] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const wrapRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const selected = users.find((u) => u.id === value) ?? null;

  // Float me to the top — assigning to yourself is the common case.
  const sorted = useMemo(() => {
    const q = query.trim().toLowerCase();
    return users
      .filter((u) => !q || u.name.toLowerCase().includes(q) || u.email.toLowerCase().includes(q))
      .sort((a, b) => {
        if (a.id === meId) return -1;
        if (b.id === meId) return 1;
        return a.name.localeCompare(b.name);
      });
  }, [users, query, meId]);

  useEffect(() => {
    if (!editing) return;
    setQuery('');
    setActiveIdx(0);
    requestAnimationFrame(() => inputRef.current?.focus());
  }, [editing]);

  useEffect(() => { setActiveIdx(0); }, [query]);

  useEffect(() => {
    if (!editing) return;
    const onDoc = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setEditing(false);
      }
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setEditing(false); };
    document.addEventListener('mousedown', onDoc);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDoc);
      document.removeEventListener('keydown', onKey);
    };
  }, [editing]);

  const pick = (id: UUID | null) => {
    if (id !== value) onChange(id);
    setEditing(false);
  };

  if (editing) {
    return (
      <div className="assignee-picker" ref={wrapRef}>
        <div className="user-popover assignee-popover">
          <input
            ref={inputRef}
            className="user-search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search people…"
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                setActiveIdx((i) => Math.min(sorted.length - 1, i + 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setActiveIdx((i) => Math.max(0, i - 1));
              } else if (e.key === 'Enter') {
                e.preventDefault();
                const u = sorted[activeIdx];
                if (u) pick(u.id);
              }
            }}
          />
          <div className="user-list">
            <button
              className="user-row"
              data-active={activeIdx === -1}
              onClick={() => pick(null)}
            >
              <div className="avatar" data-empty="true">·</div>
              <span className="user-row-name">Unassigned</span>
            </button>
            {sorted.map((u, i) => (
              <button
                key={u.id}
                className="user-row"
                data-active={i === activeIdx}
                onClick={() => pick(u.id)}
              >
                <div className="avatar" data-me={u.id === meId}>{u.initials}</div>
                <span className="user-row-name">{u.name}{u.id === meId ? ' (you)' : ''}</span>
                <span className="user-row-email">{u.email}</span>
              </button>
            ))}
          </div>
        </div>
      </div>
    );
  }

  return (
    <button type="button" className="field-btn" onClick={() => setEditing(true)} title="Change assignee">
      {selected
        ? <>
            <span className="avatar" data-me={selected.id === meId}>{selected.initials}</span>
            <span className="field-btn-text">{selected.name}{selected.id === meId ? ' (you)' : ''}</span>
          </>
        : <span className="field-btn-text field-btn-empty">Unassigned</span>}
    </button>
  );
}

// Multi-select tag picker. Selected tags render as chips with × to remove;
// `+` opens a popover that lists every project tag with a checkmark for the
// already-selected ones. Each toggle fires a single `task.set_tags` op
// (not per-add / per-remove), keeping the outbox tidy. No "create" here:
// tags are project structure, managed (created, renamed, recoloured,
// deleted) by project leads in project settings; the server enforces it.
export function TagEditor({
  projectId, selected, allTags, onChange, compact = false,
}: {
  projectId: UUID;
  selected: UUID[];
  allTags: Tag[];
  onChange: (ids: UUID[]) => void;
  /// Details-panel form: the whole value is one click target that opens
  /// the picker (where tags are toggled off), so chips drop their ×
  /// and there's no separate + — two tags fit on one line.
  compact?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const popoverRef = useRef<HTMLDivElement>(null);
  // Viewport-coordinate anchor so the popover escapes the modal's
  // overflow: auto sidebar instead of getting clipped inside it. Same
  // pattern as <Select>.
  const [pos, setPos] = useState<{ top: number; left: number; width: number } | null>(null);

  const projectTags = useMemo(
    () => allTags
      .filter((t) => t.project_id === projectId)
      .sort((a, b) => a.title.localeCompare(b.title)),
    [allTags, projectId],
  );
  const selectedSet = useMemo(() => new Set(selected), [selected]);
  const selectedTags = selected
    .map((id) => projectTags.find((t) => t.id === id))
    .filter((t): t is Tag => !!t);

  // No search box: a project has a handful of tags, so the picker just
  // lists them all.
  const filtered = projectTags;

  useLayoutEffect(() => {
    if (!open || !wrapRef.current) {
      setPos(null);
      return;
    }
    const place = () => {
      // Anchor to the whole Tags section row so the popover spans the
      // section's full width and sits flush under it, instead of clinging
      // to the small + button.
      const a = wrapRef.current!.getBoundingClientRect();
      const w = a.width;
      const m = popoverRef.current;
      const mh = m ? m.getBoundingClientRect().height : 0;
      const spaceBelow = window.innerHeight - a.bottom;
      const flipUp = mh > 0 && spaceBelow < mh + 8 && a.top > mh + 8;
      const top = flipUp ? Math.max(8, a.top - mh - 4) : a.bottom + 4;
      const left = Math.max(8, Math.min(a.left, window.innerWidth - w - 8));
      setPos({ top, left, width: w });
    };
    place();
    const raf = requestAnimationFrame(place);
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    // Watch the anchor row itself so adding / removing chips that grow
    // the row's height re-runs `place` and shifts the popover down with
    // it instead of leaving it floating in midair.
    const ro = new ResizeObserver(place);
    ro.observe(wrapRef.current);
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', place, true);
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: PointerEvent) => {
      const t = e.target as Node;
      if (
        (wrapRef.current && wrapRef.current.contains(t))
        || (popoverRef.current && popoverRef.current.contains(t))
      ) return;
      setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('pointerdown', onDoc);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onDoc);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const toggle = (id: UUID) => {
    if (selectedSet.has(id)) {
      onChange(selected.filter((x) => x !== id));
    } else {
      onChange([...selected, id]);
    }
  };
  const remove = (id: UUID) => onChange(selected.filter((x) => x !== id));

  return (
    <div className="tag-editor" ref={wrapRef}>
      {compact ? (
        <button
          ref={triggerRef}
          type="button"
          className="field-btn tag-editor-trigger"
          onClick={() => setOpen((v) => !v)}
          data-open={open || undefined}
          title="Edit tags"
        >
          {selectedTags.length === 0
            ? <span className="field-btn-empty">Add tags</span>
            : selectedTags.map((t) => (
              <span key={t.id} className="tag-chip" style={{ ['--tag-color' as string]: t.color }}>
                <span className="tag-chip-title">{t.title}</span>
              </span>
            ))}
        </button>
      ) : (
      <div className="tag-editor-row">
        {selectedTags.map((t) => (
          <span
            key={t.id}
            className="tag-chip"
            style={{ ['--tag-color' as string]: t.color }}
          >
            <span className="tag-chip-title">{t.title}</span>
            <button
              type="button"
              className="tag-chip-x"
              onClick={() => remove(t.id)}
              title={`Remove ${t.title}`}
              aria-label={`Remove ${t.title}`}
            >
              <X size={10} strokeWidth={2} />
            </button>
          </span>
        ))}
        <button
          ref={triggerRef}
          type="button"
          className="tag-editor-add"
          onClick={() => setOpen((v) => !v)}
          data-open={open || undefined}
          title="Add tag"
          aria-label="Add tag"
        >
          <Plus size={12} strokeWidth={1.75} />
        </button>
      </div>
      )}
      {open && createPortal(
        <div
          ref={popoverRef}
          className="tag-editor-popover"
          style={pos
            ? { position: 'fixed', top: pos.top, left: pos.left, width: pos.width }
            : { visibility: 'hidden', position: 'fixed', top: 0, left: 0 }}
        >
          <div className="tag-editor-list">
            {filtered.length === 0 && (
              <div className="tag-editor-empty">
                No tags yet. Project leads add
                tags in project settings.
              </div>
            )}
            {filtered.map((t) => {
              const isOn = selectedSet.has(t.id);
              return (
                <button
                  key={t.id}
                  type="button"
                  className="tag-editor-row-btn"
                  data-on={isOn || undefined}
                  style={{ ['--tag-color' as string]: t.color }}
                  onClick={() => toggle(t.id)}
                >
                  <span className="tag-editor-row-title">{t.title}</span>
                  {isOn && <Check size={12} strokeWidth={2} />}
                </button>
              );
            })}
          </div>
        </div>,
        document.body,
      )}
    </div>
  );
}

function CreatorDisplay({ userId, users, meId, createdAt }: {
  userId: UUID | null;
  users: User[];
  meId: UUID | null;
  createdAt: string;
}) {
  const user = userId ? users.find((x) => x.id === userId) ?? null : null;
  const name = !userId ? "Unknown" : user ? `${user.name}${user.id === meId ? " (you)" : ""}` : "Removed user";

  return (
    <>
      <span>Created by {name}</span>
      <span>{formatTaskCreatedAt(createdAt)}</span>
    </>
  );
}

function formatTaskCreatedAt(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "Created date unavailable";
  // "Oct 23, 2026 at 21:54"
  const day = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', year: 'numeric' }).format(date);
  return `${day} at ${date.getHours()}:${String(date.getMinutes()).padStart(2, '0')}`;
}
function Field({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="field">
      <h5>{label}</h5>
      <div className="field-value">{value}</div>
    </div>
  );
}
