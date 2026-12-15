# Fira design model: how it got here

This models today's design, read from the code. It is not a proposal. Sources:
`api/src/ops.rs` (`post_ops`, `apply_one`, `apply_payload`, `changes_for_user`),
`api/src/attachments.rs` (`upload_attachment`, `delete_task_attachments`),
`api/src/ensure_scope.rs` (`ensure_block_owner_allowed`),
`web/src/store/index.ts` (`pushOp`, `syncOutbox`, `pollChanges`, `applyRemoteOp`,
`applyBootstrap`, `switchWorkspace`, `addAttachment`), `web/src/App.tsx`,
`web/src/components/AttachmentComposer.tsx`, `setTaskSection`/`setTaskAssignee` and `loadOverlays` in the store, `api/migrations` (cascades), commit 27ef05f, `docs/spec.md` §2–§6.

### Rewritten: from a sync protocol to the decisions that make up Fira
```
module WebClient { knows: Editing, Sync; writes: LocalTask, Op; }
module SyncServer { knows: Tasks, Sync; writes: Task; }
```
**Assumed:** the interesting part of Fira is its offline-first sync, so the model was one task title, a tab and a server, with outbox, nudge and pull as messages.
**Broke:** the designer, looking at it in the player: "how primitive the system looks. All of the complexity is in the messages." It was cut by deployment (browser, server) and modelled the transport. That is the kind of technical layer Pulse leaves out. Projects, roles, time blocks, attachments and workspaces weren't there at all.
**Now:** modules by decision: `Membership`, `TaskList`, `Calendar`, `FileStore`, `ChangeFeed` (who is told what), `WebClient`, `Bucket`. Sync is still there, but as what each owner records and what `ChangeFeed` lets each tab see. The folder was renamed from `sync/` to `fira-design/`.
**Compared with the code's files:** they tell a similar story, with three exceptions. `ops.rs` holds the writes of both `TaskList` and `Calendar` (one file for every op). `ensure_scope.rs` is the access check that each owner runs for itself. The visibility rules in `changes_for_user` are a module of their own here (`ChangeFeed`), because who gets told what, including dev privacy, is a real decision.

### Kept from the first sketch: one client module
Every tab runs the same code, and a thing has one writer, so `AnnTab` and `BenTab` as separate modules couldn't each own a copy. Now there is one `WebClient`, with each person's copies as their own `LocalTask` and `LocalBlock` instances. Cost: knowledge checks can't separate tabs. This is a language gap (no module roles with many instances).

### Found while modelling: TaskList reaches into Calendar and FileStore
The run demanded `TaskList must know Calendar` (from `Task.spent`). Deleting a task named attachments and stored files that TaskList had never been told about. In the code, `task.delete` deletes the files through `delete_task_attachments`, and the time blocks go by `ON DELETE CASCADE`. Both are declared now (`reads: TimeBlock…, Attachment, StoredFile.attachment`) and left visible.

### Renamed: WebClient became WorkingCopy, and every module says what it takes care of
```
// A person's tab: applies their edits at once, queues them, picks the workspace, and decides which rows to apply and when to start over from a snapshot.
module WebClient { … }
// Object storage (S3, or a local folder): keeps bytes, knows nothing of tasks.
module Bucket { … }
```
**Assumed:** a module named after where it runs is fine as long as its comment lists what it does.
**Broke:** Pulse 0.3.4–0.3.7. "Where a part runs says little about what it is for", and the commonest LLM mistake is a browser/server split. The comment above was a list of mechanisms, not a responsibility.
**Now:** `WorkingCopy` takes care of a person's own copy of the workspace and of the changes the server has not accepted yet, and decides when to throw both away. That last decision is where every lost edit in `offline-edits.pulse` comes from, and the old name hid it.

### Corrected by the designer: Bucket stays
**Assumed (mine):** Bucket only keeps bytes and decides nothing, so it can go, or become equipment. I suggested removing it.
**Broke:** the designer: "files have to be stored somewhere and retrieved … there isn't a clear case here." And the model itself disagreed with me: `RemovedMemberUploads` and `NoOrphanFiles` only exist because Bucket's list of files is separate from FileStore's and not updated with it. Merging the two would have made the model assume what the code does not guarantee.
**Now:** Bucket stays, and its comment says why: its own list, which can disagree with FileStore's, and which nobody compares. Pulse 0.3.7 took the point into the skill: a second store that is not updated together with the first is modelled as a part of its own.

### Not done: the cascade as an explicit write
**Assumed (mine):** the `ON DELETE CASCADE` from tasks to time blocks should be shown as TaskList writing TimeBlock, so that the second writer is a finding.
**Broke:** in Pulse a status moves only by a message, and the database sends none. Inventing one would say that somebody tells Calendar, and nobody does.
**Now:** kept as the calculated `TimeBlock.erased`, which is "written by nobody": exactly what a cascade is. The same delete also takes subtasks and any goal pinned to the task (`0033_goals.sql`); goals are not modelled yet.

### Added: the list's sections and owners, and who keeps the rules between them
```
section: Section? from SectionSaved;
assignee: id Person? from AssigneeSaved;
```
**Assumed:** the first sketches had a task with a title only. The sync detail was modelled carefully, and what the List is for (Now, Later, …, and whose work it is) was missing: the "clever mechanism instead of the system" mistake, a second time.
**Found:** the rules "an unassigned task does not stay in Now" and "into Now means in progress" are applied by the tab (`setTaskAssignee`, `setTaskSection`) on its own copy, and sent as separate ops. The server stores each field as it comes (`ops.rs`, `task.set_section`). In `list-rules.pulse` Maya takes Landing off Cara while Cara starts it. **Both orders** break `NowHasOwner`: the order is not the problem. Each tab checked the rule on what it believed, and the only part that sees both changes doesn't check it.

### Races: played in both orders
**Assumed:** `ReloadAfterOffline` and `SwitchWorkspaceWhileQueued` let the bootstrap win the race with the 2 s tick, and the scenario chose that silently.
**Now:** each has its other order. `ReloadAfterPush` loses nothing, so for a reload the result depends on a race the person cannot see. `SwitchThenPush` loses the edit as well: `switchWorkspace` sets the new workspace before the bootstrap, the push goes out as a CaraHome request and is refused ("task not in scope"), and the snapshot clears it. For a switch the order is not the problem: an op does not remember which workspace it was made in.

### Replayed: the linked calendar stayed empty after a reload (27ef05f, Dec 11)
**Why:** replaying something that really went wrong is the strongest check there is. If the model can't show it, something is missing.
**Missing:** the model could not show it. It had no links. Added `Links` (whose calendar a person may see beside their own) and `LinkedView` (the overlay on a tab).
**Found:** `ReloadBeforeFix` breaks `LinkedCalendarShown` and `ReloadToday` doesn't. The fix asks again after the bootstrap. What it leaves in place: the first request is still made on the saved copy, before the server has answered, and every overlay loader is still silent on failure. Any other path that relies on the effects alone has the same problem.

## Guesses nobody has confirmed
- `TimeSpentKept` assumes completed time should outlive a deleted task. The README says completed blocks are the record of time spent. If deleting the time with the task is intended, drop the constraint.
- `NowHasOwner` comes from a comment in `setTaskAssignee`, not from a written rule. Is a task in Now without an owner wrong, or only shown oddly?
- In `ReloadBeforeFix`, why exactly the early request came back with nothing is assumed (it fails, and the failure is swallowed). The code shows the trigger, not the failure.
- `TabsConverge` and `LinkedCalendarShown` allow 1 min. Those are my numbers.
- Last-write-wins by arrival order is treated as intended (spec §6).

## After the model: the dropped-edits fix (branch fix-dropped-outbox)
The scenarios in `offline-edits.pulse` (`ReloadAfterOffline`, `SwitchWorkspaceWhileQueued`, `SwitchThenPush`) describe the code **before** this fix. With it, a bootstrap keeps the outbox and applies the person's pending and recently accepted edits again on top of the snapshot. Each op carries its workspace and is sent with that workspace's header. `/ops` returns each op's seq, so the tab can tell whether a snapshot already holds the edit. The model has not been revised to the new design yet. Doing that is the next step: `NoSilentLoss` should then hold in all three scenarios.

Found while fixing, and not in the model: `/bootstrap` read its cursor after the data, so a write in between reached neither the snapshot nor the change feed. And `pollChanges` checked its own edits against a copy of `appliedOpIds` taken before the request, so an edit made during a pull could be applied twice, the older value last. The model's change feed was too coarse to show either. Both are fixed on the same branch.
