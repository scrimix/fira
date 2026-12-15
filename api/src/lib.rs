// Library entry point. Exposes the modules so all three binaries (the API
// server, the seed CLI, and the dump-bootstrap CLI) share one source of
// truth instead of compiling their own copies via `#[path = ...]`.
//
// `seed` is no longer gated on the `dev_auth` feature: the HTTP endpoint
// that uses it (`/auth/dev-seed`) still is, but the module itself is
// always available so out-of-process consumers (the dump-bootstrap bin)
// can call it regardless of feature flags.

pub mod attachments;
pub mod auth;
pub mod cli_api;
pub mod cli_attachments;
pub mod db;
pub mod ensure_scope;
pub mod error;
pub mod gcal;
pub mod invites;
pub mod jira;
pub mod links;
pub mod models;
pub mod move_task;
pub mod ops;
pub mod plan;
pub mod plan_history;
pub mod plan_stress_seed;
pub mod project_members;
pub mod pubsub;
pub mod seed;
pub mod storage;
pub mod workspaces;
pub mod ws;

use auth::AuthConfig;
use pubsub::Hub;
use sqlx::PgPool;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub auth: AuthConfig,
    pub hub: Arc<Hub>,
    pub storage: storage::StorageBackend,
    /// Identifies the SPA bundle this process serves — see `read_build_id`.
    /// Clients capture it at load and compare on a timer; a change means the
    /// tab is running code this server no longer ships.
    pub build_id: Arc<str>,
}

/// The shape `/api/bootstrap` returns. Lifted out of `main.rs` so the
/// dump-bootstrap bin can serialize the same struct without re-declaring
/// the schema.
#[derive(serde::Serialize)]
pub struct Bootstrap {
    pub users: Vec<models::User>,
    pub projects: Vec<models::Project>,
    pub tracks: Vec<models::Track>,
    pub sprints: Vec<models::Sprint>,
    pub tasks: Vec<models::Task>,
    pub tags: Vec<models::Tag>,
    pub blocks: Vec<models::TimeBlock>,
    /// The caller's own goals in this workspace. Never anyone else's —
    /// goals are personal, and the change feed enforces the same rule
    /// on the incremental path (see `ops::get_changes`).
    pub goals: Vec<models::Goal>,
    pub gcal: Vec<models::GcalEvent>,
    /// All links involving the caller (pending sent / received +
    /// accepted). Bootstrapping with this means the link icon in the
    /// topbar can render the right state on first paint.
    pub links: Vec<models::UserLink>,
    /// Pending workspace invites involving the caller (sent or
    /// addressed to caller's email). Drives the receive-side modal and
    /// the sender's "pending invites" list.
    pub workspace_invites: Vec<models::WorkspaceInvite>,
    /// Initial cursor for the change feed. Clients should poll
    /// `/changes?since=cursor` from this watermark forward.
    pub cursor: i64,
    /// Caller's account-scoped settings (personal/work badge, etc.).
    /// Always present — empty defaults if the user has never saved any.
    pub settings: models::UserSettings,
    /// Caller's Jira connection status *for this workspace* — see
    /// `models::JiraStatus` for why this isn't folded into `settings`.
    pub jira: models::JiraStatus,
}

/// Run the same set of queries `/api/bootstrap` runs, scoped to the given
/// (workspace, user). Used by the HTTP handler and by the snapshot dumper.
pub async fn load_bootstrap(
    pool: &PgPool,
    workspace_id: uuid::Uuid,
    user_id: uuid::Uuid,
) -> anyhow::Result<Bootstrap> {
    let scope = db::project_scope(pool, user_id, workspace_id).await?;
    // Fetch the caller's email for the invite query — invites are keyed
    // by canonical email, not user_id, so the recipient side of a
    // pending invite needs an email lookup.
    let user_email: (String,) = sqlx::query_as("SELECT email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await?;
    // Run the hydrate queries sequentially rather than fanning out 12
    // concurrent `tokio::try_join!` branches. Each branch acquired its own
    // pool connection, so one bootstrap peaked at 12 connections at once —
    // ~8 concurrent bootstraps exhausted a 100-connection pool and every
    // other request started failing on `acquire_timeout`. Sequential keeps
    // a bootstrap to one connection at a time. The latency cost is
    // negligible: the `tasks` query dominates and the other 11 are
    // sub-millisecond.
    // The cursor is read before any data. A write that commits while the
    // queries below run is then either in the snapshot or after the cursor
    // (and pulled from the change feed), or both, which is harmless since
    // applying a row twice is idempotent. Read after the data, a write in
    // between was in neither, and the tab missed it until the next reload.
    let cursor = ops::current_cursor(pool).await?;
    let users = db::list_users_in_scope(pool, workspace_id, user_id).await?;
    let projects = db::list_projects_in_scope(pool, &scope).await?;
    let tracks = db::list_tracks_in_scope(pool, &scope).await?;
    let sprints = db::list_sprints_in_scope(pool, &scope).await?;
    let mut tasks = db::list_tasks_in_scope(pool, &scope).await?;
    let tags = db::list_tags_in_scope(pool, &scope).await?;
    let blocks = db::list_blocks_in_scope(pool, &scope, user_id).await?;
    let goals = db::list_goals_for_user(pool, workspace_id, user_id).await?;
    let gcal = db::list_gcal_for_user(pool, user_id).await?;
    let links = db::list_user_links(pool, user_id).await?;
    let workspace_invites = db::list_workspace_invites(pool, user_id, &user_email.0).await?;
    let settings = db::get_user_settings(pool, user_id).await?;
    let jira = db::get_workspace_jira_status(pool, user_id, workspace_id).await?;
    // Read presence after the cursor watermark: concurrent block changes
    // are either reflected here or will arrive through the change feed.
    db::mark_private_time(pool, &mut tasks, user_id).await?;
    Ok(Bootstrap {
        users,
        projects,
        tracks,
        sprints,
        tasks,
        tags,
        blocks,
        goals,
        gcal,
        links,
        workspace_invites,
        cursor,
        settings,
        jira,
    })
}
