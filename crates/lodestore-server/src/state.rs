use std::sync::Arc;

use crate::audit::AuditState;
use crate::auth::AuthState;
use crate::browse::tree::RepoReaders;
use crate::catalog::CatalogJobs;
use crate::config::Config;
use crate::db::Db;
use crate::find::FindSessions;
use crate::grpc::registry::Registry;
use crate::maintenance::check::CheckGate;
use crate::maintenance::gc::GcRuns;
use crate::pki::Pki;
use crate::repos::ReposState;
use crate::secrets::Sealer;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub config: Arc<Config>,
    pub sealer: Sealer,
    pub pki: Arc<Pki>,
    pub registry: Registry,
    pub auth: AuthState,
    pub repos: ReposState,
    pub catalog: CatalogJobs,
    pub readers: RepoReaders,
    pub gc: GcRuns,
    pub checks: CheckGate,
    pub find: FindSessions,
    pub audit: AuditState,
    pub verify_memory: Arc<tokio::sync::Semaphore>,
    pub verify_slots: Arc<tokio::sync::Semaphore>,
    pub started_at_ms: i64,
}
