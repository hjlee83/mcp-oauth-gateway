//! Token store. Issued tokens are kept only as SHA-256 hashes in `<data_dir>/tokens.json`
//! (mode 600, written atomically), so a copy of the file cannot be replayed. Login flows and
//! authorization codes live in memory: they last minutes, and a restart only asks for a new login.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::util::{random_token, sha256_hex};

pub const FLOW_TTL: u64 = 10 * 60;
pub const CODE_TTL: u64 = 2 * 60;
const HEALTH_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Access,
    Refresh,
}

/// One issued token. Tokens issued together (one login and its refreshes) share a `family`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenRec {
    pub kind: Kind,
    pub family: String,
    pub expires_at: u64,
    /// Route name the token is bound to (RFC 8707 resource), or `None` for every route.
    pub resource: Option<String>,
    pub scope: String,
    /// A refresh token that was already exchanged. Presenting it again revokes the family.
    #[serde(default)]
    pub used: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct Persisted {
    tokens: BTreeMap<String, TokenRec>,
}

/// A login in progress: the connector's request, waiting for Central Auth to call back.
#[derive(Clone, Debug)]
pub struct Flow {
    pub redirect_uri: String,
    pub state: String,
    pub code_challenge: Option<String>,
    pub resource: Option<String>,
    pub scope: String,
    pub central_verifier: String,
    pub expires_at: u64,
}

/// An authorization code handed to the connector, waiting for the token request.
#[derive(Clone, Debug)]
pub struct Code {
    pub redirect_uri: String,
    pub code_challenge: Option<String>,
    pub resource: Option<String>,
    pub scope: String,
    pub expires_at: u64,
}

pub struct Issued {
    pub access_token: String,
    pub refresh_token: String,
    pub scope: String,
}

#[derive(Debug)]
pub enum StoreError {
    /// The grant is unknown, expired, or reused (RFC 6749 `invalid_grant`).
    InvalidGrant,
    Io(std::io::Error),
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

pub struct Store {
    path: PathBuf,
    access_ttl: u64,
    refresh_ttl: u64,
    inner: Mutex<Inner>,
    health_ttl: Duration,
    health: Mutex<HealthCache>,
    health_notify: Notify,
}

#[derive(Default)]
struct HealthCache {
    last: Option<(Instant, bool)>,
    in_flight: bool,
}

enum HealthProbe {
    /// Fresh cached status, or last known status while a refresh is already in flight.
    Cached(bool),
    /// Caller acquired the single-flight slot and must run `probe_dir`.
    RunProbe,
    /// Cold-start probe already in flight; caller should wait for `health_notify`.
    Wait,
}

struct ProbeGuard<'a>(&'a Store);

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        let mut cache = self.health_lock();
        if cache.in_flight {
            cache.in_flight = false;
            drop(cache);
            self.0.health_notify.notify_waiters();
        }
    }
}

impl ProbeGuard<'_> {
    fn health_lock(&self) -> std::sync::MutexGuard<'_, HealthCache> {
        self.0.health.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct Inner {
    persisted: Persisted,
    flows: BTreeMap<String, Flow>,
    codes: BTreeMap<String, Code>,
}

impl Store {
    /// Opens the store. A missing file starts empty; an unreadable or corrupt one is an error,
    /// so a bad disk never silently logs the owner out.
    pub fn open(
        data_dir: &str,
        access_ttl: Duration,
        refresh_ttl: Duration,
    ) -> Result<Self, String> {
        let path = PathBuf::from(data_dir).join("tokens.json");
        let persisted = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("{}: corrupt token store: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Persisted::default(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let store = Store {
            path,
            access_ttl: access_ttl.as_secs(),
            refresh_ttl: refresh_ttl.as_secs(),
            inner: Mutex::new(Inner {
                persisted,
                flows: BTreeMap::new(),
                codes: BTreeMap::new(),
            }),
            health_ttl: HEALTH_CACHE_TTL,
            health: Mutex::new(HealthCache::default()),
            health_notify: Notify::new(),
        };
        // Fail at start when the directory is not writable, not at the first login.
        store
            .save(&mut store.inner.lock().unwrap(), crate::util::now_secs())
            .map_err(|e| format!("{}: {e}", store.path.display()))?;
        Ok(store)
    }

    #[cfg(test)]
    pub(crate) fn set_health_ttl(&mut self, ttl: Duration) {
        self.health_ttl = ttl;
    }

    /// Checks whether the token store directory is writable without locking `self.inner` or
    /// rewriting `tokens.json`. Results are cached for `health_ttl`, refreshes run on Tokio's
    /// blocking pool, and concurrent requests during a refresh either reuse the last known
    /// status or coalesce on the single in-flight probe.
    pub async fn writable(&self) -> bool {
        loop {
            let notified = self.health_notify.notified();
            tokio::pin!(notified);
            // Register before checking cache state so a concurrent notify_waiters() cannot be missed.
            notified.as_mut().enable();
            match self.begin_health_probe() {
                HealthProbe::Cached(ok) => return ok,
                HealthProbe::RunProbe => {
                    let _guard = ProbeGuard(self);
                    let dir = self.data_dir();
                    let ok = tokio::task::spawn_blocking(move || probe_dir(&dir))
                        .await
                        .unwrap_or(false);
                    let mut cache = self.health.lock().unwrap_or_else(|e| e.into_inner());
                    cache.last = Some((Instant::now(), ok));
                    cache.in_flight = false;
                    drop(cache);
                    self.health_notify.notify_waiters();
                    return ok;
                }
                HealthProbe::Wait => {
                    notified.await;
                }
            }
        }
    }

    fn begin_health_probe(&self) -> HealthProbe {
        let mut cache = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, ok)) = cache.last
            && at.elapsed() < self.health_ttl
        {
            return HealthProbe::Cached(ok);
        }
        if cache.in_flight {
            return match cache.last {
                Some((_, ok)) => HealthProbe::Cached(ok),
                None => HealthProbe::Wait,
            };
        }
        cache.in_flight = true;
        HealthProbe::RunProbe
    }

    fn data_dir(&self) -> PathBuf {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    }

    pub fn put_flow(&self, flow: Flow) -> String {
        let id = random_token(32);
        let mut inner = self.inner.lock().unwrap();
        let now = crate::util::now_secs();
        inner.flows.retain(|_, f| f.expires_at > now);
        inner.flows.insert(id.clone(), flow);
        id
    }

    pub fn take_flow(&self, id: &str, now: u64) -> Option<Flow> {
        let mut inner = self.inner.lock().unwrap();
        inner.flows.remove(id).filter(|f| f.expires_at > now)
    }

    pub fn put_code(&self, code: Code) -> String {
        let raw = random_token(32);
        let mut inner = self.inner.lock().unwrap();
        let now = crate::util::now_secs();
        inner.codes.retain(|_, c| c.expires_at > now);
        inner.codes.insert(sha256_hex(&raw), code);
        raw
    }

    /// Codes are single use: the lookup removes it whether or not the caller then accepts it.
    pub fn take_code(&self, raw: &str, now: u64) -> Option<Code> {
        let mut inner = self.inner.lock().unwrap();
        inner
            .codes
            .remove(&sha256_hex(raw))
            .filter(|c| c.expires_at > now)
    }

    /// Issues a new access and refresh token pair in a new family.
    pub fn issue(
        &self,
        resource: Option<String>,
        scope: String,
        now: u64,
    ) -> Result<Issued, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        let family = random_token(16);
        let issued = self.insert_pair(&mut inner, &family, resource, scope, now);
        self.save(&mut inner, now)?;
        Ok(issued)
    }

    /// Exchanges a refresh token for a new pair (rotation). A reused refresh token means it
    /// leaked or a client raced itself: the whole family is revoked.
    pub fn refresh(&self, raw: &str, now: u64) -> Result<Issued, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        let key = sha256_hex(raw);
        let Some(rec) = inner.persisted.tokens.get(&key).cloned() else {
            return Err(StoreError::InvalidGrant);
        };
        if rec.kind != Kind::Refresh || rec.expires_at <= now {
            return Err(StoreError::InvalidGrant);
        }
        if rec.used {
            inner.persisted.tokens.retain(|_, t| t.family != rec.family);
            self.save(&mut inner, now)?;
            eprintln!("refresh token reused: revoked its token family");
            return Err(StoreError::InvalidGrant);
        }
        // The old refresh token stays as a used marker until it expires; older access tokens go.
        inner
            .persisted
            .tokens
            .retain(|_, t| !(t.family == rec.family && t.kind == Kind::Access));
        if let Some(t) = inner.persisted.tokens.get_mut(&key) {
            t.used = true;
        }
        let issued = self.insert_pair(&mut inner, &rec.family, rec.resource, rec.scope, now);
        self.save(&mut inner, now)?;
        Ok(issued)
    }

    /// Looks up a live access token.
    pub fn access(&self, raw: &str, now: u64) -> Option<TokenRec> {
        let inner = self.inner.lock().unwrap();
        inner
            .persisted
            .tokens
            .get(&sha256_hex(raw))
            .filter(|t| t.kind == Kind::Access && t.expires_at > now)
            .cloned()
    }

    /// RFC 7009 revocation: revoking either token of a family revokes the whole family.
    /// Unknown tokens are not an error.
    pub fn revoke(&self, raw: &str, now: u64) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().unwrap();
        let Some(family) = inner
            .persisted
            .tokens
            .get(&sha256_hex(raw))
            .map(|t| t.family.clone())
        else {
            return Ok(());
        };
        inner.persisted.tokens.retain(|_, t| t.family != family);
        self.save(&mut inner, now)?;
        Ok(())
    }

    fn insert_pair(
        &self,
        inner: &mut Inner,
        family: &str,
        resource: Option<String>,
        scope: String,
        now: u64,
    ) -> Issued {
        let (access, refresh) = (random_token(32), random_token(32));
        for (raw, kind, ttl) in [
            (&access, Kind::Access, self.access_ttl),
            (&refresh, Kind::Refresh, self.refresh_ttl),
        ] {
            inner.persisted.tokens.insert(
                sha256_hex(raw),
                TokenRec {
                    kind,
                    family: family.to_string(),
                    expires_at: now + ttl,
                    resource: resource.clone(),
                    scope: scope.clone(),
                    used: false,
                },
            );
        }
        Issued {
            access_token: access,
            refresh_token: refresh,
            scope,
        }
    }

    /// Drops expired tokens and writes the file through a temporary file and a rename.
    fn save(&self, inner: &mut Inner, now: u64) -> std::io::Result<()> {
        inner.persisted.tokens.retain(|_, t| t.expires_at > now);
        let bytes = serde_json::to_vec(&inner.persisted).map_err(std::io::Error::other)?;
        let tmp = self.path.with_extension("json.tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &self.path)
    }
}

/// Probes directory writability by creating and removing a unique temporary file without
/// `sync_all`, leaving `tokens.json` untouched.
fn probe_dir(dir: &Path) -> bool {
    let probe = dir.join(format!(".healthz-probe-{}", random_token(8)));
    let file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
    {
        Ok(f) => f,
        Err(_) => return false,
    };
    drop(file);
    std::fs::remove_file(&probe).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::temp_dir;

    const DAY: u64 = 86_400;

    fn store(dir: &str) -> Store {
        Store::open(
            dir,
            Duration::from_secs(30 * DAY),
            Duration::from_secs(90 * DAY),
        )
        .unwrap()
    }

    #[test]
    fn issue_check_and_persist() {
        let dir = temp_dir();
        let s = store(&dir);
        // Real time: reopening prunes tokens that expired by the wall clock.
        let now = crate::util::now_secs();
        let t = s.issue(Some("github".into()), "".into(), now).unwrap();
        let rec = s.access(&t.access_token, now).unwrap();
        assert_eq!(rec.resource.as_deref(), Some("github"));
        assert_eq!(rec.expires_at, now + 30 * DAY);
        assert!(
            s.access(&t.refresh_token, now).is_none(),
            "a refresh token is not an access token"
        );
        assert!(
            s.access(&t.access_token, now + 30 * DAY).is_none(),
            "expired"
        );

        let text = std::fs::read_to_string(format!("{dir}/tokens.json")).unwrap();
        assert!(!text.contains(&t.access_token) && !text.contains(&t.refresh_token));
        let mode = std::fs::metadata(format!("{dir}/tokens.json")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.permissions().mode() & 0o777, 0o600);

        let reopened = store(&dir);
        assert!(reopened.access(&t.access_token, now).is_some());
    }

    #[test]
    fn refresh_rotates_and_reuse_revokes_the_family() {
        let s = store(&temp_dir());
        let now = 1_000;
        let first = s.issue(None, "".into(), now).unwrap();
        let second = s.refresh(&first.refresh_token, now + 10).unwrap();
        assert!(
            s.access(&first.access_token, now + 10).is_none(),
            "old access token dropped"
        );
        assert!(s.access(&second.access_token, now + 10).is_some());
        let rec = s.access(&second.access_token, now + 10).unwrap();
        assert_eq!(rec.expires_at, now + 10 + 30 * DAY);

        assert!(matches!(
            s.refresh(&first.refresh_token, now + 20),
            Err(StoreError::InvalidGrant)
        ));
        assert!(
            s.access(&second.access_token, now + 20).is_none(),
            "family revoked on reuse"
        );
        assert!(matches!(
            s.refresh(&second.refresh_token, now + 20),
            Err(StoreError::InvalidGrant)
        ));
    }

    #[test]
    fn refresh_expires_and_revoke_clears_family() {
        let s = store(&temp_dir());
        let now = 1_000;
        let t = s.issue(None, "".into(), now).unwrap();
        assert!(matches!(
            s.refresh(&t.refresh_token, now + 90 * DAY),
            Err(StoreError::InvalidGrant)
        ));
        let t = s.issue(None, "".into(), now).unwrap();
        s.revoke(&t.refresh_token, now).unwrap();
        assert!(s.access(&t.access_token, now).is_none());
        s.revoke("unknown", now).unwrap();
    }

    #[test]
    fn codes_and_flows_are_single_use_and_expire() {
        let s = store(&temp_dir());
        let now = crate::util::now_secs();
        let code = Code {
            redirect_uri: "https://c.example/cb".into(),
            code_challenge: None,
            resource: None,
            scope: "".into(),
            expires_at: now + CODE_TTL,
        };
        let raw = s.put_code(code.clone());
        assert!(s.take_code(&raw, now).is_some());
        assert!(s.take_code(&raw, now).is_none());
        let raw = s.put_code(code);
        assert!(s.take_code(&raw, now + CODE_TTL).is_none());

        let flow = Flow {
            redirect_uri: "https://c.example/cb".into(),
            state: "s".into(),
            code_challenge: None,
            resource: None,
            scope: "".into(),
            central_verifier: random_token(32),
            expires_at: now + FLOW_TTL,
        };
        let id = s.put_flow(flow);
        assert!(s.take_flow(&id, now).is_some());
        assert!(s.take_flow(&id, now).is_none());
    }

    #[test]
    fn corrupt_file_is_an_error() {
        let dir = temp_dir();
        std::fs::write(format!("{dir}/tokens.json"), "{not json").unwrap();
        assert!(Store::open(&dir, Duration::from_secs(DAY), Duration::from_secs(DAY)).is_err());
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn writable_does_not_rewrite_tokens_or_lock_inner_and_caches_with_ttl() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = temp_dir();
        let mut s = store(&dir);
        s.set_health_ttl(Duration::from_millis(50));

        let tokens_path = format!("{dir}/tokens.json");
        let inode_before = std::fs::metadata(&tokens_path).unwrap().ino();

        // Holding `self.inner` must not block `writable()`.
        {
            let _guard = s.inner.lock().unwrap();
            assert!(s.writable().await);
            assert!(s.writable().await);
        }

        let inode_after = std::fs::metadata(&tokens_path).unwrap().ino();
        assert_eq!(
            inode_before, inode_after,
            "writable must not rewrite tokens.json"
        );

        // No probe files left behind.
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["tokens.json"]);

        // Make the data directory read-only; cached result holds until TTL expires.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(
            s.writable().await,
            "cached healthy result should be served within TTL"
        );

        tokio::time::sleep(Duration::from_millis(70)).await;
        let writable_when_ro = s.writable().await;

        // Restore permissions before asserting so cleanup always succeeds.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            !writable_when_ro,
            "writable should return false after TTL expires on read-only directory"
        );

        // After TTL expires again on the restored directory, it recovers.
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(s.writable().await);
        assert_eq!(
            std::fs::metadata(&tokens_path).unwrap().ino(),
            inode_before,
            "tokens.json inode must remain unchanged"
        );
    }
}
