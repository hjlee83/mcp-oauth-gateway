//! Token store. Issued tokens are kept only as SHA-256 hashes in `<data_dir>/tokens.json`
//! (mode 600, written atomically), so a copy of the file cannot be replayed. Login flows and
//! authorization codes live in memory: they last minutes, and a restart only asks for a new login.

use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::util::{log_line, random_token, sha256_hex, sha256_hex_buf};

pub const FLOW_TTL: u64 = 10 * 60;
pub const CODE_TTL: u64 = 2 * 60;
pub const MAX_FLOWS: usize = 1024;
pub const MAX_CODES: usize = 1024;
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

#[derive(Clone, Default, Serialize, Deserialize)]
struct Persisted {
    tokens: BTreeMap<String, TokenRec>,
}

/// A login in progress: the connector's request, waiting for Central Auth to call back.
#[derive(Clone, Debug)]
pub struct Flow {
    pub redirect_uri: String,
    pub state: String,
    pub code_challenge: String,
    pub resource: Option<String>,
    pub scope: String,
    pub central_verifier: String,
    pub expires_at: u64,
}

/// An authorization code handed to the connector, waiting for the token request.
#[derive(Clone, Debug)]
pub struct Code {
    pub redirect_uri: String,
    pub code_challenge: String,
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
    persisted: RwLock<Persisted>,
    ephemeral: Mutex<Ephemeral>,
    write_lock: AsyncMutex<()>,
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

trait Expiring {
    fn expires_at(&self) -> u64;
}

impl Expiring for Flow {
    fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl Expiring for Code {
    fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Bounded map with a FIFO expiry queue so expiry cleanup runs in amortized O(1) time
/// without scanning every live entry under the store mutex.
struct BoundedMap<V> {
    max_entries: usize,
    entries: BTreeMap<String, V>,
    expiries: VecDeque<(u64, String)>,
}

impl<V: Expiring> BoundedMap<V> {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: BTreeMap::new(),
            expiries: VecDeque::new(),
        }
    }

    fn purge_expired(&mut self, now: u64) {
        while let Some(&(expires_at, ref key)) = self.expiries.front() {
            let is_live_match = self
                .entries
                .get(key)
                .is_some_and(|v| v.expires_at() == expires_at);
            if !is_live_match {
                // Stale queue entry already removed by `take` (or overwritten).
                self.expiries.pop_front();
            } else if expires_at <= now {
                let (_, key) = self.expiries.pop_front().unwrap();
                self.entries.remove(&key);
            } else {
                break;
            }
        }
    }

    fn insert(&mut self, key: String, value: V, now: u64) -> bool {
        self.purge_expired(now);
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            return false;
        }
        // Compact stale queue entries from `take` so repeated put+take churn behind an older
        // live entry cannot grow `expiries` unboundedly (amortized O(1)).
        if self.expiries.len() >= self.max_entries.saturating_mul(2) {
            self.expiries
                .retain(|(exp, k)| self.entries.get(k).is_some_and(|v| v.expires_at() == *exp));
        }
        let expires_at = value.expires_at();
        self.entries.insert(key.clone(), value);
        self.expiries.push_back((expires_at, key));
        true
    }

    fn take(&mut self, key: &str, now: u64) -> Option<V> {
        self.entries.remove(key).filter(|v| v.expires_at() > now)
    }
}

struct Ephemeral {
    flows: BoundedMap<Flow>,
    codes: BoundedMap<Code>,
}

struct PreparedPair {
    issued: Issued,
    access_key: String,
    access_rec: TokenRec,
    refresh_key: String,
    refresh_rec: TokenRec,
}

impl PreparedPair {
    fn insert_into(self, persisted: &mut Persisted) -> Issued {
        persisted.tokens.insert(self.access_key, self.access_rec);
        persisted.tokens.insert(self.refresh_key, self.refresh_rec);
        self.issued
    }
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
        let mut persisted = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("{}: corrupt token store: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Persisted::default(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        // Fail at start when the directory is not writable, not at the first login.
        write_persisted(&path, &mut persisted, crate::util::now_secs())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Store {
            path,
            access_ttl: access_ttl.as_secs(),
            refresh_ttl: refresh_ttl.as_secs(),
            persisted: RwLock::new(persisted),
            ephemeral: Mutex::new(Ephemeral {
                flows: BoundedMap::new(MAX_FLOWS),
                codes: BoundedMap::new(MAX_CODES),
            }),
            write_lock: AsyncMutex::new(()),
            health_ttl: HEALTH_CACHE_TTL,
            health: Mutex::new(HealthCache::default()),
            health_notify: Notify::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_health_ttl(&mut self, ttl: Duration) {
        self.health_ttl = ttl;
    }

    /// Checks whether the token store directory is writable without locking `self.persisted` or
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

    pub fn put_flow(&self, flow: Flow) -> Option<String> {
        self.put_flow_at(flow, crate::util::now_secs())
    }

    fn put_flow_at(&self, flow: Flow, now: u64) -> Option<String> {
        let id = random_token(32);
        let mut ephemeral = self.ephemeral.lock().unwrap();
        ephemeral.flows.insert(id.clone(), flow, now).then_some(id)
    }

    pub fn take_flow(&self, id: &str, now: u64) -> Option<Flow> {
        let mut ephemeral = self.ephemeral.lock().unwrap();
        ephemeral.flows.take(id, now)
    }

    pub fn put_code(&self, code: Code) -> Option<String> {
        self.put_code_at(code, crate::util::now_secs())
    }

    fn put_code_at(&self, code: Code, now: u64) -> Option<String> {
        let raw = random_token(32);
        let key = sha256_hex(&raw);
        let mut ephemeral = self.ephemeral.lock().unwrap();
        ephemeral.codes.insert(key, code, now).then_some(raw)
    }

    /// Codes are single use: the lookup removes it whether or not the caller then accepts it.
    pub fn take_code(&self, raw: &str, now: u64) -> Option<Code> {
        let key = sha256_hex_buf(raw);
        let mut ephemeral = self.ephemeral.lock().unwrap();
        ephemeral.codes.take(key.as_str(), now)
    }

    /// Issues a new access and refresh token pair in a new family.
    pub async fn issue(
        &self,
        resource: Option<String>,
        scope: String,
        now: u64,
    ) -> Result<Issued, StoreError> {
        let family = random_token(16);
        let pair = self.prepare_pair(&family, resource, scope, now);
        let _write_guard = self.write_lock.lock().await;
        let mut candidate = self.persisted.read().unwrap().clone();
        let issued = pair.insert_into(&mut candidate);
        let persisted = self.persist(candidate, now).await?;
        *self.persisted.write().unwrap() = persisted;
        Ok(issued)
    }

    /// Exchanges a refresh token for a new pair (rotation). A reused refresh token means it
    /// leaked or a client raced itself: the whole family is revoked.
    pub async fn refresh(&self, raw: &str, now: u64) -> Result<Issued, StoreError> {
        let key = sha256_hex_buf(raw);
        let _write_guard = self.write_lock.lock().await;
        let (rec, mut candidate) = {
            let persisted = self.persisted.read().unwrap();
            let Some(rec) = persisted.tokens.get(key.as_str()).cloned() else {
                return Err(StoreError::InvalidGrant);
            };
            if rec.kind != Kind::Refresh || rec.expires_at <= now {
                return Err(StoreError::InvalidGrant);
            }
            (rec, persisted.clone())
        };
        if rec.used {
            candidate.tokens.retain(|_, t| t.family != rec.family);
            let persisted = self.persist(candidate, now).await?;
            *self.persisted.write().unwrap() = persisted;
            drop(_write_guard);
            log_line("refresh token reused: revoked its token family");
            return Err(StoreError::InvalidGrant);
        }
        // The old refresh token stays as a used marker until it expires; older access tokens go.
        candidate
            .tokens
            .retain(|_, t| !(t.family == rec.family && t.kind == Kind::Access));
        if let Some(t) = candidate.tokens.get_mut(key.as_str()) {
            t.used = true;
        }
        let issued = self
            .prepare_pair(&rec.family, rec.resource, rec.scope, now)
            .insert_into(&mut candidate);
        let persisted = self.persist(candidate, now).await?;
        *self.persisted.write().unwrap() = persisted;
        Ok(issued)
    }

    /// Looks up a live access token.
    pub fn access(&self, raw: &str, now: u64) -> Option<TokenRec> {
        let key = sha256_hex_buf(raw);
        let persisted = self.persisted.read().unwrap();
        persisted
            .tokens
            .get(key.as_str())
            .filter(|t| t.kind == Kind::Access && t.expires_at > now)
            .cloned()
    }

    /// RFC 7009 revocation: revoking either token of a family revokes the whole family.
    /// Unknown tokens are not an error.
    pub async fn revoke(&self, raw: &str, now: u64) -> Result<(), StoreError> {
        let key = sha256_hex_buf(raw);
        let _write_guard = self.write_lock.lock().await;
        let (family, mut candidate) = {
            let persisted = self.persisted.read().unwrap();
            let Some(family) = persisted.tokens.get(key.as_str()).map(|t| t.family.clone()) else {
                return Ok(());
            };
            (family, persisted.clone())
        };
        candidate.tokens.retain(|_, t| t.family != family);
        let persisted = self.persist(candidate, now).await?;
        *self.persisted.write().unwrap() = persisted;
        Ok(())
    }

    fn prepare_pair(
        &self,
        family: &str,
        resource: Option<String>,
        scope: String,
        now: u64,
    ) -> PreparedPair {
        let (access, refresh) = (random_token(32), random_token(32));
        let access_key = sha256_hex(&access);
        let refresh_key = sha256_hex(&refresh);
        let access_rec = TokenRec {
            kind: Kind::Access,
            family: family.to_string(),
            expires_at: now + self.access_ttl,
            resource: resource.clone(),
            scope: scope.clone(),
            used: false,
        };
        let refresh_rec = TokenRec {
            kind: Kind::Refresh,
            family: family.to_string(),
            expires_at: now + self.refresh_ttl,
            resource,
            scope: scope.clone(),
            used: false,
        };
        PreparedPair {
            issued: Issued {
                access_token: access,
                refresh_token: refresh,
                scope,
            },
            access_key,
            access_rec,
            refresh_key,
            refresh_rec,
        }
    }

    /// Offloads expired-token pruning, JSON serialization, and atomic disk persistence to
    /// Tokio's blocking pool so worker threads and concurrent readers never stall on disk I/O.
    async fn persist(&self, mut candidate: Persisted, now: u64) -> std::io::Result<Persisted> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            write_persisted(&path, &mut candidate, now)?;
            Ok(candidate)
        })
        .await
        .map_err(std::io::Error::other)?
    }
}

/// Drops expired tokens and writes the file through a temporary file and a rename.
fn write_persisted(path: &Path, persisted: &mut Persisted, now: u64) -> std::io::Result<()> {
    persisted.tokens.retain(|_, t| t.expires_at > now);
    let bytes = serde_json::to_vec(persisted).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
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

    #[tokio::test]
    async fn issue_check_and_persist() {
        let dir = temp_dir();
        let s = store(&dir);
        // Real time: reopening prunes tokens that expired by the wall clock.
        let now = crate::util::now_secs();
        let t = s
            .issue(Some("github".into()), "".into(), now)
            .await
            .unwrap();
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

    #[tokio::test]
    async fn refresh_rotates_and_reuse_revokes_the_family() {
        let s = store(&temp_dir());
        let now = 1_000;
        let first = s.issue(None, "".into(), now).await.unwrap();
        let second = s.refresh(&first.refresh_token, now + 10).await.unwrap();
        assert!(
            s.access(&first.access_token, now + 10).is_none(),
            "old access token dropped"
        );
        assert!(s.access(&second.access_token, now + 10).is_some());
        let rec = s.access(&second.access_token, now + 10).unwrap();
        assert_eq!(rec.expires_at, now + 10 + 30 * DAY);

        assert!(matches!(
            s.refresh(&first.refresh_token, now + 20).await,
            Err(StoreError::InvalidGrant)
        ));
        assert!(
            s.access(&second.access_token, now + 20).is_none(),
            "family revoked on reuse"
        );
        assert!(matches!(
            s.refresh(&second.refresh_token, now + 20).await,
            Err(StoreError::InvalidGrant)
        ));
    }

    #[tokio::test]
    async fn refresh_expires_and_revoke_clears_family() {
        let s = store(&temp_dir());
        let now = 1_000;
        let t = s.issue(None, "".into(), now).await.unwrap();
        assert!(matches!(
            s.refresh(&t.refresh_token, now + 90 * DAY).await,
            Err(StoreError::InvalidGrant)
        ));
        let t = s.issue(None, "".into(), now).await.unwrap();
        s.revoke(&t.refresh_token, now).await.unwrap();
        assert!(s.access(&t.access_token, now).is_none());
        s.revoke("unknown", now).await.unwrap();
    }

    #[test]
    fn codes_and_flows_are_single_use_and_expire() {
        let s = store(&temp_dir());
        let now = crate::util::now_secs();
        let code = Code {
            redirect_uri: "https://c.example/cb".into(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            resource: None,
            scope: "".into(),
            expires_at: now + CODE_TTL,
        };
        let raw = s.put_code(code.clone()).unwrap();
        assert!(s.take_code(&raw, now).is_some());
        assert!(s.take_code(&raw, now).is_none());
        let raw = s.put_code(code).unwrap();
        assert!(s.take_code(&raw, now + CODE_TTL).is_none());

        let flow = Flow {
            redirect_uri: "https://c.example/cb".into(),
            state: "s".into(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            resource: None,
            scope: "".into(),
            central_verifier: random_token(32),
            expires_at: now + FLOW_TTL,
        };
        let id = s.put_flow(flow).unwrap();
        assert!(s.take_flow(&id, now).is_some());
        assert!(s.take_flow(&id, now).is_none());
    }

    #[test]
    fn flows_enforce_capacity_expire_in_order_and_bound_stale_queue() {
        let s = store(&temp_dir());
        let make_flow = |expires_at| Flow {
            redirect_uri: "https://c.example/cb".into(),
            state: "s".into(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            resource: None,
            scope: "".into(),
            central_verifier: "v".into(),
            expires_at,
        };

        // Fill half at t=1000 (expires at 1000 + FLOW_TTL) and half at t=1100.
        let half = MAX_FLOWS / 2;
        let mut first_half = Vec::with_capacity(half);
        for _ in 0..half {
            first_half.push(s.put_flow_at(make_flow(1000 + FLOW_TTL), 1000).unwrap());
        }
        let mut second_half = Vec::with_capacity(MAX_FLOWS - half);
        for _ in half..MAX_FLOWS {
            second_half.push(s.put_flow_at(make_flow(1100 + FLOW_TTL), 1100).unwrap());
        }

        // At capacity: new flow is rejected and map size never exceeds MAX_FLOWS.
        assert!(s.put_flow_at(make_flow(1200 + FLOW_TTL), 1200).is_none());
        assert_eq!(s.ephemeral.lock().unwrap().flows.entries.len(), MAX_FLOWS);

        // Consuming one flow frees a slot; its stale queue entry must not block insertion or
        // corrupt other live entries.
        assert!(s.take_flow(&first_half[0], 1200).is_some());
        let replacement = s.put_flow_at(make_flow(1200 + FLOW_TTL), 1200).unwrap();
        assert!(s.put_flow_at(make_flow(1200 + FLOW_TTL), 1200).is_none());

        // Once the first half expires at 1000 + FLOW_TTL, only those entries are purged.
        let t_expire_first = 1000 + FLOW_TTL;
        let after_partial = s
            .put_flow_at(make_flow(t_expire_first + FLOW_TTL), t_expire_first)
            .unwrap();
        assert_eq!(
            s.ephemeral.lock().unwrap().flows.entries.len(),
            (MAX_FLOWS - half) + 2
        );
        // Second half and replacement are still live.
        assert!(s.take_flow(&second_half[0], t_expire_first).is_some());
        assert!(s.take_flow(&replacement, t_expire_first).is_some());
        assert!(s.take_flow(&after_partial, t_expire_first).is_some());

        // Churn put_flow + take_flow behind an older live entry: expiry queue stays bounded.
        let t_churn = t_expire_first + 10;
        for _ in 0..(MAX_FLOWS * 3) {
            let id = s
                .put_flow_at(make_flow(t_churn + FLOW_TTL), t_churn)
                .unwrap();
            assert!(s.take_flow(&id, t_churn).is_some());
        }
        assert!(s.ephemeral.lock().unwrap().flows.expiries.len() <= MAX_FLOWS * 2);
    }

    #[test]
    fn codes_enforce_capacity_and_expire_in_order() {
        let s = store(&temp_dir());
        let make_code = |expires_at| Code {
            redirect_uri: "https://c.example/cb".into(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            resource: None,
            scope: "".into(),
            expires_at,
        };

        let mut issued = Vec::with_capacity(MAX_CODES);
        for _ in 0..MAX_CODES {
            issued.push(s.put_code_at(make_code(2000 + CODE_TTL), 2000).unwrap());
        }
        assert!(s.put_code_at(make_code(2050 + CODE_TTL), 2050).is_none());
        assert_eq!(s.ephemeral.lock().unwrap().codes.entries.len(), MAX_CODES);

        // Taking one code frees a slot immediately.
        assert!(s.take_code(&issued[0], 2050).is_some());
        let extra = s.put_code_at(make_code(2050 + CODE_TTL), 2050).unwrap();
        assert!(s.put_code_at(make_code(2050 + CODE_TTL), 2050).is_none());

        // After the original batch expires, slots are reclaimed while the newer code stays live.
        let t_after = 2000 + CODE_TTL;
        let fresh = s
            .put_code_at(make_code(t_after + CODE_TTL), t_after)
            .unwrap();
        assert_eq!(s.ephemeral.lock().unwrap().codes.entries.len(), 2);
        assert!(s.take_code(&extra, t_after).is_some());
        assert!(s.take_code(&fresh, t_after).is_some());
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

        // Holding `self.persisted` and `self.ephemeral` must not block `writable()`.
        {
            let _persisted_guard = s.persisted.write().unwrap();
            let _ephemeral_guard = s.ephemeral.lock().unwrap();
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn access_does_not_block_on_writes_or_ephemeral_locks() {
        use std::sync::Arc;

        let dir = temp_dir();
        let s = Arc::new(store(&dir));
        let now = crate::util::now_secs();
        let initial = s
            .issue(Some("github".into()), "".into(), now)
            .await
            .unwrap();

        // Holding `write_lock` and `ephemeral` must not block concurrent `access` reads.
        {
            let _write_guard = s.write_lock.lock().await;
            let _ephemeral_guard = s.ephemeral.lock().unwrap();
            let rec = s.access(&initial.access_token, now).unwrap();
            assert_eq!(rec.resource.as_deref(), Some("github"));
        }

        // Concurrent readers and writers on a multi-threaded runtime both make progress cleanly.
        let writer = {
            let s = Arc::clone(&s);
            tokio::spawn(async move {
                for i in 0..20 {
                    let issued = s
                        .issue(Some("github".into()), format!("s{i}"), now)
                        .await
                        .unwrap();
                    let rotated = s.refresh(&issued.refresh_token, now + 1).await.unwrap();
                    s.revoke(&rotated.refresh_token, now + 2).await.unwrap();
                }
            })
        };

        let mut readers = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&s);
            let token = initial.access_token.clone();
            readers.push(tokio::spawn(async move {
                for _ in 0..200 {
                    assert!(s.access(&token, now + 2).is_some());
                    tokio::task::yield_now().await;
                }
            }));
        }

        writer.await.unwrap();
        for r in readers {
            r.await.unwrap();
        }
    }

    #[tokio::test]
    async fn failed_write_leaves_in_memory_state_unchanged() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir();
        let s = store(&dir);
        let now = crate::util::now_secs();
        let initial = s
            .issue(Some("github".into()), "".into(), now)
            .await
            .unwrap();

        // Make data_dir read-only so atomic persistence fails.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();

        let issue_res = s.issue(Some("stitch".into()), "".into(), now).await;
        let refresh_res = s.refresh(&initial.refresh_token, now + 1).await;
        let revoke_res = s.revoke(&initial.refresh_token, now + 2).await;

        // Restore permissions before assertions so temp directory cleanup always succeeds.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(matches!(issue_res, Err(StoreError::Io(_))));
        assert!(matches!(refresh_res, Err(StoreError::Io(_))));
        assert!(matches!(revoke_res, Err(StoreError::Io(_))));

        // In-memory state must be untouched: original access token is still valid and
        // original refresh token was NOT marked used or revoked.
        assert!(s.access(&initial.access_token, now + 3).is_some());
        let rotated = s.refresh(&initial.refresh_token, now + 3).await.unwrap();
        assert!(s.access(&rotated.access_token, now + 3).is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_refresh_is_serialized_and_revokes_on_reuse() {
        use std::sync::Arc;

        let dir = temp_dir();
        let s = Arc::new(store(&dir));
        let now = crate::util::now_secs();
        let initial = s.issue(None, "".into(), now).await.unwrap();

        let s1 = Arc::clone(&s);
        let s2 = Arc::clone(&s);
        let rt1 = initial.refresh_token.clone();
        let rt2 = initial.refresh_token.clone();

        let (r1, r2) = tokio::join!(
            tokio::spawn(async move { s1.refresh(&rt1, now + 1).await }),
            tokio::spawn(async move { s2.refresh(&rt2, now + 1).await }),
        );
        let (r1, r2) = (r1.unwrap(), r2.unwrap());

        // Exactly one refresh succeeds and the second sees the used token and revokes the family.
        let (winner, loser) = match (r1, r2) {
            (Ok(w), Err(l)) | (Err(l), Ok(w)) => (w, l),
            (Ok(_), Ok(_)) => panic!("both concurrent refreshes succeeded"),
            (Err(_), Err(_)) => panic!("both concurrent refreshes failed"),
        };
        assert!(matches!(loser, StoreError::InvalidGrant));
        assert!(
            s.access(&winner.access_token, now + 2).is_none(),
            "second refresh reuse must have revoked the winning token family"
        );
        assert!(matches!(
            s.refresh(&winner.refresh_token, now + 2).await,
            Err(StoreError::InvalidGrant)
        ));
    }
}
