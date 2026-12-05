//! Token store. Issued tokens are kept only as SHA-256 hashes in `<data_dir>/tokens.json`
//! (mode 600, written atomically), so a copy of the file cannot be replayed. Login flows and
//! authorization codes live in memory: they last minutes, and a restart only asks for a new login.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::util::{random_token, sha256_hex};

pub const FLOW_TTL: u64 = 10 * 60;
pub const CODE_TTL: u64 = 2 * 60;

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
        };
        // Fail at start when the directory is not writable, not at the first login.
        store
            .save(&mut store.inner.lock().unwrap(), crate::util::now_secs())
            .map_err(|e| format!("{}: {e}", store.path.display()))?;
        Ok(store)
    }

    pub fn writable(&self) -> bool {
        self.save(&mut self.inner.lock().unwrap(), crate::util::now_secs())
            .is_ok()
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
}
