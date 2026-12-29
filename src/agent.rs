//! The agent protocol answered from the HEM. No platform code here.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use hem_sdk::{jwt_parse, AuthOptions, Hem, HemError, MldsaOptions, RemoteOptions, Scope, SignOptions, Uv};
use ssh_agent_lib::agent::Session;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::{Identity, PublicCredential, SignRequest};
use ssh_key::public::{Ed25519PublicKey, KeyData};
use ssh_key::{Algorithm, PublicKey, Signature};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::control::{KeyInfo, Last, Pending, Status};
use crate::note::{computer_name, note, unlock_note};

/// One SSH key served by the agent: its HEM key(s) and the public half.
#[derive(Clone, Debug)]
pub struct AgentKey {
    /// The HEM key: Ed25519, or the ML-DSA half of a composite key.
    pub kid: String,
    /// A composite key's Ed25519 or P-384 half (`src/composite.rs`); `None`: an
    /// Ed25519 key of its own.
    pub kid2: Option<String>,
    pub public: KeyData,
    /// The comment `ssh-add -l` shows (the HEM label, or the config line's).
    pub comment: String,
}

impl AgentKey {
    /// The key as an OpenSSH public key line (`authorized_keys`, GitHub, `allowed_signers`).
    pub fn openssh(&self) -> String {
        PublicKey::new(self.public.clone(), self.comment.as_str())
            .to_openssh()
            .expect("a public key the agent serves always encodes")
    }

    /// The HEM keys it signs with: one, or two for a composite key.
    pub fn kids(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.kid.as_str()).chain(self.kid2.as_deref())
    }

    /// As the log and errors name it: `kid`, or `kid+kid2`.
    pub fn name(&self) -> String {
        match &self.kid2 {
            Some(k2) => format!("{}+{k2}", self.kid),
            None => self.kid.clone(),
        }
    }
}

/// The token scopes the agent needs for its keys: one `keymgmt:use:<kid>` each.
/// One token carries them all (the device takes up to 8 scopes; a composite
/// key takes two).
pub fn key_scopes<S: AsRef<str>>(kids: &[S]) -> Vec<String> {
    kids.iter().map(|k| format!("keymgmt:use:{}", k.as_ref())).collect()
}

/// Reads an Ed25519 key's public half from the HEM (a post-quantum pair:
/// `load_composite`).
///
/// `token` needs `keymgmt:use:<kid>` (or `keymgmt:get`).
pub async fn load_key(hem: &Hem, token: &str, kid: &str) -> hem_sdk::Result<AgentKey> {
    let info = hem.get_key_public_info(token, kid).await?;
    if info.key_type != "ED25519" {
        return Err(HemError::new(
            "invalid_arg",
            format!("key {kid} is {}; only ED25519 is supported", info.key_type),
        ));
    }
    let pk: [u8; 32] = info
        .pubkey
        .and_then(|p| p.try_into().ok())
        .ok_or_else(|| HemError::new("bad_response", format!("key {kid}: no 32-byte public key")))?;
    Ok(AgentKey { kid: kid.to_owned(), kid2: None, public: KeyData::Ed25519(Ed25519PublicKey(pk)), comment: info.label })
}

/// Reads a composite key from the HEM: `kid` an ML-DSA-44 key and `kid2` an
/// Ed25519 one, or ML-DSA-87 and P-384 (`src/composite.rs`); the type of `kid`
/// says which. The comment is `kid`'s label.
///
/// `token` needs `keymgmt:use:` for both (or `keymgmt:get`).
pub async fn load_composite(hem: &Hem, token: &str, kid: &str, kid2: &str) -> hem_sdk::Result<AgentKey> {
    let dsa = hem.get_key_public_info(token, kid).await?;
    let half_type = match dsa.key_type.as_str() {
        "MLDSA44" => "ED25519",
        "MLDSA87" => "SECP384R1",
        t => return Err(HemError::new("invalid_arg", format!("key {kid} is {t}; a composite key needs MLDSA44 or MLDSA87"))),
    };
    let half = hem.get_key_public_info(token, kid2).await?;
    if half.key_type != half_type {
        let e = format!("key {kid2} is {}; the {} key {kid} pairs with {half_type}", half.key_type, dsa.key_type);
        return Err(HemError::new("invalid_arg", e));
    }
    let pubkey = |pk: Option<Vec<u8>>, kid: &str| {
        pk.ok_or_else(|| HemError::new("bad_response", format!("key {kid}: no public key")))
    };
    let (dsa_pk, half_pk) = (pubkey(dsa.pubkey, kid)?, pubkey(half.pubkey, kid2)?);
    let public = match half_type {
        "ED25519" => crate::composite::public_key(&dsa_pk, &half_pk),
        _ => crate::composite::public_key_p384(&dsa_pk, &half_pk),
    }
    .map_err(|e| HemError::new("bad_response", e))?;
    Ok(AgentKey { kid: kid.to_owned(), kid2: Some(kid2.to_owned()), public, comment: dsa.label })
}

/// Reads `key`'s public half from the HEM again, one key or a composite pair.
async fn reload_key(hem: &Hem, token: &str, key: &AgentKey) -> hem_sdk::Result<AgentKey> {
    match &key.kid2 {
        Some(k2) => load_composite(hem, token, &key.kid, k2).await,
        None => load_key(hem, token, &key.kid).await,
    }
}

/// How the agent gets its tokens.
#[derive(Clone, Debug)]
pub enum Auth {
    /// The HEM password, given once to unlock (`ssh-add -X`, or `run --login`).
    /// The session secret is kept until `ssh-add -x`, and mints a token of
    /// `ttl` seconds whenever the last one has expired.
    Password { ttl: u32 },
    /// The paired phone approves each token (lifetime = the phone's answer).
    /// `timeout`: how long to wait for the phone. `password: Some(ttl)`
    /// (`auth = "remote+password"`): the HEM password as the fallback - "Use
    /// password" while the phone is asked stops asking it and waits up to
    /// `timeout` for the window's token; `ssh-add -X` keeps the session secret
    /// until Lock, as password mode does. `None`: no password on this computer.
    /// `ttl`: the token lifetime asked of the phone, seconds (60..43200; the
    /// person may choose another there); `None`: the phone's own default.
    Remote { uv: Option<Uv>, timeout: std::time::Duration, password: Option<u32>, ttl: Option<u32> },
}

/// A token the phone wait ended with: from the phone (to be checked and
/// stored), or one already stored meanwhile (the window's, `ssh-add -X`).
enum Got {
    Fresh(String),
    Stored(String),
}

#[derive(Default)]
struct State {
    /// The session secret is in `Hem` (`ssh-add -X`, `run --login`).
    unlocked: bool,
    /// "Use password" during a phone wait: the phone is no longer asked; the
    /// waiting signs take the next token handed over, until this deadline
    /// (unix seconds).
    password_wait: Option<i64>,
    /// Bumped by every Lock, so a wait started before it ends with it.
    locks: u64,
    /// The last token and its `exp`: reused while valid, so a sign within the
    /// lifetime needs no check-in, no device login and no phone.
    token: Option<(String, i64)>,
    /// Where `token` came from: "phone" or "password" (the window's login or
    /// the kept session secret) - shown in the status.
    source: &'static str,
    /// Kids whose configured public key was compared with the HEM's.
    verified: HashSet<String>,
    /// The approval the phone is showing now (for the GUI).
    pending: Option<Pending>,
    /// The last sign request and how it ended (for the GUI).
    last: Option<Last>,
}

impl State {
    fn token_valid(&self) -> bool {
        self.token.as_ref().is_some_and(|(_, exp)| *exp > now() + 5)
    }
}

/// What the agent serves: the HEM and its keys. Replaced as a whole by
/// `reload` (the window's choice of address and keys).
pub struct Served {
    /// `None`: no HEM address yet - neither the configuration nor the
    /// window's choice names one.
    hem: Option<Arc<Hem>>,
    keys: Vec<AgentKey>,
    scopes: Vec<String>,
    /// The HEM's address the window logs in to (`Hem` does not expose the
    /// one it was made with).
    url: String,
    /// The configuration file names the address / the keys: the window shows
    /// them and does not change them.
    url_fixed: bool,
    keys_fixed: bool,
    /// Where the window writes its choice (`chosen.toml`); not shown when
    /// the configuration fixes everything it could choose.
    chosen: Option<String>,
    /// How tokens are got: the configuration's `auth` / `ttl`, else the
    /// window's choice - replaced with the rest by `reload`.
    auth: Auth,
    auth_fixed: bool,
    ttl_fixed: bool,
}

impl Served {
    pub fn new(hem: Option<Arc<Hem>>, keys: Vec<AgentKey>, url: &str) -> Self {
        let scopes = key_scopes(&keys.iter().flat_map(AgentKey::kids).collect::<Vec<_>>());
        Served {
            hem,
            keys,
            scopes,
            url: url.to_owned(),
            url_fixed: false,
            keys_fixed: false,
            chosen: None,
            auth: Auth::Password { ttl: crate::config::DEFAULT_TTL },
            auth_fixed: false,
            ttl_fixed: false,
        }
    }

    /// How tokens are got, and which of `auth` / `ttl` the configuration
    /// file fixes.
    pub fn with_auth(mut self, auth: Auth, auth_fixed: bool, ttl_fixed: bool) -> Self {
        self.auth = auth;
        self.auth_fixed = auth_fixed;
        self.ttl_fixed = ttl_fixed;
        self
    }

    /// How tokens are got now.
    pub fn auth(&self) -> &Auth {
        &self.auth
    }

    /// Which of the two the configuration file fixes, and where the window's
    /// choice goes.
    pub fn fixed(mut self, url_fixed: bool, keys_fixed: bool, chosen: Option<String>) -> Self {
        self.url_fixed = url_fixed;
        self.keys_fixed = keys_fixed;
        self.chosen = chosen;
        self
    }

    /// A HEM and at least one key: something to sign with.
    fn configured(&self) -> bool {
        self.hem.is_some() && !self.keys.is_empty()
    }

    fn hem(&self) -> hem_sdk::Result<&Hem> {
        self.hem.as_deref().ok_or_else(|| HemError::new("not_configured", "no HEM chosen yet (the window: Keys...)"))
    }

    /// The key a request names, and whether it named a composite key by
    /// its OpenSSH 10.4 / 10.5 name (`src/composite.rs`).
    fn find(&self, credential: &PublicCredential) -> Option<(&AgentKey, bool)> {
        let PublicCredential::Key(wanted) = credential else { return None };
        if let Some(k) = self.keys.iter().find(|k| &k.public == wanted) {
            return Some((k, false));
        }
        let wanted = crate::composite::normalise(wanted)?;
        self.keys.iter().find(|k| k.public == wanted).map(|k| (k, true))
    }

    /// Drops the session secret and the cached tokens of its `Hem`.
    fn forget(&self) {
        if let Some(h) = &self.hem {
            h.clear_keys();
            h.clear_cache();
        }
    }
}

/// Reads the configuration and the window's choice again (`reload`).
pub type Reloader = Arc<dyn Fn() -> Result<Served, String> + Send + Sync>;

/// The agent: one per process, cloned into every client connection.
#[derive(Clone)]
pub struct HemAgent {
    /// Read without holding it: every request takes the `Arc` it starts with,
    /// so a `reload` meanwhile does not change the HEM under it.
    served: Arc<std::sync::RwLock<Arc<Served>>>,
    reloader: Option<Reloader>,
    /// Held while a token is got, so parallel signs ask the phone once. The
    /// state lock is never held across the phone wait: the window's token,
    /// "Use password" and Lock must get through meanwhile.
    fetch: Arc<tokio::sync::Mutex<()>>,
    state: Arc<tokio::sync::Mutex<State>>,
    /// Bumped when a token is handed over, on "Use password" and on Lock:
    /// wakes the waits to look at `state` again.
    wake: watch::Sender<u64>,
    computer: Option<String>,
    /// The state as the control channel shows it (`watch`).
    status: watch::Sender<Status>,
}

impl HemAgent {
    /// Starts locked in password mode (no keys listed until unlocked).
    pub fn new(hem: Arc<Hem>, keys: Vec<AgentKey>, auth: Auth) -> Self {
        Self::serving(Served::new(Some(hem), keys, ""), auth)
    }

    /// An agent for `served`, which may name no HEM or no keys yet
    /// (`unconfigured` until the window's choice and a `reload`), getting
    /// its tokens as `auth` says until a `reload` brings another.
    pub fn serving(mut served: Served, auth: Auth) -> Self {
        served.auth = auth;
        let (status, _) = watch::channel(Status {
            state: String::new(),
            auth: String::new(),
            url: String::new(),
            ttl: None,
            keys: Vec::new(),
            expires_at: None,
            source: None,
            kept: false,
            pending: None,
            last: None,
            url_fixed: false,
            keys_fixed: false,
            chosen: None,
            auth_fixed: false,
            ttl_fixed: false,
        });
        let agent = Self {
            served: Arc::new(std::sync::RwLock::new(Arc::new(served))),
            reloader: None,
            fetch: Arc::default(),
            state: Arc::default(),
            wake: watch::channel(0).0,
            computer: computer_name(),
            status,
        };
        agent.publish(&State::default());
        agent
    }

    /// How `reload` reads the configuration and the window's choice again.
    pub fn with_reloader(mut self, reloader: Reloader) -> Self {
        self.reloader = Some(reloader);
        self
    }

    fn served(&self) -> Arc<Served> {
        self.served.read().expect("not poisoned").clone()
    }

    /// The keys served now.
    pub fn keys(&self) -> Vec<AgentKey> {
        self.served().keys.clone()
    }

    /// The state now and on every change (the control channel's `watch`).
    pub fn subscribe(&self) -> watch::Receiver<Status> {
        self.status.subscribe()
    }

    fn password_mode(&self) -> bool {
        matches!(self.served().auth, Auth::Password { .. })
    }

    /// The token lifetime when the HEM password may be used: password mode,
    /// or remote mode with the password as the fallback.
    fn password_ttl(&self) -> Option<u32> {
        match self.served().auth {
            Auth::Password { ttl } => Some(ttl),
            Auth::Remote { password, .. } => password,
        }
    }

    /// The token lifetime asked of the phone, when one was set.
    fn phone_ttl(&self) -> Option<u32> {
        match self.served().auth {
            Auth::Remote { ttl, .. } => ttl,
            Auth::Password { .. } => None,
        }
    }

    fn wake_waits(&self) {
        self.wake.send_modify(|n| *n = n.wrapping_add(1));
    }

    fn snapshot(&self, st: &State) -> Status {
        let sv = self.served();
        let state = if !sv.configured() {
            "unconfigured"
        } else if st.pending.is_some() {
            "waiting"
        } else if self.password_mode() && !st.unlocked && !st.token_valid() {
            "locked"
        } else {
            "ready"
        };
        let now = now();
        let expires_at = st.token.as_ref().map(|(_, exp)| *exp).filter(|exp| *exp > now);
        Status {
            state: state.into(),
            auth: match sv.auth {
                Auth::Password { .. } => "password",
                Auth::Remote { password: None, .. } => "remote",
                Auth::Remote { password: Some(_), .. } => "remote+password",
            }
            .into(),
            url: sv.url.clone(),
            ttl: self.password_ttl().or(self.phone_ttl()),
            keys: sv.keys.iter().map(|k| KeyInfo { kid: k.kid.clone(), kid2: k.kid2.clone(), comment: k.comment.clone(), public: k.openssh() }).collect(),
            expires_at,
            source: expires_at.map(|_| st.source.to_owned()),
            kept: st.unlocked,
            pending: st.pending.clone(),
            last: st.last.clone(),
            url_fixed: sv.url_fixed,
            keys_fixed: sv.keys_fixed,
            // Nothing left for the window to choose: no file to write.
            chosen: if sv.url_fixed && sv.keys_fixed && sv.auth_fixed && sv.ttl_fixed { None } else { sv.chosen.clone() },
            auth_fixed: sv.auth_fixed,
            ttl_fixed: sv.ttl_fixed,
        }
    }

    /// Tells the control channel, when something it shows has changed.
    fn publish(&self, st: &State) {
        let next = self.snapshot(st);
        self.status.send_if_modified(|s| {
            let changed = *s != next;
            if changed {
                *s = next;
            }
            changed
        });
    }

    /// Shows the state again once the token is no longer used (5 s before
    /// its `exp`, as the cache): nothing else happens at that moment.
    fn publish_at_expiry(&self, exp: i64) {
        let me = self.clone();
        let wait = (exp - 5 - now()).max(0) as u64 + 1;
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            let st = me.state.lock().await;
            me.publish(&st);
        });
    }

    /// The control channel's `token`: a token the window got itself (the
    /// window logged in to the HEM; only the token crosses). It must not have
    /// expired, must hold `keymgmt:use:<kid>` for every key served, and the
    /// HEM must accept it (the configured public keys are checked with it,
    /// once per key). Returns its `exp`.
    pub async fn accept_token(&self, token: &str, source: &'static str) -> hem_sdk::Result<i64> {
        let payload = jwt_parse(token).ok_or_else(|| HemError::new("invalid_arg", "not a token"))?;
        let exp = payload
            .get("exp")
            .and_then(|e| e.as_i64())
            .ok_or_else(|| HemError::new("invalid_arg", "the token has no exp"))?;
        if exp <= now() + 5 {
            return Err(HemError::new("invalid_arg", "the token has expired"));
        }
        let granted: Scope = payload
            .get("scope")
            .cloned()
            .and_then(|s| serde_json::from_value(s).ok())
            .ok_or_else(|| HemError::new("invalid_arg", "the token has no scope"))?;
        let granted = granted.values();
        let sv = self.served();
        sv.hem()?;
        if let Some(missing) = sv.scopes.iter().find(|s| !granted.contains(&s.as_str())) {
            return Err(HemError::new("invalid_arg", format!("the token does not hold {missing}")));
        }
        let mut st = self.state.lock().await;
        self.verify_keys(&sv, &mut st, token).await?;
        st.token = Some((token.to_owned(), exp));
        st.source = source; // the window's password login, or the phone's approval of the window's Keys...
        self.publish(&st);
        drop(st);
        self.wake_waits(); // a phone or password wait takes it
        self.publish_at_expiry(exp);
        Ok(exp)
    }

    /// The control channel's `use_password` ("Use password" in the window,
    /// remote mode with the password as the fallback): a phone wait in
    /// progress stops asking the phone - its request is withdrawn - and waits
    /// up to `approve_timeout` from now for the window's token instead.
    /// Nothing to do when the phone is not being asked.
    pub async fn use_password(&self) -> hem_sdk::Result<()> {
        let Auth::Remote { password: Some(_), timeout, .. } = self.served().auth else {
            return Err(HemError::new("invalid_arg", "use_password: the password is not allowed (auth)"));
        };
        let mut st = self.state.lock().await;
        let st = &mut *st;
        if let Some(p) = st.pending.as_mut().filter(|p| !p.password) {
            p.password = true;
            st.password_wait = Some(now() + timeout.as_secs() as i64);
            log::info!("the password instead of the phone: waiting {} s for it", timeout.as_secs());
        }
        self.publish(st);
        self.wake_waits();
        Ok(())
    }

    /// Log in to the HEM with the password and keep the session secret (password
    /// mode; remote mode with the password as the fallback: until Lock, the
    /// phone is not asked).
    pub async fn unlock_with_password(&self, password: &str) -> hem_sdk::Result<()> {
        let Some(ttl) = self.password_ttl() else {
            return Err(HemError::new("invalid_arg", "unlock: the agent is in remote mode"));
        };
        let sv = self.served();
        let hem = sv.hem()?;
        let mut st = self.state.lock().await;
        sv.forget();
        st.token = None;
        if let Err(e) = checkin(hem).await {
            log::warn!("check-in failed, logging in without it: {} ({e})", e.code);
        }
        let opts = AuthOptions { exp_seconds: ttl, remember: true, ctx: None };
        let token = hem.authorize_password(Some(password), sv.scopes.clone(), opts).await?;
        if let Err(e) = self.verify_keys(&sv, &mut st, &token).await {
            hem.clear_keys();
            return Err(e);
        }
        st.unlocked = true;
        let exp = jwt_parse(&token).and_then(|p| p.get("exp").and_then(|e| e.as_i64())).unwrap_or(0);
        st.token = Some((token, exp));
        st.source = "password";
        self.publish(&st);
        drop(st);
        self.wake_waits(); // a phone or password wait takes it
        log::info!("unlocked");
        Ok(())
    }

    /// Drop the session secret and every token: the next sign needs the password
    /// (password mode) or a new approval on the phone (remote mode). A phone
    /// or password wait in progress ends unsigned.
    pub async fn lock(&self) {
        let mut st = self.state.lock().await;
        st.unlocked = false;
        st.token = None;
        st.password_wait = None;
        st.locks = st.locks.wrapping_add(1);
        self.served().forget();
        self.publish(&st);
        drop(st);
        self.wake_waits();
        log::info!("locked");
    }

    /// The control channel's `reload`: the configuration and the window's
    /// choice (`chosen.toml`) are read again and the agent serves what they
    /// name now. Locks first - the tokens and the session secret belong to
    /// the old choice - and checks the keys again with the next token.
    pub async fn reload(&self) -> hem_sdk::Result<()> {
        let Some(reloader) = &self.reloader else {
            return Err(HemError::new("invalid_arg", "reload: this agent was not started from a configuration"));
        };
        let next = reloader().map_err(|e| HemError::new("invalid_arg", e))?;
        self.lock().await;
        let mut st = self.state.lock().await;
        let old = std::mem::replace(&mut *self.served.write().expect("not poisoned"), Arc::new(next));
        old.forget();
        st.verified.clear();
        st.last = None;
        let sv = self.served();
        log::info!("reloaded: {} key(s) at {}", sv.keys.len(), if sv.url.is_empty() { "(no HEM)" } else { &sv.url });
        for k in &sv.keys {
            log::info!("key {}: {}", k.name(), k.openssh());
        }
        self.publish(&st);
        Ok(())
    }

    /// The control channel's `unlock_phone` (remote modes, the window's
    /// "Approve on phone"): asks the phone for a token now, as the first sign
    /// would, so that the signs to come do not wait. Returns at once; the
    /// wait and its end show in the state (`waiting`, then `last`).
    pub async fn unlock_phone(&self) -> hem_sdk::Result<()> {
        if !matches!(self.served().auth, Auth::Remote { .. }) {
            return Err(HemError::new("invalid_arg", "unlock_phone: the phone is not used (auth)"));
        }
        self.served().hem()?;
        {
            let st = self.state.lock().await;
            if st.token_valid() || st.pending.is_some() {
                return Ok(()); // unlocked already, or the phone is being asked
            }
        }
        let me = self.clone();
        let what = unlock_note(self.computer.as_deref());
        log::info!("unlock: {what}");
        tokio::spawn(async move {
            let result = match me.token(what.clone()).await {
                Ok(_) => "unlocked",
                Err(e) => {
                    log::warn!("unlock: {} ({e})", e.code);
                    outcome(&e)
                }
            };
            me.record(&what, result).await;
        });
        Ok(())
    }

    /// Password mode with neither the session secret (`ssh-add -X`) nor a valid
    /// token (from the window): no keys listed, as a locked OpenSSH agent.
    async fn locked(&self) -> bool {
        if !self.password_mode() {
            return false;
        }
        let st = self.state.lock().await;
        !st.unlocked && !st.token_valid()
    }

    /// A token for every key scope: cached, or minted from the kept key, or
    /// approved on the phone (with `note` shown there).
    ///
    /// Every new token is preceded by a check-in, which also sets the HEM
    /// clock: required in remote mode (the broker is needed anyway), tried in
    /// password mode (a HEM behind an air gap still works without it).
    async fn token(&self, note: String) -> hem_sdk::Result<String> {
        let _one = self.fetch.lock().await;
        let sv = self.served();
        let hem = sv.hem()?;
        let mut st = self.state.lock().await;
        if st.token_valid() {
            return Ok(st.token.as_ref().expect("valid").0.clone());
        }
        let token = match &sv.auth {
            // The session secret is kept (ssh-add -X, run --login): password
            // mode, or remote mode whose password was chosen until Lock.
            Auth::Password { ttl } | Auth::Remote { password: Some(ttl), .. } if st.unlocked => {
                if let Err(e) = checkin(hem).await {
                    log::warn!("check-in failed, logging in without it: {} ({e})", e.code);
                }
                let opts = AuthOptions { exp_seconds: *ttl, remember: true, ctx: None };
                hem.authorize_password(None, sv.scopes.clone(), opts).await?
            }
            Auth::Password { .. } => {
                return Err(HemError::new("auth_password_required", "agent locked: ssh-add -X or the window"));
            }
            Auth::Remote { uv, timeout, ttl, .. } => {
                let locks = st.locks;
                drop(st); // the window's token, Use password and Lock get through meanwhile
                let got = self.approve(&sv, note, *uv, *timeout, *ttl, locks).await;
                let mut st = self.state.lock().await;
                st.pending = None; // published with the sign's result
                st.password_wait = None;
                match got? {
                    Got::Stored(token) => return Ok(token),
                    Got::Fresh(token) => {
                        self.verify_keys(&sv, &mut st, &token).await?;
                        return Ok(self.store(&mut st, token, "phone"));
                    }
                }
            }
        };
        self.verify_keys(&sv, &mut st, &token).await?;
        Ok(self.store(&mut st, token, "password"))
    }

    /// Keeps a new token for the signs to come.
    fn store(&self, st: &mut State, token: String, source: &'static str) -> String {
        let exp = jwt_parse(&token).and_then(|p| p.get("exp").and_then(|e| e.as_i64())).unwrap_or(0);
        st.token = Some((token.clone(), exp));
        st.source = source;
        self.publish_at_expiry(exp);
        token
    }

    /// Asks the phone, without the state lock. Ends early when a token is
    /// handed over meanwhile (the window, ssh-add -X), on Lock, and on "Use
    /// password" (the remote+password mode), which turns it into a wait for
    /// the window's token. Every way out but the phone's own answer drops the
    /// request, and the SDK withdraws it on the broker: the phone stops
    /// showing it, and a late answer changes nothing.
    async fn approve(
        &self,
        sv: &Served,
        note: String,
        uv: Option<Uv>,
        timeout: std::time::Duration,
        ttl: Option<u32>,
        locks: u64,
    ) -> hem_sdk::Result<Got> {
        let hem = sv.hem()?;
        let mut wake = self.wake.subscribe();
        {
            let mut st = self.state.lock().await;
            let since = now();
            let until = since.saturating_add(i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX));
            st.pending = Some(Pending { note: note.clone(), since, until, password: false });
            self.publish(&st);
        }
        let mut phone = Box::pin(async {
            checkin(hem).await?;
            let opts = RemoteOptions { require: uv, note: Some(note), poll_timeout: timeout, ttl, ..Default::default() };
            hem.authorize_remote(sv.scopes.clone(), opts).await
        });
        loop {
            tokio::select! {
                r = &mut phone => return r.map(Got::Fresh),
                _ = wake.changed() => {
                    let st = self.state.lock().await;
                    if st.locks != locks {
                        return Err(HemError::new("locked", "locked while the phone was asked"));
                    }
                    if st.token_valid() {
                        log::info!("a token was handed over: the phone is no longer asked");
                        return Ok(Got::Stored(st.token.as_ref().expect("valid").0.clone()));
                    }
                    if st.password_wait.is_some() {
                        break;
                    }
                }
            }
        }
        drop(phone); // withdrawn on the broker
        self.wait_for_password(&mut wake, locks).await.map(Got::Stored)
    }

    /// After "Use password": the next token handed over (the window, or
    /// ssh-add -X), until the deadline or a Lock.
    async fn wait_for_password(&self, wake: &mut watch::Receiver<u64>, locks: u64) -> hem_sdk::Result<String> {
        loop {
            let left = {
                let st = self.state.lock().await;
                if st.locks != locks {
                    return Err(HemError::new("locked", "locked while waiting for the password"));
                }
                if st.token_valid() {
                    return Ok(st.token.as_ref().expect("valid").0.clone());
                }
                match st.password_wait {
                    Some(deadline) if deadline > now() => (deadline - now()) as u64,
                    _ => return Err(HemError::new("timeout", "no password given in time")),
                }
            };
            tokio::select! {
                _ = wake.changed() => {}
                _ = tokio::time::sleep(std::time::Duration::from_secs(left)) => {}
            }
        }
    }

    /// Records how a sign ended, for the control channel.
    async fn record(&self, what: &str, result: &str) {
        let mut st = self.state.lock().await;
        st.last = Some(Last { note: what.to_owned(), result: result.to_owned(), at: now() });
        self.publish(&st);
    }

    /// Once per key: the configured public key must be the HEM's, or the
    /// agent would offer servers a key it cannot sign for.
    async fn verify_keys(&self, sv: &Served, st: &mut State, token: &str) -> hem_sdk::Result<()> {
        let hem = sv.hem()?;
        for k in sv.keys.iter() {
            if st.verified.contains(&k.name()) {
                continue;
            }
            let hem_key = reload_key(hem, token, k).await?;
            if hem_key.public != k.public {
                return Err(HemError::new(
                    "invalid_arg",
                    format!("key {}: the configured public key is not the HEM's", k.name()),
                ));
            }
            st.verified.insert(k.name());
        }
        Ok(())
    }
}

#[async_trait]
impl Session for HemAgent {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        if self.locked().await {
            return Ok(Vec::new()); // as a locked OpenSSH agent
        }
        Ok(self
            .served()
            .keys
            .iter()
            .flat_map(|k| {
                // An ML-DSA-44 key under both names: each OpenSSH skips the one it does not know.
                let old = crate::composite::experimental(&k.public);
                std::iter::once(k.public.clone())
                    .chain(old)
                    .map(|public| Identity { credential: PublicCredential::Key(public), comment: k.comment.clone() })
            })
            .collect())
    }

    async fn sign(&mut self, req: SignRequest) -> Result<Signature, AgentError> {
        let sv = self.served();
        let Some((key, experimental)) = sv.find(&req.credential) else {
            log::info!("sign: key not served by this agent");
            return Err(AgentError::Failure);
        };
        let Ok(hem) = sv.hem() else {
            return Err(AgentError::Failure); // no HEM chosen yet: no keys listed either
        };
        let what = note(&req.data, &key.comment, self.computer.as_deref());
        let name = key.name();
        log::info!("sign: {name} - {what}");
        let token = match self.token(what.clone()).await {
            Ok(t) => t,
            Err(e) => {
                self.record(&what, outcome(&e)).await;
                return Err(failed(&name, "token", e));
            }
        };
        let sig = match &key.kid2 {
            None => hem
                .exdsa_sign(&token, &key.kid, &req.data, SignOptions::default())
                .await
                .and_then(|s| Signature::new(Algorithm::Ed25519, s).map_err(|e| HemError::new("bad_response", e.to_string()))),
            Some(kid2) if crate::composite::is_p384(&key.public) => {
                sign_composite_p384(hem, &token, &key.kid, kid2, &req.data).await
            }
            Some(kid2) => sign_composite(hem, &token, &key.kid, kid2, &req.data, experimental).await,
        };
        let sig = match sig {
            Ok(s) => s,
            Err(e) => {
                self.record(&what, outcome(&e)).await;
                return Err(failed(&name, "sign", e));
            }
        };
        log::info!("sign: {name} done, {} bytes", req.data.len());
        self.record(&what, "signed").await;
        Ok(sig)
    }

    /// `ssh-add -x`. The lock passphrase is not used: unlocking needs the
    /// HEM password (password mode) or the phone (remote mode) anyway.
    async fn lock(&mut self, _passphrase: String) -> Result<(), AgentError> {
        HemAgent::lock(self).await;
        Ok(())
    }

    /// `ssh-add -X`: the passphrase is the HEM password (password mode, or
    /// remote mode with the password as the fallback).
    async fn unlock(&mut self, passphrase: String) -> Result<(), AgentError> {
        let passphrase = Zeroizing::new(passphrase);
        if self.password_ttl().is_none() {
            return Ok(()); // nothing to unlock: the phone approves
        }
        self.unlock_with_password(&passphrase).await.map_err(|e| {
            log::warn!("unlock failed: {} ({e})", e.code);
            AgentError::Failure
        })
    }
}

/// An ML-DSA-87 + P-384 key's signature: both HEM keys sign M' (`src/composite.rs`).
async fn sign_composite_p384(hem: &Hem, token: &str, kid: &str, kid2: &str, data: &[u8]) -> hem_sdk::Result<Signature> {
    use crate::composite::{m_prime, signature_p384, LABEL_P384};
    let m = m_prime(LABEL_P384, data);
    let opts = MldsaOptions { ctx: Some(LABEL_P384.to_vec()), ..Default::default() };
    let dsa = hem.mldsa_sign(token, kid, &m, opts).await?;
    // The draft (-04, 4.2.2.2) wants ECDSA's k from RFC 6979; the HEM draws it at random unless asked.
    let opts = SignOptions { alg: "SHA384WithECDSA".into(), det: true, ..Default::default() };
    let rs = hem.exdsa_sign(token, kid2, &m, opts).await?;
    signature_p384(&dsa, &rs).map_err(|e| HemError::new("bad_response", e))
}

/// An ML-DSA-44 + Ed25519 key's signature: both HEM keys sign M' (`src/composite.rs`).
async fn sign_composite(
    hem: &Hem,
    token: &str,
    kid: &str,
    kid2: &str,
    data: &[u8],
    experimental: bool,
) -> hem_sdk::Result<Signature> {
    let m = crate::composite::m_prime(crate::composite::LABEL, data);
    let opts = MldsaOptions { ctx: Some(crate::composite::LABEL.to_vec()), ..Default::default() };
    let dsa = hem.mldsa_sign(token, kid, &m, opts).await?;
    let ed = hem.exdsa_sign(token, kid2, &m, SignOptions::default()).await?;
    crate::composite::signature(&dsa, &ed, experimental).map_err(|e| HemError::new("bad_response", e))
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// `Last::result` for a token or a signature that could not be had.
fn outcome(e: &HemError) -> &'static str {
    match e.code.as_str() {
        "network" if no_route(e) => "no_route",
        "denied" => "denied",
        "timeout" => "timeout",
        // A Lock ended the wait; password mode: locked, no password given.
        "locked" | "auth_password_required" => "locked",
        _ => "failed",
    }
}

/// macOS: no route to the HEM. The system answers so at once when it keeps
/// this program from the local network (Privacy & Security > Local Network),
/// and also for a HEM that is not there: the window names both.
fn no_route(e: &HemError) -> bool {
    #[cfg(target_os = "macos")]
    return e.os_error == Some(libc::EHOSTUNREACH);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = e;
        false
    }
}

/// The check-in, the first call of every login. macOS may refuse an updated
/// program its first connection and set that right by itself at once (it
/// still had the old one's UUID): no route is tried once more.
async fn checkin(hem: &Hem) -> hem_sdk::Result<()> {
    match hem.hem_checkin().await {
        Err(e) if no_route(&e) => {
            log::info!("check-in: no route to the HEM, once more");
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            hem.hem_checkin().await.map(drop)
        }
        r => r.map(drop),
    }
}

fn failed(kid: &str, step: &str, e: HemError) -> AgentError {
    log::warn!("sign: {kid}: {step} failed: {} ({e})", e.code);
    AgentError::other(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_names_no_route_on_macos_only() {
        let mut e = HemError::new("network", "x");
        assert_eq!(outcome(&e), "failed");
        e.os_error = Some(65); // EHOSTUNREACH on macOS
        assert_eq!(outcome(&e), if cfg!(target_os = "macos") { "no_route" } else { "failed" });
        e.os_error = Some(61); // ECONNREFUSED on macOS
        assert_eq!(outcome(&e), "failed");
        assert_eq!(outcome(&HemError::new("denied", "x")), "denied");
    }
}
