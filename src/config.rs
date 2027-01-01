//! The configuration file (TOML).
//!
//! Windows: `%APPDATA%\hem-ssh-agent\config.toml`;
//! Linux / macOS: `$XDG_CONFIG_HOME/hem-ssh-agent/config.toml` or
//! `~/.config/hem-ssh-agent/config.toml`.
//!
//! ```toml
//! url  = "https://my.ence.do"
//! auth = "remote"        # "password" (default) | "remote" | "remote+password"
//! uv   = "bio"           # remote: "bio" (default) | "pin" | "none"
//! ttl  = 900             # token lifetime in seconds; the phone is asked for it (60 s at least)
//! approve_timeout = 90   # remote: seconds to wait for the phone
//! # listen = '\\.\pipe\openssh-ssh-agent'
//! # control = '\\.\pipe\hem-ssh-agent-control'   # the GUI's channel
//! # pageant = true       # Windows: also serve PuTTY / plink / WinSCP as Pageant
//!
//! [[key]]
//! kid    = "9904cd6be703202a186dd8a2d1bfdb74"
//! pubkey = "ssh-ed25519 AAAA... label"   # the output of `hem-ssh-agent pubkey`
//!
//! # A post-quantum composite key (src/composite.rs): an MLDSA44 key and an
//! # Ed25519 key of its own. `kid2` may be left out: the HEM is then asked for
//! # it at start.
//! [[key]]
//! kid    = "39697d0882ee3ce50c9c0380f97aef8d"   # MLDSA44
//! kid2   = "af6c0dc2ccf97d2f691561620496cd1c"   # ED25519
//! pubkey = "ssh-mldsa44-ed25519 AAAA... label"
//!
//! # `ssh-mldsa87-p384` the same way: `kid` MLDSA87, `kid2` SECP384R1.
//! ```
//!
//! `url`, `[[key]]`, `auth` and `ttl` fix the HEM, the keys, how tokens are
//! approved and their lifetime. Any may be left out: the window then lets the
//! person enter the address, pick keys from the HEM's list and choose the
//! approval and the lifetime in its Settings, and writes that choice to
//! `chosen.toml` beside this file (the same `url` / `auth` / `ttl` /
//! `[[key]]` shape), which the agent reads at start and on the control
//! channel's `reload`. What this file names always wins.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use ssh_key::public::KeyData;
use ssh_key::PublicKey;

use crate::agent::AgentKey;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// The HEM password, given once (`ssh-add -X` or `run --login`).
    #[default]
    Password,
    /// The paired phone (encedo-authenticator) approves each token.
    Remote,
    /// The phone first; the HEM password when the phone is not at hand: "Use
    /// password" while the phone is asked (the window), or `ssh-add -X` /
    /// `run --login` beforehand (until Lock).
    #[serde(rename = "remote+password")]
    RemotePassword,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UvSetting {
    #[default]
    Bio,
    Pin,
    None,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyConfig {
    pub kid: String,
    pub pubkey: String,
    /// A composite key (`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`): `kid` is
    /// the ML-DSA half, this the Ed25519 or P-384 half (`src/composite.rs`).
    /// Absent in the configuration file: `run` reads it from the HEM, from
    /// the description of `kid`.
    #[serde(default)]
    pub kid2: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The HEM, `https://` only (DEV-532: the agent refuses plain http).
    /// Absent: the window's choice (`chosen.toml`).
    #[serde(default)]
    pub url: Option<String>,
    /// Absent: the window's choice, else `password`.
    #[serde(default)]
    pub auth: Option<AuthMode>,
    #[serde(default)]
    pub uv: UvSetting,
    /// The token lifetime with the password, seconds. Absent: the window's
    /// choice, else `DEFAULT_TTL`.
    #[serde(default)]
    pub ttl: Option<u32>,
    /// Remote: how long to wait for the phone, in seconds (sshd waits 120 s
    /// for a login by default).
    #[serde(default = "default_approve_timeout")]
    pub approve_timeout: u32,
    #[serde(default)]
    pub listen: Option<String>,
    /// The control channel (`src/control.rs`); default `listen::default_control_address`.
    #[serde(default)]
    pub control: Option<String>,
    /// Windows: also answer as Pageant, for PuTTY, plink, WinSCP
    /// (`src/pageant.rs`); off while a Pageant runs.
    #[serde(default)]
    pub pageant: bool,
    #[serde(default, rename = "key")]
    pub keys: Vec<KeyConfig>,
}

/// The token lifetime when neither the configuration nor the window names one.
pub const DEFAULT_TTL: u32 = 900;

/// The longest token the HEM issues: 12 h (firmware DEV-519).
pub const MAX_TTL: u32 = 12 * 3600;

/// The shortest lifetime the phone is asked for (the HEM SDK takes 60..43200 s).
pub const MIN_PHONE_TTL: u32 = 60;

fn default_approve_timeout() -> u32 {
    90
}

/// Where the configuration file is looked for.
pub fn default_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(unix)]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
    base.map(|b| b.join("hem-ssh-agent").join("config.toml"))
}

pub fn load(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

impl Default for Config {
    /// No configuration file: password mode, the HEM and keys from the window.
    fn default() -> Self {
        toml::from_str("").expect("every field has a default")
    }
}

/// The window's choice of HEM and keys, for what the configuration leaves
/// open. The window writes it; the agent only reads it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chosen {
    #[serde(default)]
    pub url: Option<String>,
    /// The window's Settings: how tokens are approved, their lifetime.
    #[serde(default)]
    pub auth: Option<AuthMode>,
    #[serde(default)]
    pub ttl: Option<u32>,
    #[serde(default, rename = "key")]
    pub keys: Vec<KeyConfig>,
}

/// `chosen.toml` beside the configuration file.
pub fn chosen_path(config: &Path) -> PathBuf {
    config.with_file_name("chosen.toml")
}

/// The window's choice; none made yet when the file is not there.
pub fn load_chosen(path: &Path) -> Result<Chosen, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Chosen::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// What the agent serves: the configuration first, the window's choice for
/// what it leaves open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merged {
    pub url: Option<String>,
    pub keys: Vec<KeyConfig>,
    pub auth: AuthMode,
    pub ttl: u32,
    pub url_fixed: bool,
    pub keys_fixed: bool,
    pub auth_fixed: bool,
    pub ttl_fixed: bool,
    /// `ttl` named in the configuration or chosen in the window (not the default).
    pub ttl_given: bool,
}

/// The chosen keys count only with the address they were picked from: an
/// address the configuration fixed later, or a new one typed in the window,
/// leaves no keys until they are picked again.
pub fn merge(cfg: &Config, chosen: &Chosen) -> Merged {
    let url_fixed = cfg.url.is_some();
    let keys_fixed = !cfg.keys.is_empty();
    let url = cfg.url.clone().or_else(|| chosen.url.clone());
    let keys = if keys_fixed {
        cfg.keys.clone()
    } else if chosen.url.is_some() && chosen.url == url {
        chosen.keys.clone()
    } else {
        Vec::new()
    };
    Merged {
        url,
        keys,
        auth: cfg.auth.or(chosen.auth).unwrap_or_default(),
        ttl: cfg.ttl.or(chosen.ttl).unwrap_or(DEFAULT_TTL),
        url_fixed,
        keys_fixed,
        auth_fixed: cfg.auth.is_some(),
        ttl_fixed: cfg.ttl.is_some(),
        ttl_given: cfg.ttl.or(chosen.ttl).is_some(),
    }
}

impl KeyConfig {
    /// A composite key whose `kid2` the file leaves to the HEM.
    pub fn lacks_half(&self) -> bool {
        let alg = self.pubkey.split_whitespace().next().unwrap_or_default();
        self.kid2.is_none() && [crate::composite::ALG, crate::composite::ALG_P384].contains(&alg)
    }

    /// The key as the agent serves it: `ssh-ed25519`, or with `kid2` a
    /// composite `ssh-mldsa44-ed25519` or `ssh-mldsa87-p384`. Kids are 32 hex
    /// characters. The comment is the one in the line.
    pub fn agent_key(&self) -> Result<AgentKey, String> {
        for kid in std::iter::once(&self.kid).chain(self.kid2.as_ref()) {
            if kid.len() != 32 || !kid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("key {kid}: kid is 32 hex characters"));
            }
        }
        let pk = PublicKey::from_openssh(self.pubkey.trim()).map_err(|e| format!("key {}: pubkey: {e}", self.kid))?;
        let public = match self.kid2 {
            None if matches!(pk.key_data(), KeyData::Ed25519(_)) => Some(pk.key_data().clone()),
            None => None,
            // ML-DSA-44 + Ed25519 or ML-DSA-87 + P-384.
            Some(_) => crate::composite::is_composite(pk.key_data()).then(|| pk.key_data().clone()),
        };
        let Some(public) = public else {
            return Err(match self.kid2 {
                None => format!("key {}: only ssh-ed25519 is supported (or a composite key with kid2)", self.kid),
                Some(_) => format!("key {}: kid2 makes it a composite key; pubkey must be {} or {}", self.kid, crate::composite::ALG, crate::composite::ALG_P384),
            });
        };
        Ok(AgentKey {
            kid: self.kid.to_lowercase(),
            kid2: self.kid2.as_ref().map(|k| k.to_lowercase()),
            public,
            comment: pk.comment().as_str_lossy().to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGpF0XlEga7eszVIQwwt1RrxFbEeAunDtECC1opkDvPV hem-ssh-agent live test";

    #[test]
    fn parses_example() {
        let c: Config = toml::from_str(&format!(
            "url = \"https://x\"\nauth = \"remote\"\n[[key]]\nkid = \"9904cd6be703202a186dd8a2d1bfdb74\"\npubkey = \"{LINE}\"\n"
        ))
        .unwrap();
        assert_eq!(c.auth, Some(AuthMode::Remote));
        assert_eq!(c.uv, UvSetting::Bio);
        assert_eq!(c.ttl, None);
        assert_eq!(c.approve_timeout, 90);
        let k = c.keys[0].agent_key().unwrap();
        assert_eq!(k.comment, "hem-ssh-agent live test");
        assert_eq!(k.openssh(), LINE);
    }

    #[test]
    fn a_composite_key_without_its_half() {
        let key = |pubkey: &str, kid2: Option<&str>| KeyConfig { kid: "c".into(), pubkey: pubkey.into(), kid2: kid2.map(Into::into) };
        assert!(key("ssh-mldsa44-ed25519 AAAA x", None).lacks_half());
        assert!(key(" ssh-mldsa87-p384 AAAA", None).lacks_half());
        assert!(!key("ssh-mldsa44-ed25519 AAAA x", Some("d")).lacks_half());
        assert!(!key(LINE, None).lacks_half());
    }

    #[test]
    fn refuses_bad_keys() {
        let bad_kid = KeyConfig { kid: "xyz".into(), pubkey: LINE.into(), kid2: None };
        assert!(bad_kid.agent_key().is_err());
        let bad_line = KeyConfig { kid: "9904cd6be703202a186dd8a2d1bfdb74".into(), pubkey: "ssh-ed25519 !!".into(), kid2: None };
        assert!(bad_line.agent_key().is_err());
        assert!(toml::from_str::<Config>("url = \"x\"\nauth = \"telepathy\"").is_err());
        let both: Config = toml::from_str("url = \"x\"\nauth = \"remote+password\"").unwrap();
        assert_eq!(both.auth, Some(AuthMode::RemotePassword));
    }

    #[test]
    fn the_configuration_wins_over_the_choice() {
        let key = |kid: &str| KeyConfig { kid: kid.into(), pubkey: LINE.into(), kid2: None };
        let chosen = Chosen { url: Some("https://a".into()), keys: vec![key("c")], ..Chosen::default() };
        // Nothing in the file: the window's choice.
        let m = merge(&Config::default(), &chosen);
        assert_eq!((m.url.as_deref(), m.keys.clone(), m.url_fixed, m.keys_fixed), (Some("https://a"), vec![key("c")], false, false));
        // The file fixes the same address: the chosen keys stay.
        let same = Config { url: Some("https://a".into()), ..Config::default() };
        assert_eq!(merge(&same, &chosen).keys, vec![key("c")]);
        // Another address in the file: keys picked on the old one do not count.
        let other = Config { url: Some("https://b".into()), ..Config::default() };
        let m = merge(&other, &chosen);
        assert_eq!((m.url.as_deref(), m.keys.is_empty(), m.url_fixed), (Some("https://b"), true, true));
        // Keys in the file: those, whatever was chosen.
        let fixed = Config { keys: vec![key("f")], ..Config::default() };
        let m = merge(&fixed, &chosen);
        assert_eq!((m.keys.clone(), m.keys_fixed, m.url.as_deref()), (vec![key("f")], true, Some("https://a")));
        // Nothing chosen, nothing configured.
        let m = merge(&Config::default(), &Chosen::default());
        assert_eq!((m.url, m.keys.len()), (None, 0));
        assert!(toml::from_str::<Chosen>("url = \"x\"\nuv = \"pin\"").is_err());
    }

    #[test]
    fn auth_and_ttl_from_the_window_unless_configured() {
        let chosen: Chosen = toml::from_str("auth = \"remote+password\"\nttl = 900").unwrap();
        let m = merge(&Config::default(), &chosen);
        assert_eq!((m.auth, m.ttl, m.auth_fixed, m.ttl_fixed), (AuthMode::RemotePassword, 900, false, false));
        let cfg: Config = toml::from_str("auth = \"password\"\nttl = 60").unwrap();
        let m = merge(&cfg, &chosen);
        assert_eq!((m.auth, m.ttl, m.auth_fixed, m.ttl_fixed), (AuthMode::Password, 60, true, true));
        let m = merge(&Config::default(), &Chosen::default());
        assert_eq!((m.auth, m.ttl), (AuthMode::Password, DEFAULT_TTL));
        assert!(!m.ttl_given, "the default is not asked of the phone");
    }
}
