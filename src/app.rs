//! The command line, shared by both executables:
//! `hem-ssh-agent` (console: keys, new, pubkey, run, lock, install, uninstall) and
//! `hem-ssh-agentw` (Windows, no console window: `run` in the background,
//! logging to a file; started at logon by `install`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use hem_sdk::{AuthOptions, Hem, HemError, HemOptions, RemoteOptions, SearchOptions, Uv};
use zeroize::Zeroizing;

use crate::config::{self, AuthMode, Config, UvSetting};
use crate::newkey::{self, KeyType};
use crate::{key_scopes, listen, load_key, Auth, HemAgent, Reloader, Served};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// A log file is moved to `<name>.old` at start when it is bigger than this.
const LOG_ROTATE_BYTES: u64 = 1024 * 1024;

/// `--version`: the build the window must match (`control::Build`), with the
/// commit when the build stamped one.
static VERSION: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| crate::control::Build::current().release);

/// SSH agent whose keys live in an Encedo HEM.
#[derive(Parser)]
#[command(version = VERSION.as_str(), about)]
pub struct Cli {
    #[cfg_attr(windows, doc = r"Configuration file [default: %APPDATA%\hem-ssh-agent\config.toml]")]
    #[cfg_attr(
        not(windows),
        doc = "Configuration file [default: $XDG_CONFIG_HOME/hem-ssh-agent/config.toml or ~/.config/hem-ssh-agent/config.toml]"
    )]
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List the HEM's SSH keys (kid and label): Ed25519 keys and post-quantum
    /// pairs with the private keys in the HEM, by their descriptions (ETSSSH: /
    /// ETSSSH/).
    Keys {
        /// HEM address; default: `url` from the configuration file.
        #[arg(long, env = "HEM_URL")]
        url: Option<String>,
    },
    /// Make a new SSH key inside the HEM and print its public key line. Asks
    /// for what is not given; with --label it asks nothing but the approval.
    New {
        /// HEM address; default: the configuration file's, else the window's.
        #[arg(long, env = "HEM_URL")]
        url: Option<String>,
        /// The key's name: up to 64 characters, no comma.
        #[arg(long)]
        label: Option<String>,
        /// The key's type [default: ssh-ed25519].
        #[arg(long = "type", value_enum)]
        key_type: Option<KeyType>,
        /// Where the key logs in, [login@]host[:port]. Anyone who can reach
        /// the HEM can read it.
        #[arg(long)]
        address: Option<String>,
    },
    /// Print a key as an OpenSSH public key line (config `pubkey`, authorized_keys, GitHub).
    Pubkey {
        #[arg(long, env = "HEM_URL")]
        url: Option<String>,
        /// Key ID (32 hex characters); of a composite key, the ML-DSA half.
        #[arg(long)]
        kid: String,
        /// A composite key's Ed25519 or P-384 half (a key of its own): the
        /// line is then `ssh-mldsa44-ed25519` or `ssh-mldsa87-p384` (see docs/PQC-ANALYSIS.md).
        /// Default: read from the key's description.
        #[arg(long)]
        kid2: Option<String>,
    },
    /// Run the agent for the keys in the configuration file.
    Run {
        /// Password mode: ask for the HEM password now ($HEM_PASSWORD if set)
        /// instead of starting locked (unlock later with `ssh-add -X`).
        /// Not in the background executable (no terminal to ask on).
        #[arg(long)]
        login: bool,
        /// Named pipe (Windows) or socket path; overrides `listen` in the file.
        #[arg(long)]
        listen: Option<String>,
        /// The GUI's control channel (pipe / socket); overrides `control` in the file.
        #[arg(long)]
        control: Option<String>,
        #[cfg_attr(
            windows,
            doc = r"Log to this file instead of the terminal [background default: %LOCALAPPDATA%\hem-ssh-agent\agent.log]."
        )]
        #[cfg_attr(not(windows), doc = "Log to this file instead of the terminal.")]
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
    /// Lock the running agent: the next signature needs an approval again.
    Lock {
        /// The agent's control channel (pipe / socket), if not the default one.
        #[arg(long)]
        control: Option<String>,
    },
    /// Start at logon from the current user's Run key (Windows; no
    /// administrator rights needed): the window, hem-ssh-agent-gui.exe, when
    /// it is next to this program - it starts the agent - otherwise the
    /// agent itself, hem-ssh-agentw.exe. Linux and macOS: gui/linux,
    /// gui/macos install scripts.
    Install {
        /// Also start it now, in the background.
        #[arg(long)]
        start: bool,
        /// Register the agent itself even when the window is there.
        #[arg(long)]
        no_gui: bool,
    },
    /// Stop starting the agent at logon (a running agent keeps running).
    Uninstall,
}

/// `hem-ssh-agent.exe`: logs on the terminal.
pub fn main_console() -> ExitCode {
    let cli = Cli::parse();
    let log_file = match &cli.cmd {
        Cmd::Run { log_file, .. } => log_file.clone(),
        _ => None,
    };
    if let Err(e) = init_log(log_file.as_deref()) {
        eprintln!("error: log file: {e}");
        return ExitCode::FAILURE;
    }
    finish(runtime().block_on(dispatch(cli, false)))
}

/// `hem-ssh-agentw.exe`: no terminal; `run` only, logs to a file.
pub fn main_background() -> ExitCode {
    let cli = Cli::parse();
    let log_file = match &cli.cmd {
        Cmd::Run { log_file, .. } => log_file.clone().or_else(default_log_path),
        _ => default_log_path(),
    };
    if init_log(log_file.as_deref()).is_err() {
        return ExitCode::FAILURE; // nowhere to say it
    }
    let r = match cli.cmd {
        Cmd::Run { login: true, .. } => Err("--login needs a terminal: use hem-ssh-agent.exe, or ssh-add -X".into()),
        Cmd::Run { .. } => runtime().block_on(dispatch(cli, true)),
        _ => Err("hem-ssh-agentw only runs the agent (`run`); use hem-ssh-agent.exe for the rest".into()),
    };
    finish(r)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime")
}

fn finish(r: Res<()>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let msg = match e.downcast_ref::<HemError>() {
                Some(h) => format!("{e} ({})", h.code),
                None => e.to_string(),
            };
            log::error!("{msg}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(cli: Cli, background: bool) -> Res<()> {
    match cli.cmd {
        Cmd::Keys { url } => keys(cli_config(cli.config, url.as_deref())?, url).await,
        Cmd::New { url, label, key_type, address } => {
            new(cli_config(cli.config, url.as_deref())?, url, label, key_type, address).await
        }
        Cmd::Pubkey { url, kid, kid2 } => pubkey(cli_config(cli.config, url.as_deref())?, url, kid, kid2).await,
        Cmd::Lock { control } => lock(load_config(cli.config, false)?, control).await,
        Cmd::Run { login, listen, control, .. } => {
            // No file at the default place: password mode, the HEM and the
            // keys from the window (chosen.toml). A --config that is not
            // there is an error.
            let path = cli.config.clone().or_else(config::default_path);
            let cfg = load_config(cli.config, false)?.unwrap_or_default();
            run(cfg, path, login && !background, listen, control).await
        }
        Cmd::Install { start, no_gui } => install(cli.config, start, no_gui),
        Cmd::Uninstall => uninstall(),
    }
}

/// Terminal (stderr) or a file. A file over 1 MB is moved to `.old` first.
fn init_log(file: Option<&Path>) -> std::io::Result<()> {
    let mut b = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("hem_ssh_agent=info"));
    if let Some(path) = file {
        if let Some(dir) = path.parent() {
            // A new log directory is the owner's alone; an existing one is left
            // as it is (--log-file may point into a shared directory).
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700).create(dir)?;
            #[cfg(not(unix))]
            std::fs::create_dir_all(dir)?;
        }
        if std::fs::metadata(path).map(|m| m.len() > LOG_ROTATE_BYTES).unwrap_or(false) {
            let _ = std::fs::rename(path, path.with_extension("log.old"));
        }
        let mut open = std::fs::OpenOptions::new();
        open.create(true).append(true);
        // The log names keys, hosts and users: the owner's alone, an older
        // world-readable one narrowed too.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
        let f = open.open(path)?;
        #[cfg(unix)]
        f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        b.target(env_logger::Target::Pipe(Box::new(f))).write_style(env_logger::WriteStyle::Never);
    }
    let logger = b.build();
    let max = logger.filter();
    log::set_boxed_logger(Box::new(NoSecrets(logger))).map_err(std::io::Error::other)?;
    log::set_max_level(max);
    Ok(())
}

/// ssh-agent-lib logs every request with Debug at debug level - the HEM
/// password of `ssh-add -X` / `-x` and the data to sign among them: its debug
/// and trace records are dropped whatever RUST_LOG says. Only drops; what is
/// logged otherwise is env_logger's choice.
struct NoSecrets(env_logger::Logger);

impl log::Log for NoSecrets {
    fn enabled(&self, m: &log::Metadata) -> bool {
        !(m.target().starts_with("ssh_agent_lib") && m.level() > log::Level::Info) && self.0.enabled(m)
    }
    fn log(&self, r: &log::Record) {
        if self.enabled(r.metadata()) {
            self.0.log(r);
        }
    }
    fn flush(&self) {
        self.0.flush();
    }
}

/// %LOCALAPPDATA%\hem-ssh-agent\agent.log; ~/.local/state/hem-ssh-agent/agent.log.
fn default_log_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(unix)]
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("state")));
    base.map(|b| b.join("hem-ssh-agent").join("agent.log"))
}

fn uv(s: UvSetting) -> Option<Uv> {
    match s {
        UvSetting::Bio => Some(Uv::Bio),
        UvSetting::Pin => Some(Uv::Pin),
        UvSetting::None => None,
    }
}

/// The configuration file: `required` for `run`, optional for the others.
fn load_config(path: Option<PathBuf>, required: bool) -> Res<Option<Config>> {
    let explicit = path.is_some();
    let Some(path) = path.or_else(config::default_path) else {
        return if required { Err("no configuration path (APPDATA / HOME not set)".into()) } else { Ok(None) };
    };
    if !path.exists() && !explicit && !required {
        return Ok(None);
    }
    Ok(Some(config::load(&path)?))
}

/// The configuration for `keys`, `new` and `pubkey`: what it leaves open - the
/// HEM's address and how it approves - as chosen in the window. The window's
/// way of approving counts only for the HEM it was chosen for.
fn cli_config(path: Option<PathBuf>, url_flag: Option<&str>) -> Res<Option<Config>> {
    let file = path.clone().or_else(config::default_path);
    let mut cfg = load_config(path, false)?.unwrap_or_default();
    let chosen = match file {
        Some(p) => config::load_chosen(&config::chosen_path(&p))?,
        None => config::Chosen::default(),
    };
    fill_from(&mut cfg, chosen, url_flag);
    Ok(Some(cfg))
}

fn fill_from(cfg: &mut Config, chosen: config::Chosen, url_flag: Option<&str>) {
    cfg.url = cfg.url.take().or_else(|| chosen.url.clone());
    if url_flag.or(cfg.url.as_deref()) == chosen.url.as_deref() {
        cfg.auth = cfg.auth.or(chosen.auth);
    }
}

/// The user password: $HEM_PASSWORD (tests) or asked on the terminal.
fn password() -> std::io::Result<Zeroizing<String>> {
    match std::env::var("HEM_PASSWORD") {
        Ok(p) => Ok(Zeroizing::new(p)),
        Err(_) => rpassword::prompt_password("HEM password: ").map(Zeroizing::new).map_err(|e| {
            std::io::Error::new(e.kind(), format!("cannot ask for the HEM password ({e}): no terminal? set HEM_PASSWORD"))
        }),
    }
}

/// One token for a CLI command: the password, or the phone if `auth` says so
/// (`remote+password`: the phone, unless $HEM_PASSWORD is set).
async fn cli_token(hem: &Hem, cfg: Option<&Config>, scope: Vec<String>, what: &str) -> Res<String> {
    match cfg {
        Some(c)
            if c.auth == Some(AuthMode::Remote)
                || c.auth == Some(AuthMode::RemotePassword) && std::env::var_os("HEM_PASSWORD").is_none() =>
        {
            hem.hem_checkin().await?;
            eprintln!("approve on the phone: {what}");
            let opts = RemoteOptions {
                require: uv(c.uv),
                note: Some(format!("hem-ssh-agent: {what}")),
                poll_timeout: std::time::Duration::from_secs(c.approve_timeout.into()),
                ..Default::default()
            };
            Ok(hem.authorize_remote(scope, opts).await?)
        }
        _ => {
            // The check-in sets the HEM clock; a HEM behind an air gap goes without it.
            if let Err(e) = hem.hem_checkin().await {
                eprintln!("check-in failed, logging in without it: {e}");
            }
            let pw = password()?;
            Ok(hem.authorize_password(Some(&pw), scope, AuthOptions { remember: false, ..Default::default() }).await?)
        }
    }
}

fn url(flag: Option<String>, cfg: Option<&Config>) -> Res<String> {
    let url =
        flag.or_else(|| cfg.and_then(|c| c.url.clone())).ok_or("no HEM address: --url, HEM_URL or the configuration file")?;
    https_only(url)
}

// DEV-532: the HEM over https only, no opt-in. Over plain http the login and
// the token it brings can be read on the way, and a token taken that way is no
// use to an agent: plain http is the module's service mode (repairing its TLS),
// which is the Manager's job, not this one's.
fn https_only(url: String) -> Res<String> {
    if url.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://")) {
        Ok(url)
    } else {
        Err(format!("the HEM address must start with https:// ({url})").into())
    }
}

/// The descriptions of the HEM's SSH keys (owner, 2026-12-16; the window's
/// gui/descr.go): the seventh byte tells the kind, so a prefix search finds
/// one kind only.
///
/// - classic, Ed25519: `ETSSSH:<label>[,<address>]`
/// - post-quantum, ML-DSA-44: `ETSSSH/<kid of the Ed25519 half>:<label>[,<address>]`
/// - its Ed25519 half: `ETSSSHsub:<kid of the ML-DSA-44 key>`
const DESCR_CLASSIC: &[u8] = b"ETSSSH:";
const DESCR_PQC: &[u8] = b"ETSSSH/";

/// The kid of the Ed25519 half in a post-quantum key's description.
fn pqc_half(descr: &[u8]) -> Option<String> {
    let rest = descr.strip_prefix(DESCR_PQC)?;
    let kid = std::str::from_utf8(rest.get(..32)?).ok()?;
    (rest.get(32) == Some(&b':') && kid.bytes().all(|b| b.is_ascii_hexdigit())).then(|| kid.to_ascii_lowercase())
}

/// The HEM's SSH keys: classic Ed25519 ones and post-quantum pairs (ML-DSA-44
/// with Ed25519, ML-DSA-87 with P-384), the private half in the HEM (`PKEY` -
/// an imported public key cannot sign). Without a token first (the HEM
/// answers a prefix search of 6 bytes or more when `allow_keysearch` is on);
/// refused, with a `keymgmt:search` token.
async fn keys(cfg: Option<Config>, url_flag: Option<String>) -> Res<()> {
    let hem = Hem::new(&url(url_flag, cfg.as_ref())?, HemOptions::default())?;
    let mut tok: Option<String> = None;
    for (prefix, key_type) in [(DESCR_CLASSIC, "ED25519"), (DESCR_PQC, "MLDSA44"), (DESCR_PQC, "MLDSA87")] {
        let opts = || SearchOptions { key_type: Some(key_type.into()), ..Default::default() };
        let found = match hem.search_keys_all(tok.as_deref(), prefix, opts()).await {
            Err(e) if tok.is_none() && (e.status == 401 || e.status == 403) => {
                let t = cli_token(&hem, cfg.as_ref(), vec!["keymgmt:search".into()], "list SSH keys").await?;
                let r = hem.search_keys_all(t.as_str(), prefix, opts()).await;
                tok = Some(t);
                r
            }
            r => r,
        };
        let found = match found {
            Err(e) if e.status == 404 => continue, // a HEM with no match answers 404
            r => r?,
        };
        for k in found.into_iter().filter(|k| k.key_type == key_type && k.flags.iter().any(|f| f == "PKEY")) {
            match key_type {
                "ED25519" => println!("{}  {}", k.kid, k.label),
                _ => match k.description.as_deref().and_then(pqc_half) {
                    Some(half) => println!("{}  {}  (post-quantum, {key_type}; kid2 {half})", k.kid, k.label),
                    None => continue,
                },
            }
        }
    }
    Ok(())
}

/// `new`: makes the key, prints its line, and says what the agent needs to
/// serve it.
async fn new(
    cfg: Option<Config>,
    url_flag: Option<String>,
    label: Option<String>,
    key_type: Option<KeyType>,
    address: Option<String>,
) -> Res<()> {
    let url = match url(url_flag.clone(), cfg.as_ref()) {
        Err(_) if label.is_none() && url_flag.is_none() && cfg.as_ref().is_none_or(|c| c.url.is_none()) && newkey::can_ask() => {
            https_only(newkey::ask("HEM address (https://...): ")?)?
        }
        r => r?,
    };
    let hem = Hem::new(&url, HemOptions::default())?;
    let wanted = newkey::details(label, key_type, address)?;
    let tok = cli_token(&hem, cfg.as_ref(), wanted.key_type.scopes(), &format!("new key {}", wanted.label)).await?;
    let key = wanted.create(&hem, &tok).await?;
    println!("{}", key.openssh());
    eprintln!("\nMade in the HEM. Add the line above to ~/.ssh/authorized_keys on the server.");
    eprintln!("To serve it, tick it in the window's Keys..., or put this in config.toml (with url = \"{url}\"):\n");
    eprintln!("[[key]]\nkid    = \"{}\"\npubkey = \"{}\"", key.kid, key.openssh());
    Ok(())
}

/// `lock`: as Lock in the window and `ssh-add -x`, without a question.
async fn lock(cfg: Option<Config>, control_flag: Option<String>) -> Res<()> {
    let address = match control_flag.or_else(|| cfg.and_then(|c| c.control)) {
        Some(a) => a,
        None => listen::default_control_address()?,
    };
    let reply = crate::control::ask(&address, crate::control::Op::Lock)
        .await
        .map_err(|e| format!("no agent answers at {address} ({e})"))?;
    if !reply.ok {
        return Err(format!("not locked: {}", reply.err.unwrap_or_default()).into());
    }
    eprintln!("locked");
    Ok(())
}

/// Why the halves of the configured keys are not known.
enum NoHalves {
    /// The HEM did not answer: worth trying again.
    Unreachable(String),
    Refused(String),
}

impl NoHalves {
    fn text(self) -> String {
        match self {
            NoHalves::Unreachable(s) | NoHalves::Refused(s) => s,
        }
    }
}

/// Fills in `kid2` of the configured post-quantum keys that leave it out,
/// from the descriptions in the HEM (read without a login). The agent
/// compares both public halves with the configured line before it signs.
async fn fill_halves(cfg: &mut Config, chosen: Option<&Path>) -> Result<(), NoHalves> {
    use NoHalves::{Refused, Unreachable};
    if !cfg.keys.iter().any(|k| k.lacks_half()) {
        return Ok(());
    }
    let chosen_url = || chosen.and_then(|p| config::load_chosen(p).ok()).and_then(|c| c.url);
    let url = cfg.url.clone().or_else(chosen_url).ok_or_else(|| Refused("a [[key]] needs the HEM's url".into()))?;
    let url = https_only(url).map_err(|e| Refused(e.to_string()))?;
    let hem = Hem::new(&url, HemOptions::default()).map_err(|e| Refused(e.to_string()))?;
    let found = match hem.search_keys_all(None, DESCR_PQC, SearchOptions::default()).await {
        Ok(f) => f,
        Err(e) if e.status == 404 => Vec::new(), // no match
        Err(e) if e.status == 401 || e.status == 403 => {
            return Err(Refused("this HEM lists no keys without a login: add kid2 to the [[key]] (`hem-ssh-agent keys` shows it)".into()))
        }
        Err(e) => return Err(Unreachable(format!("{url}: {e}"))),
    };
    for k in cfg.keys.iter_mut().filter(|k| k.lacks_half()) {
        k.kid2 = half_of(&found, &k.kid);
        if k.kid2.is_none() {
            return Err(Refused(format!("key {}: the HEM names no second half for it (kid2)", k.kid)));
        }
    }
    Ok(())
}

/// The other half of `kid` among the HEM's post-quantum keys.
fn half_of(found: &[hem_sdk::KeyEntry], kid: &str) -> Option<String> {
    found.iter().find(|k| k.kid.eq_ignore_ascii_case(kid)).and_then(|k| pqc_half(k.description.as_deref()?))
}

/// The other half of post-quantum key `kid`, from its description; None for
/// any other key. Asks as `keys` does: without a token first.
async fn find_half(hem: &Hem, cfg: Option<&Config>, kid: &str) -> Res<Option<String>> {
    let found = match hem.search_keys_all(None::<&str>, DESCR_PQC, SearchOptions::default()).await {
        Err(e) if e.status == 401 || e.status == 403 => {
            let t = cli_token(hem, cfg, vec!["keymgmt:search".into()], "list SSH keys").await?;
            hem.search_keys_all(t.as_str(), DESCR_PQC, SearchOptions::default()).await
        }
        r => r,
    };
    match found {
        Err(e) if e.status == 404 => Ok(None), // a HEM with no match answers 404
        r => Ok(half_of(&r?, kid)),
    }
}

async fn pubkey(cfg: Option<Config>, url_flag: Option<String>, kid: String, kid2: Option<String>) -> Res<()> {
    let hem = Hem::new(&url(url_flag, cfg.as_ref())?, HemOptions::default())?;
    let kid2 = match kid2 {
        None => find_half(&hem, cfg.as_ref(), &kid).await?,
        given => given,
    };
    let kids: Vec<&str> = std::iter::once(kid.as_str()).chain(kid2.as_deref()).collect();
    let tok = cli_token(&hem, cfg.as_ref(), key_scopes(&kids), "read a public key").await?;
    let key = match &kid2 {
        Some(k2) => crate::load_composite(&hem, &tok, &kid, k2).await?,
        None => load_key(&hem, &tok, &kid).await?,
    };
    println!("{}", key.openssh());
    Ok(())
}

#[cfg(windows)] // only install() still needs the keys up front; run takes the window's choice
fn agent_keys(cfg: &Config) -> Res<Vec<crate::AgentKey>> {
    let keys = cfg.keys.iter().map(|k| k.agent_key()).collect::<Result<Vec<_>, _>>()?;
    if keys.is_empty() || keys.iter().flat_map(crate::AgentKey::kids).count() > 8 {
        return Err("the configuration needs 1..8 [[key]] entries (one token holds up to 8 scopes)".into());
    }
    Ok(keys)
}

/// What the agent serves and how it gets tokens: the configuration, then the
/// window's choice (`chosen.toml` beside it) for what the configuration
/// leaves open. No address or no keys: the agent runs `unconfigured` until
/// the window has chosen and asked for a `reload`.
fn served(cfg: &Config, chosen: Option<&Path>) -> Res<Served> {
    let picked = match chosen {
        Some(p) => config::load_chosen(p)?,
        None => config::Chosen::default(),
    };
    let m = config::merge(cfg, &picked);
    let keys = m.keys.iter().map(|k| k.agent_key()).collect::<Result<Vec<_>, _>>()?;
    if keys.iter().flat_map(crate::AgentKey::kids).count() > 8 {
        return Err("at most 8 HEM keys, a composite key counting two (one token holds up to 8 scopes)".into());
    }
    let hem = match &m.url {
        Some(u) => Some(Arc::new(Hem::new(&https_only(u.clone())?, HemOptions::default())?)), // DEV-532: https only
        None => None,
    };
    if m.ttl == 0 || m.ttl > config::MAX_TTL {
        return Err(format!("ttl {}: 1..{} seconds (the HEM issues tokens of at most 12 h)", m.ttl, config::MAX_TTL).into());
    }
    let timeout = std::time::Duration::from_secs(cfg.approve_timeout.into());
    // The phone is asked for the lifetime only when one was set (it offers
    // 15 min otherwise), and for at least the minute it takes.
    let phone_ttl = m.ttl_given.then_some(m.ttl.max(config::MIN_PHONE_TTL));
    let auth = match m.auth {
        AuthMode::Password => Auth::Password { ttl: m.ttl },
        AuthMode::Remote => Auth::Remote { uv: uv(cfg.uv), timeout, password: None, ttl: phone_ttl },
        AuthMode::RemotePassword => Auth::Remote { uv: uv(cfg.uv), timeout, password: Some(m.ttl), ttl: phone_ttl },
    };
    let chosen = chosen.map(|p| p.display().to_string());
    Ok(Served::new(hem, keys, m.url.as_deref().unwrap_or(""))
        .fixed(m.url_fixed, m.keys_fixed, chosen)
        .with_auth(auth, m.auth_fixed, m.ttl_fixed))
}

async fn run(
    mut cfg: Config,
    config_path: Option<PathBuf>,
    login: bool,
    listen_flag: Option<String>,
    control_flag: Option<String>,
) -> Res<()> {
    let chosen = config_path.as_deref().map(config::chosen_path);
    // At logon the network may come after the agent: wait for the HEM.
    while let Err(e) = fill_halves(&mut cfg, chosen.as_deref()).await {
        match e {
            NoHalves::Unreachable(e) => log::warn!("waiting for the HEM, for the kid2 config.toml leaves out: {e}"),
            NoHalves::Refused(e) => return Err(e.into()),
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
    // A bad choice does not stop the agent: it starts unconfigured and the
    // window chooses again. A bad configuration does.
    let first = match served(&cfg, chosen.as_deref()) {
        Ok(s) => s,
        Err(e) if chosen.is_some() => {
            log::warn!("{e}: the window's choice is not used");
            served(&cfg, None)?.fixed(cfg.url.is_some(), !cfg.keys.is_empty(), chosen.as_ref().map(|p| p.display().to_string()))
        }
        Err(e) => return Err(e),
    };
    let address = match listen_flag.or(cfg.listen.clone()) {
        Some(a) => a,
        None => listen::default_address()?,
    };
    let control_address = match control_flag.or(cfg.control.clone()) {
        Some(a) => a,
        None => listen::default_control_address()?,
    };
    // Take the addresses first: nothing asked if another agent holds them.
    let listener = listen::bind(&address).await?;
    let control_listener = listen::bind(&control_address).await?;

    let auth = first.auth().clone();
    // reload: the configuration and the window's choice read again - the
    // address, the keys, auth and ttl (the addresses stay as started).
    let reloader: Reloader = {
        let (config_path, chosen) = (config_path.clone(), chosen.clone());
        Arc::new(move || {
            let mut cfg = match &config_path {
                Some(p) if p.exists() => config::load(p)?,
                _ => Config::default(),
            };
            // One try: the one who asked for the reload sees the error.
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(fill_halves(&mut cfg, chosen.as_deref()))
            })
            .map_err(NoHalves::text)?;
            served(&cfg, chosen.as_deref()).map_err(|e| e.to_string())
        })
    };
    let agent = HemAgent::serving(first, auth.clone()).with_reloader(reloader);
    let keys = agent.keys();
    let url = cfg.url.clone().unwrap_or_default();
    log::info!("hem-ssh-agent {} for {}", env!("CARGO_PKG_VERSION"), if url.is_empty() { "the window's choice" } else { &url });
    if keys.is_empty() {
        log::info!("no keys yet: the window's Keys... ({})", chosen.as_ref().map(|p| p.display().to_string()).unwrap_or_default());
    }
    for k in &keys {
        log::info!("key {}: {}", k.name(), k.openssh());
    }
    match auth {
        Auth::Password { ttl } | Auth::Remote { password: Some(ttl), .. } if login => {
            agent.unlock_with_password(&password()?).await?;
            log::info!("unlocked; token lifetime {ttl} s; `ssh-add -x` locks");
        }
        Auth::Password { .. } => log::info!("locked: `ssh-add -X` and the HEM password unlock"),
        Auth::Remote { uv, timeout, password, ttl } => log::info!(
            "remote: each new token is approved on the phone (uv {uv:?}, wait {} s, lifetime {}){}",
            timeout.as_secs(),
            ttl.map_or("the phone's".to_string(), |t| format!("{t} s")),
            if password.is_some() { "; or the HEM password: Use password in the window, ssh-add -X" } else { "" }
        ),
    }
    log::info!("listening on {address}");
    log::info!("control channel on {control_address}");
    #[cfg(unix)]
    eprintln!("export SSH_AUTH_SOCK={address}");
    #[cfg(windows)]
    let _pageant = if cfg.pageant {
        crate::pageant::start(agent.clone(), tokio::runtime::Handle::current())?
    } else {
        None
    };
    #[cfg(unix)]
    if cfg.pageant {
        log::warn!("pageant = true: Windows only, ignored");
    }

    tokio::select! {
        r = listen::serve(listener, agent.clone()) => r?,
        r = crate::control::serve(control_listener, agent) => r?,
        _ = shutdown() => log::info!("stopping"),
    }
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&address);
        let _ = std::fs::remove_file(&control_address);
    }
    Ok(())
}

/// Ctrl-C; on Linux / macOS also SIGTERM (kill, systemd, logout) and SIGHUP
/// (the terminal closed), so that the sockets are removed and SSH_AUTH_SOCK
/// does not point at a dead one until the next start.
async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let (Ok(mut term), Ok(mut hup)) = (signal(SignalKind::terminate()), signal(SignalKind::hangup())) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
                _ = hup.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(windows)]
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_VALUE: &str = "hem-ssh-agent";

#[cfg(windows)]
fn install(config_flag: Option<PathBuf>, start: bool, no_gui: bool) -> Res<()> {
    use std::process::Command;

    let w = std::env::current_exe()?.with_file_name("hem-ssh-agentw.exe");
    if !w.exists() {
        return Err(format!("{} not found next to this program", w.display()).into());
    }
    let gui = w.with_file_name("hem-ssh-agent-gui.exe");
    let use_gui = !no_gui && gui.exists();
    // The configuration must be usable now, not at the next logon. With the
    // window it may leave the HEM and the keys open (the window's Choose
    // keys); the agent alone has no one to ask.
    let config_flag = config_flag.map(std::path::absolute).transpose()?;
    let cfg = load_config(config_flag.clone(), !use_gui)?.unwrap_or_default();
    if !use_gui {
        url(None, Some(&cfg))?;
        agent_keys(&cfg)?;
    }

    // The window takes Go-style flags and passes --config on to the agent.
    let (exe, mut args) = if use_gui { (gui, vec![]) } else { (w, vec!["run".to_owned()]) };
    if let Some(c) = &config_flag {
        args.push(if use_gui { "-config" } else { "--config" }.into());
        args.push(c.display().to_string());
    }
    let command = std::iter::once(format!("\"{}\"", exe.display()))
        .chain(args.iter().map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.clone() }))
        .collect::<Vec<_>>()
        .join(" ");
    let st = Command::new("reg")
        .args(["add", RUN_KEY, "/v", RUN_VALUE, "/t", "REG_SZ", "/d", &command, "/f"])
        .stdout(std::process::Stdio::null())
        .status()?;
    if !st.success() {
        return Err(format!("reg add {RUN_KEY} failed").into());
    }
    println!("starts at logon: {command}");
    println!("log: {}", default_log_path().map(|p| p.display().to_string()).unwrap_or_default());

    warn_openssh_service();

    if start {
        // Nothing of ours goes to the child: a caller reading this program's
        // output (PowerShell, a pipe) would otherwise wait until the window
        // exits. Null stdio is not enough - CreateProcess also hands over
        // every inheritable handle, our own std handles included.
        use std::process::Stdio;
        use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
        for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            // Safety: our own std handles; a null or invalid one is just not changed.
            unsafe { SetHandleInformation(GetStdHandle(which), HANDLE_FLAG_INHERIT, 0) };
        }
        Command::new(&exe).args(&args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
        if use_gui {
            println!("started: the tray icon; it starts the agent");
        } else {
            println!("started in the background; `ssh-add -l` lists the keys");
        }
    }
    Ok(())
}

/// The Windows OpenSSH agent service owns the same pipe: say so if it can run.
#[cfg(windows)]
fn warn_openssh_service() {
    use std::process::Command;
    let out = |args: &[&str]| {
        Command::new("sc").args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
    };
    let running = out(&["query", "ssh-agent"]).contains("RUNNING");
    let disabled = out(&["qc", "ssh-agent"]).contains("DISABLED");
    if running || !disabled {
        println!(
            "warning: the Windows OpenSSH ssh-agent service {} - it uses the same pipe. As administrator:\n  \
             Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled",
            if running { "is running" } else { "is not disabled" }
        );
    }
}

#[cfg(windows)]
fn uninstall() -> Res<()> {
    let st = std::process::Command::new("reg")
        .args(["delete", RUN_KEY, "/v", RUN_VALUE, "/f"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if st.success() {
        println!("no longer started at logon");
    } else {
        println!("was not set to start at logon");
    }
    println!("a running agent and window keep running: taskkill /IM hem-ssh-agent-gui.exe /IM hem-ssh-agentw.exe");
    Ok(())
}

#[cfg(unix)]
fn install(_config: Option<PathBuf>, _start: bool, _no_gui: bool) -> Res<()> {
    Err("install: on Linux and macOS use gui/linux/install.sh or gui/macos/install.sh".into())
}

#[cfg(unix)]
fn uninstall() -> Res<()> {
    Err("uninstall: on Linux and macOS use gui/linux/uninstall.sh or gui/macos/uninstall.sh".into())
}

#[cfg(test)]
mod tests {
    use super::{fill_from, https_only, pqc_half};
    use crate::config::{AuthMode, Chosen, Config};

    #[test]
    fn the_windows_choice_for_what_the_file_leaves_open() {
        let chosen = || Chosen { url: Some("https://a".into()), auth: Some(AuthMode::Remote), ..Chosen::default() };
        let filled = |mut c: Config, flag: Option<&str>| {
            fill_from(&mut c, chosen(), flag);
            (c.url, c.auth)
        };
        let a = || Some("https://a".to_owned());
        assert_eq!(filled(Config::default(), None), (a(), Some(AuthMode::Remote)));
        assert_eq!(filled(Config::default(), Some("https://a")), (a(), Some(AuthMode::Remote)));
        assert_eq!(filled(Config::default(), Some("https://b")).1, None, "another HEM");
        let file = Config { url: Some("https://b".into()), ..Config::default() };
        assert_eq!(filled(file, None), (Some("https://b".into()), None));
        let file = Config { auth: Some(AuthMode::Password), ..Config::default() };
        assert_eq!(filled(file, None).1, Some(AuthMode::Password));
    }

    #[test]
    fn the_half_of_a_post_quantum_key() {
        let k = "af6c0dc2ccf97d2f691561620496cd1c";
        assert_eq!(pqc_half(format!("ETSSSH/{k}:laptop,git@example.com").as_bytes()).as_deref(), Some(k));
        assert_eq!(pqc_half(format!("ETSSSH/{}:x", k.to_uppercase()).as_bytes()).as_deref(), Some(k));
        for bad in ["ETSSSH:laptop".to_owned(), format!("ETSSSH/{k}laptop"), "ETSSSH/xyz:a".into(), format!("ETSSSHsub:{k}")] {
            assert_eq!(pqc_half(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn the_hem_only_over_https() {   // DEV-532
        assert_eq!(https_only("https://my.ence.do".into()).unwrap(), "https://my.ence.do");
        assert!(https_only("HTTPS://192.168.7.1".into()).is_ok(), "any case");
        for bad in ["http://my.ence.do", "my.ence.do", "", "https:/x", "ftp://x"] {
            assert!(https_only(bad.into()).is_err(), "{bad}");
        }
    }
}
