//! The control channel end to end, offline: the real transport (named pipe /
//! unix socket), a client as the GUI is, no HEM (every case here is refused
//! or answered before the agent would call it).

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hem_sdk::{Hem, HemOptions};
use hem_ssh_agent::control::{read_msg, write_msg, Build, Msg, Reply, Status, MAX_MESSAGE};
use hem_ssh_agent::{listen, AgentKey, Auth, HemAgent, Reloader, Served};
use ssh_key::public::{Ed25519PublicKey, KeyData};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

const KID: &str = "00112233445566778899aabbccddeeff";

fn agent() -> HemAgent {
    // Nothing listens here: a case that reached the HEM would fail to connect.
    let hem = Arc::new(Hem::new("https://127.0.0.1:9", HemOptions::default()).unwrap());
    let key = AgentKey {
        kid: KID.into(),
        kid2: None,
        public: KeyData::Ed25519(Ed25519PublicKey([7; 32])),
        comment: "control test".into(),
    };
    HemAgent::new(hem, vec![key], Auth::Password { ttl: 60 })
}

fn address(case: &str) -> String {
    let tag = format!("hem-ssh-agent-control-test-{case}-{}", std::process::id());
    #[cfg(windows)]
    return format!(r"\\.\pipe\{tag}");
    #[cfg(unix)]
    return std::env::temp_dir().join(format!("{tag}.sock")).to_string_lossy().into_owned();
}

#[cfg(windows)]
async fn connect(address: &str) -> impl AsyncRead + AsyncWrite + Unpin {
    tokio::net::windows::named_pipe::ClientOptions::new().open(address).unwrap()
}

#[cfg(unix)]
async fn connect(address: &str) -> impl AsyncRead + AsyncWrite + Unpin {
    tokio::net::UnixStream::connect(address).await.unwrap()
}

/// A token-shaped string (the agent reads `exp` and `scope` before anything else).
fn jwt(payload: &str) -> String {
    format!("{}.{}.{}", URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#), URL_SAFE_NO_PAD.encode(payload), "sig")
}

async fn ask<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, req: &str) -> Reply {
    let b = req.as_bytes();
    s.write_all(&(b.len() as u32).to_be_bytes()).await.unwrap();
    s.write_all(b).await.unwrap();
    match next(s).await {
        Msg::Reply { reply } => reply,
        m => panic!("expected a reply, got {m:?}"),
    }
}

async fn next<S: AsyncRead + Unpin>(s: &mut S) -> Msg {
    let b = read_msg(s).await.unwrap().expect("a message");
    serde_json::from_slice(&b).unwrap()
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

#[tokio::test]
async fn control_channel() {
    let address = address("main");
    let listener = listen::bind(&address).await.unwrap();
    tokio::spawn(hem_ssh_agent::control::serve(listener, agent()));
    let mut c = connect(&address).await;
    let build = serde_json::to_string(&Build::current()).unwrap();

    // whoami: the build and the caller, as the platform reports it.
    let r = ask(&mut c, r#"{"op":"whoami"}"#).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.build, Some(Build::current()));
    assert!(r.who.as_deref().unwrap().contains("pid"), "{r:?}");

    // watch: a reply, then the snapshot - locked, nothing pending.
    let r = ask(&mut c, r#"{"op":"watch"}"#).await;
    assert!(r.ok, "{r:?}");
    let Msg::Event { event } = next(&mut c).await else { panic!("expected the snapshot") };
    let Status { state, auth, keys, expires_at, pending, .. } = event;
    assert_eq!((state.as_str(), auth.as_str()), ("locked", "password"));
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].kid, KID);
    assert_eq!((expires_at, pending), (None, None));

    // Refused before the HEM is asked.
    let scope = format!("keymgmt:use:{KID}");
    let good = jwt(&format!(r#"{{"exp":{},"scope":["{scope}"]}}"#, now() + 600));
    let cases = [
        (r#"{"op":"token","token":"t","password":"p"}"#.to_owned(), "bad_request"), // only a token crosses
        (r#"{"op":"start"}"#.to_owned(), "bad_request"),
        (r#"not json"#.to_owned(), "bad_request"),
        (format!(r#"{{"op":"token","token":"{good}"}}"#), "bad_request"), // no build
        (format!(r#"{{"op":"token","token":"{good}","build":{{"release":"0.0.0+other"}}}}"#), "build"),
        (format!(r#"{{"op":"token","token":"x.y","build":{build}}}"#), "invalid_arg"),
        (
            format!(
                r#"{{"op":"token","token":"{}","build":{build}}}"#,
                jwt(&format!(r#"{{"exp":{},"scope":["{scope}"]}}"#, now() - 1))
            ),
            "invalid_arg",
        ), // expired
        (
            format!(
                r#"{{"op":"token","token":"{}","build":{build}}}"#,
                jwt(&format!(r#"{{"exp":{},"scope":"keymgmt:list"}}"#, now() + 600))
            ),
            "invalid_arg",
        ), // not the key's scope
    ];
    for (req, kind) in &cases {
        let r = ask(&mut c, req).await;
        assert!(!r.ok, "{req}: {r:?}");
        assert_eq!(r.kind.as_deref(), Some(*kind), "{req}: {r:?}");
    }
    // The build refusal names the agent's build.
    let r = ask(&mut c, &cases[4].0).await;
    assert_eq!(r.build, Some(Build::current()));

    // A well-formed token goes to the HEM (unreachable here) to check the keys: refused, still locked.
    let r = ask(&mut c, &format!(r#"{{"op":"token","token":"{good}","build":{build}}}"#)).await;
    assert!(!r.ok, "{r:?}");
    let r = ask(&mut c, r#"{"op":"lock"}"#).await;
    assert!(r.ok, "{r:?}");

    // `hem-ssh-agent lock` asks the same way.
    assert!(hem_ssh_agent::control::ask(&address, hem_ssh_agent::control::Op::Lock).await.unwrap().ok);
    assert!(hem_ssh_agent::control::ask(&format!("{address}-none"), hem_ssh_agent::control::Op::Lock).await.is_err());

    // A frame over the limit ends the connection.
    c.write_all(&((MAX_MESSAGE as u32) + 1).to_be_bytes()).await.unwrap();
    assert!(matches!(read_msg(&mut c).await, Ok(None) | Err(_)));

    // A new connection still works: one window's mistake is not the agent's.
    let mut c = connect(&address).await;
    write_msg(&mut c, &serde_json::json!({"op": "whoami"})).await.unwrap();
    assert!(matches!(next(&mut c).await, Msg::Reply { reply: Reply { ok: true, .. } }));
}

/// No HEM chosen yet: `unconfigured`, nothing to sign with; `reload` serves
/// the new choice (here: one key) and the state follows. Offline: nothing
/// here reaches a HEM.
#[tokio::test]
async fn reload_serves_the_new_choice() {
    let chosen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reloader: Reloader = {
        let chosen = chosen.clone();
        Arc::new(move || {
            if !chosen.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("chosen.toml: not there yet".into());
            }
            let hem = Arc::new(Hem::new("https://127.0.0.1:9", HemOptions::default()).unwrap());
            let key = AgentKey {
                kid: KID.into(),
                kid2: None,
                public: KeyData::Ed25519(Ed25519PublicKey([7; 32])),
                comment: "chosen".into(),
            };
            // The window's Settings chose the phone, the password as the fallback.
            let auth = Auth::Remote { uv: None, timeout: std::time::Duration::from_secs(1), password: Some(120), ttl: None };
            Ok(Served::new(Some(hem), vec![key], "https://127.0.0.1:9")
                .fixed(false, false, Some("chosen.toml".into()))
                .with_auth(auth, false, false))
        })
    };
    let first = Served::new(None, Vec::new(), "").fixed(false, false, Some("chosen.toml".into()));
    let agent = HemAgent::serving(first, Auth::Password { ttl: 60 }).with_reloader(reloader);
    let address = address("reload");
    let listener = listen::bind(&address).await.unwrap();
    tokio::spawn(hem_ssh_agent::control::serve(listener, agent));
    let mut c = connect(&address).await;
    let build = serde_json::to_string(&Build::current()).unwrap();

    let r = ask(&mut c, r#"{"op":"watch"}"#).await;
    assert!(r.ok, "{r:?}");
    let Msg::Event { event } = next(&mut c).await else { panic!("expected the snapshot") };
    assert_eq!(event.state, "unconfigured");
    assert_eq!((event.keys.len(), event.url.as_str(), event.chosen.as_deref()), (0, "", Some("chosen.toml")));
    assert!(!event.url_fixed && !event.keys_fixed);

    // Unconfigured: a token has no keys to be for; the phone is not this mode.
    let mut d = connect(&address).await;
    let tok = jwt(&format!(r#"{{"exp":{},"scope":["keymgmt:use:{KID}"]}}"#, now() + 600));
    let r = ask(&mut d, &format!(r#"{{"op":"token","token":"{tok}","build":{build}}}"#)).await;
    assert_eq!(r.kind.as_deref(), Some("not_configured"), "{r:?}");
    let r = ask(&mut d, r#"{"op":"unlock_phone"}"#).await;
    assert_eq!(r.kind.as_deref(), Some("invalid_arg"), "{r:?}");

    // A choice that cannot be read is refused; the agent stays as it was.
    let r = ask(&mut d, r#"{"op":"reload"}"#).await;
    assert!(!r.ok, "{r:?}");

    chosen.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = ask(&mut d, r#"{"op":"reload"}"#).await;
    assert!(r.ok, "{r:?}");
    let event = loop {
        let Msg::Event { event } = next(&mut c).await else { panic!("expected a snapshot") };
        if event.state != "unconfigured" {
            break event;
        }
    };
    // reload brings the approval and the lifetime too (started: password, 60 s).
    assert_eq!((event.state.as_str(), event.keys.len(), event.url.as_str()), ("ready", 1, "https://127.0.0.1:9"));
    assert_eq!((event.auth.as_str(), event.ttl), ("remote+password", Some(120)));
    assert!(!event.auth_fixed && !event.ttl_fixed);
    assert_eq!(event.keys[0].comment, "chosen");
}
