//! `hem-ssh-agent new`: an SSH key made inside the HEM from the command line,
//! the same key the window makes (`gui/descr.go`, `gui/keys.go` create) - the
//! descriptions are what both find it by.

use std::io::{BufRead, IsTerminal, Write};

use clap::ValueEnum;
use hem_sdk::{CreateOptions, Hem, HemError, UpdateOptions};

use crate::{load_composite, load_key, AgentKey};

/// A key label is 1..64 printable ASCII characters (keymgmt/create, HEM API
/// reference 1.3.x).
const MAX_LABEL: usize = 64;
/// keymgmt/create takes a description of at most 128 bytes.
const MAX_DESCR: usize = 128;

/// The key types, by OpenSSH's names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum KeyType {
    #[value(name = "ssh-ed25519", alias = "ed25519")]
    Ed25519,
    /// Post-quantum, OpenSSH 10.6 or later.
    #[value(name = "ssh-mldsa44-ed25519")]
    MlDsa44Ed25519,
    /// Post-quantum, OpenSSH 10.7 or later.
    #[value(name = "ssh-mldsa87-p384")]
    MlDsa87P384,
}

/// The HEM keys a post-quantum pair is made of.
struct Pair {
    dsa: &'static str,
    half: &'static str,
    /// keymgmt/create `mode`: NIST curves need one.
    half_mode: Option<&'static str>,
    half_name: &'static str,
}

impl KeyType {
    fn pair(self) -> Option<Pair> {
        match self {
            KeyType::Ed25519 => None,
            KeyType::MlDsa44Ed25519 => Some(Pair { dsa: "MLDSA44", half: "ED25519", half_mode: None, half_name: "Ed25519" }),
            KeyType::MlDsa87P384 => Some(Pair { dsa: "MLDSA87", half: "SECP384R1", half_mode: Some("ExDSA"), half_name: "P-384" }),
        }
    }

    /// The token scopes `create` needs; `keymgmt:upd` is for the half's link back.
    pub fn scopes(self) -> Vec<String> {
        let mut s = vec!["keymgmt:gen".to_owned()];
        if self.pair().is_some() {
            s.push("keymgmt:upd".to_owned());
        }
        s
    }
}

/// What to make, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewKey {
    pub label: String,
    pub key_type: KeyType,
    pub address: Option<String>,
}

impl NewKey {
    pub fn new(label: &str, key_type: KeyType, address: Option<&str>) -> Result<Self, String> {
        let label = label.trim();
        check_label(label)?;
        let address = address.map(str::trim).filter(|a| !a.is_empty());
        if let Some(a) = address {
            check_address(a)?;
        }
        let k = NewKey { label: label.to_owned(), key_type, address: address.map(str::to_owned) };
        let len = k.descr(&"0".repeat(32)).len();
        if len > MAX_DESCR {
            return Err(format!("the label and the address together: {} characters too long", len - MAX_DESCR));
        }
        Ok(k)
    }

    /// `ETSSSH:<label>[,<address>]`, of a pair's ML-DSA key
    /// `ETSSSH/<kid of its half>:<label>[,<address>]`.
    fn descr(&self, half: &str) -> Vec<u8> {
        let mut s = match self.key_type.pair() {
            None => format!("ETSSSH:{}", self.label),
            Some(_) => format!("ETSSSH/{half}:{}", self.label),
        };
        if let Some(a) = &self.address {
            s.push(',');
            s.push_str(a);
        }
        s.into_bytes()
    }

    /// The label of the pair's other half, as Encedo Manager lists it.
    fn half_label(&self, half_name: &str) -> String {
        let l = format!("{} ({half_name} half)", self.label);
        if l.len() > MAX_LABEL { self.label.clone() } else { l }
    }

    /// Makes the key and reads its public half (`keymgmt:gen` reads it too).
    /// A pair: the half first (not listed as a key of its own), then the
    /// ML-DSA key naming it, then the half's link back. Without the link back
    /// the pair still works, so that failure is only a warning.
    pub async fn create(&self, hem: &Hem, token: &str) -> hem_sdk::Result<AgentKey> {
        let Some(p) = self.key_type.pair() else {
            let opts = CreateOptions { descr: Some(self.descr("")), ..Default::default() };
            let kid = hem.create_key_pair(token, &self.label, "ED25519", opts).await?.kid.to_lowercase();
            return load_key(hem, token, &kid).await.map_err(|e| made(&kid, e));
        };
        let opts = CreateOptions { descr: Some(b"ETSSSHsub:".to_vec()), mode: p.half_mode.map(str::to_owned), ..Default::default() };
        let half = hem.create_key_pair(token, &self.half_label(p.half_name), p.half, opts).await?.kid.to_lowercase();
        let opts = CreateOptions { descr: Some(self.descr(&half)), ..Default::default() };
        let kid = match hem.create_key_pair(token, &self.label, p.dsa, opts).await {
            Ok(k) => k.kid.to_lowercase(),
            Err(e) => return Err(HemError::new(e.code.clone(), format!("the {} key (its {} half {half} is made): {e}", p.dsa, p.half_name))),
        };
        let back = UpdateOptions { descr: Some(format!("ETSSSHsub:{kid}").into_bytes()), ..Default::default() };
        if let Err(e) = hem.update_key(token, &half, back).await {
            log::warn!("the key works, but its second half {half} was not linked back: {e}");
        }
        load_composite(hem, token, &kid, &half).await.map_err(|e| made(&kid, e))
    }
}

/// An error after the key was made: say so, or it would be made twice.
fn made(kid: &str, e: HemError) -> HemError {
    HemError::new(e.code.clone(), format!("the key is made ({kid}), but its public key was not read: {e}"))
}

fn check_label(l: &str) -> Result<(), String> {
    if l.is_empty() || l.len() > MAX_LABEL || l.contains(',') || !l.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(format!("the label: up to {MAX_LABEL} characters, plain letters, digits and punctuation (no accents, no comma)"));
    }
    Ok(())
}

/// `[login@]host[:port]`, host a name, an IPv4 address or an IPv6 one in
/// brackets (`gui/descr.go` validAddr).
fn check_address(a: &str) -> Result<(), String> {
    let bad = || "the address is [login@]host[:port], e.g. git@example.com or me@10.0.0.5:2222".to_owned();
    let word = |s: &str, extra: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
    let rest = match a.split_once('@') {
        Some((login, rest)) if word(login, "._-") => rest,
        Some(_) => return Err(bad()),
        None => a,
    };
    let (host_ok, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (host, tail) = v6.split_once(']').ok_or_else(bad)?;
        let port = if tail.is_empty() { None } else { Some(tail.strip_prefix(':').ok_or_else(bad)?) };
        (!host.is_empty() && host.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.'), port)
    } else {
        match rest.split_once(':') {
            Some((h, p)) => (word(h, ".-"), Some(p)),
            None => (word(rest, ".-"), None),
        }
    };
    if !host_ok {
        return Err(bad());
    }
    match port {
        None => Ok(()),
        Some(p) if (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()) => match p.parse::<u32>() {
            Ok(1..=65535) => Ok(()),
            _ => Err("the port is 1..65535".into()),
        },
        Some(_) => Err(bad()),
    }
}

/// Whether there is a person to ask.
pub fn can_ask() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// One question on the terminal (stderr: stdout carries the public key).
pub fn ask(question: &str) -> std::io::Result<String> {
    eprint!("{question}");
    std::io::stderr().flush()?;
    read_answer(&mut std::io::stdin().lock())
}

fn read_answer(r: &mut impl BufRead) -> std::io::Result<String> {
    let mut s = String::new();
    if r.read_line(&mut s)? == 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no answer"));
    }
    Ok(s.trim().to_owned())
}

/// The key's details: what the arguments left out is asked for, again until
/// it fits. With a label given nothing is asked, so a script is never stopped
/// by a question; without one and without a terminal it is an error.
pub fn details(label: Option<String>, key_type: Option<KeyType>, address: Option<String>) -> Result<NewKey, String> {
    if let Some(l) = label {
        return NewKey::new(&l, key_type.unwrap_or(KeyType::Ed25519), address.as_deref());
    }
    if !can_ask() {
        return Err("--label is needed (no terminal to ask on)".into());
    }
    let io = |e: std::io::Error| e.to_string();
    let label = loop {
        let l = ask("Label: ").map_err(io)?;
        match check_label(&l) {
            Ok(()) => break l,
            Err(e) => eprintln!("{e}"),
        }
    };
    let key_type = match key_type {
        Some(t) => t,
        None => loop {
            eprintln!("Type:\n  1  ssh-ed25519\n  2  ssh-mldsa44-ed25519  (post-quantum, OpenSSH 10.6 or later)\n  3  ssh-mldsa87-p384     (post-quantum, OpenSSH 10.7 or later)");
            let a = ask("Choose [1]: ").map_err(io)?;
            match a.as_str() {
                "" | "1" => break KeyType::Ed25519,
                "2" => break KeyType::MlDsa44Ed25519,
                "3" => break KeyType::MlDsa87P384,
                other => match KeyType::from_str(other, true) {
                    Ok(t) => break t,
                    Err(_) => eprintln!("1, 2 or 3"),
                },
            }
        },
    };
    if let Some(a) = address {
        return NewKey::new(&label, key_type, Some(&a));
    }
    loop {
        let a = ask("Address, login@host:port (optional; anyone who reaches the HEM can read it): ").map_err(io)?;
        match NewKey::new(&label, key_type, Some(&a)) {
            Ok(k) => return Ok(k),
            Err(e) => eprintln!("{e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptions_as_the_window_writes_them() {
        let k = NewKey::new("laptop", KeyType::Ed25519, None).unwrap();
        assert_eq!(k.descr(""), b"ETSSSH:laptop");
        let k = NewKey::new(" laptop ", KeyType::Ed25519, Some("git@example.com:22")).unwrap();
        assert_eq!(k.descr(""), b"ETSSSH:laptop,git@example.com:22");
        let half = "af6c0dc2ccf97d2f691561620496cd1c";
        let k = NewKey::new("laptop", KeyType::MlDsa44Ed25519, Some("")).unwrap();
        assert_eq!(k.descr(half), format!("ETSSSH/{half}:laptop").into_bytes());
        assert_eq!(k.half_label("Ed25519"), "laptop (Ed25519 half)");
        assert_eq!(NewKey { label: "x".repeat(60), ..k }.half_label("P-384"), "x".repeat(60));
    }

    #[test]
    fn what_does_not_fit_is_refused() {
        for bad in ["", "a,b", "żółw", "a\tb", &"x".repeat(65)] {
            assert!(NewKey::new(bad, KeyType::Ed25519, None).is_err(), "{bad:?}");
        }
        for ok in ["example.com", "me@10.0.0.5:2222", "me@[::1]:22", "[fe80::1]", "a.b-c_d@host"] {
            assert!(check_address(ok).is_ok(), "{ok}");
        }
        for bad in ["@host", "me@", "host:", "host:0", "host:65536", "host:123456", "a b", "me@[::1", "me@[]:22", "[::1]x", "a@b@c", "host/x", "h:+22"] {
            assert!(check_address(bad).is_err(), "{bad}");
        }
        // 64 + 62 + the prefix is more than 128 bytes; a pair's is 33 longer.
        let long = "h".repeat(40);
        assert!(NewKey::new(&"x".repeat(64), KeyType::Ed25519, Some(&long)).is_ok());
        assert!(NewKey::new(&"x".repeat(64), KeyType::MlDsa87P384, Some(&long)).is_err());
    }

    #[test]
    fn scopes_and_answers() {
        assert_eq!(KeyType::Ed25519.scopes(), ["keymgmt:gen"]);
        assert_eq!(KeyType::MlDsa87P384.scopes(), ["keymgmt:gen", "keymgmt:upd"]);
        assert_eq!(read_answer(&mut &b" me \r\n"[..]).unwrap(), "me");
        assert!(read_answer(&mut &b""[..]).is_err(), "the end of the input is not an empty answer");
    }
}
