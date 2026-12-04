use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::process::exit;
use std::time::Duration;
use std::{fs, io};

use dav_server::DavMethodSet;
use serde::de::value::SeqAccessDeserializer;
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::listen::ListenAddr;
use crate::proxy::TrustedProxy;
use crate::router::Router;

#[derive(Deserialize, Debug)]
pub struct Config {
    pub server:   Server,
    #[serde(default)]
    pub accounts: Accounts,
    #[serde(default)]
    #[cfg_attr(not(feature = "pam"), allow(dead_code))]
    pub pam:      Pam,
    #[serde(default)]
    pub htpasswd: HashMap<String, HtPasswd>,
    #[serde(default)]
    pub unix:     Unix,
    #[serde(default)]
    pub location: Vec<Location>,
    #[serde(skip)]
    pub router:   Router<usize>,
}

impl Config {
    /// The auth type of `location`. Falls back to the global `[accounts]` setting.
    pub fn auth_type<'a>(&'a self, location: &'a Location) -> Option<&'a AuthType> {
        location
            .accounts
            .auth_type
            .as_ref()
            .or(self.accounts.auth_type.as_ref())
    }

    /// Does any location authenticate with PAM?
    #[cfg(feature = "pam")]
    pub fn uses_pam(&self) -> bool {
        self.location
            .iter()
            .any(|location| matches!(self.auth_type(location), Some(AuthType::Pam)))
    }

    /// Does any location switch to the uid/gid of the user?
    pub fn uses_setuid(&self) -> bool {
        self.location.iter().any(|location| location.setuid)
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct Server {
    #[serde(deserialize_with = "deserialize_listen", default)]
    pub listen:             Vec<ListenAddr>,
    #[serde(deserialize_with = "deserialize_listen", default)]
    pub tls_listen:         Vec<ListenAddr>,
    #[serde(default)]
    pub tls_key:            Option<String>,
    #[serde(default)]
    pub tls_cert:           Option<String>,
    //#[serde(deserialize_with = "deserialize_user", default)]
    pub uid:                Option<u32>,
    //#[serde(deserialize_with = "deserialize_group", default)]
    pub gid:                Option<u32>,
    #[serde(default)]
    pub identification:     Option<String>,
    #[serde(default)]
    pub cors:               bool,
    #[serde(default)]
    pub congestion_control: Option<String>,
    /// How long to wait for open connections at shutdown.
    #[serde(deserialize_with = "deserialize_secs", default = "default_shutdown_timeout")]
    pub shutdown_timeout:   Duration,
    /// Proxies whose `X-Forwarded-For` header the server trusts. Empty by
    /// default: the server ignores the header.
    #[serde(default)]
    #[cfg_attr(not(feature = "pam"), allow(dead_code))]
    pub trusted_proxies:    Vec<TrustedProxy>,
}

fn default_shutdown_timeout() -> Duration {
    Duration::from_secs(30)
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Accounts {
    #[serde(rename = "auth-type", deserialize_with = "deserialize_authtype", default)]
    pub auth_type: Option<AuthType>,
    #[serde(rename = "acct-type", default)]
    pub acct_type: Option<AcctType>,
    #[serde(default)]
    pub realm:     Option<String>,
}

// The [pam] section is accepted even if PAM support is not compiled in.
#[cfg_attr(not(feature = "pam"), allow(dead_code))]
#[derive(Deserialize, Debug, Clone, Default)]
pub struct Pam {
    pub service:       String,
    #[serde(rename = "cache-timeout")]
    pub cache_timeout: Option<usize>,
    /// Number of PAM worker processes.
    #[serde(alias = "workers")]
    pub threads:       Option<usize>,
}

#[cfg(feature = "pam")]
impl Pam {
    /// Number of PAM worker processes, with the default applied.
    pub fn workers(&self) -> usize {
        self.threads.unwrap_or(8)
    }
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct HtPasswd {
    pub htpasswd: String,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Unix {
    #[serde(rename = "cache-timeout")]
    pub cache_timeout: Option<usize>,
    #[serde(rename = "min-uid", default)]
    pub min_uid:       Option<u32>,
    #[serde(rename = "supplementary-groups", default)]
    pub aux_groups:    bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Location {
    #[serde(default)]
    pub route:            Vec<String>,
    #[serde(deserialize_with = "deserialize_methodset", default)]
    pub methods:          Option<DavMethodSet>,
    #[serde(default)]
    pub auth:             Option<Auth>,
    #[serde(default, flatten)]
    pub accounts:         Accounts,
    pub handler:          Handler,
    #[serde(default)]
    pub setuid:           bool,
    pub directory:        String,
    #[serde(default, alias = "hide-symlinks")]
    pub hide_symlinks:    Option<bool>,
    #[serde(default)]
    pub indexfile:        Option<String>,
    #[serde(default)]
    pub autoindex:        bool,
    #[serde(rename = "case-insensitive", default)]
    pub case_insensitive: Option<CaseInsensitive>,
    #[serde(default)]
    pub on_notfound:      Option<OnNotfound>,
}

#[derive(Deserialize, Debug, Clone, Copy)]
pub enum Handler {
    #[serde(rename = "virtroot")]
    Virtroot,
    #[serde(rename = "filesystem")]
    Filesystem,
}

#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Auth {
    False,
    True,
    Opportunistic,
    Write,
}

#[derive(Debug, Clone)]
pub enum AuthType {
    #[cfg(feature = "pam")]
    Pam,
    HtPasswd(String),
}

#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum AcctType {
    Unix,
}

#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum CaseInsensitive {
    True,
    Ms,
    False,
}

#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum OnNotfound {
    Continue,
    Return,
}

// keep this here for now, we might implement a enum{(u32, String} later for
// usernames and groupnames.
#[allow(unused)]
pub fn deserialize_user<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where D: Deserializer<'de> {
    let s = String::deserialize(deserializer)?;
    s.parse::<u32>().map(Some).map_err(serde::de::Error::custom)
}

#[allow(unused)]
pub fn deserialize_group<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where D: Deserializer<'de> {
    let s = String::deserialize(deserializer)?;
    s.parse::<u32>().map(Some).map_err(serde::de::Error::custom)
}

// One address (`listen = "..."`) or a list of addresses.
//
// Not `#[serde(untagged)]`: that replaces the parse error of an address
// with "data did not match any variant".
pub fn deserialize_listen<'de, D>(deserializer: D) -> Result<Vec<ListenAddr>, D::Error>
where D: Deserializer<'de> {
    struct AddrVisitor;

    impl<'de> Visitor<'de> for AddrVisitor {
        type Value = Vec<ListenAddr>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an address or a list of addresses")
        }

        fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
            s.parse().map(|addr| vec![addr]).map_err(E::custom)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
            Vec::deserialize(SeqAccessDeserializer::new(seq))
        }
    }

    deserializer.deserialize_any(AddrVisitor)
}

// A number of seconds.
fn deserialize_secs<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where D: Deserializer<'de> {
    u64::deserialize(deserializer).map(Duration::from_secs)
}

pub fn deserialize_methodset<'de, D>(deserializer: D) -> Result<Option<DavMethodSet>, D::Error>
where D: Deserializer<'de> {
    let m = Vec::<String>::deserialize(deserializer)?;
    DavMethodSet::from_vec(m)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

pub fn deserialize_authtype<'de, D>(deserializer: D) -> Result<Option<AuthType>, D::Error>
where D: Deserializer<'de> {
    let s = String::deserialize(deserializer)?;
    if let Some(name) = s.strip_prefix("htpasswd.") {
        return Ok(Some(AuthType::HtPasswd(name.to_string())));
    }
    #[cfg(feature = "pam")]
    if &s == "pam" {
        return Ok(Some(AuthType::Pam));
    }
    if s.is_empty() {
        return Ok(None);
    }
    Err(serde::de::Error::custom("unknown auth-type"))
}

// Read the TOML config into a config::Config struct.
pub fn read(toml_file: impl AsRef<Path>) -> io::Result<Config> {
    let buffer = fs::read_to_string(&toml_file)?;

    // initial parse.
    let config: Config = match toml::from_str(&buffer) {
        Ok(v) => Ok(v),
        Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
    }?;

    Ok(config)
}

pub fn build_routes(cfg: &str, config: &mut Config) -> io::Result<()> {
    let mut builder = Router::builder();
    for (idx, location) in config.location.iter().enumerate() {
        for r in &location.route {
            if let Err(e) = builder.add(r, location.methods, idx) {
                let msg = format!("{}: [[location]][{}]: route {}: {}", cfg, idx, r, e);
                return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
            }
        }
    }
    config.router = builder.build();
    Ok(())
}

pub fn check(cfg: &str, config: &Config) {
    #[cfg(feature = "pam")]
    if config.uses_pam() && config.pam.service.is_empty() {
        eprintln!("{}: missing section [pam]", cfg);
        exit(1);
    }
    #[cfg(feature = "pam")]
    if !(1..=crate::pam::MAX_WORKERS).contains(&config.pam.workers()) {
        eprintln!("{}: [pam] threads: must be 1 to {}", cfg, crate::pam::MAX_WORKERS);
        exit(1);
    }

    if config.server.listen.is_empty() && config.server.tls_listen.is_empty() {
        eprintln!(
            "{}: [server]: at least one of listen or tls_listen must be set",
            cfg
        );
        exit(1);
    }
    if !config.server.tls_listen.is_empty() {
        if config.server.tls_cert.is_none() {
            eprintln!("{}: [server]: tls_cert not set", cfg);
            exit(1);
        }
        if config.server.tls_key.is_none() {
            eprintln!("{}: [server]: tls_key not set", cfg);
            exit(1);
        }
    }

    for (idx, location) in config.location.iter().enumerate() {
        if location.setuid {
            if !crate::suid::has_thread_switch_ugid() {
                eprintln!(
                    "{}: [[location]][{}]: setuid: uid switching not supported on this OS",
                    cfg, idx
                );
                exit(1);
            }
            if config.server.uid.is_none() || config.server.gid.is_none() {
                eprintln!("{}: [server]: missing uid and/or gid", cfg);
                exit(1);
            }
            if config.accounts.acct_type.is_none() && location.accounts.acct_type.is_none() {
                eprintln!("{}: [[location]][{}]: setuid: no acct-type set", cfg, idx);
                exit(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listen::{UnixAddr, UnixMode};

    fn listen(toml: &str) -> Result<Vec<ListenAddr>, String> {
        toml::from_str::<Server>(toml)
            .map(|srv| srv.listen)
            .map_err(|e| e.to_string())
    }

    #[test]
    fn listen_single_address() {
        assert_eq!(
            listen(r#"listen = "0.0.0.0:4918""#),
            Ok(vec![ListenAddr::Tcp(([0, 0, 0, 0], 4918).into())])
        );
        let unix = ListenAddr::Unix(UnixAddr::Path {
            path: "/run/webdavd.sock".into(),
            mode: UnixMode::try_from(0o222).unwrap(),
        });
        assert_eq!(
            listen(r#"listen = "unix//run/webdavd.sock|0222""#),
            Ok(vec![unix])
        );
    }

    #[test]
    fn listen_mixed_list() {
        let addrs =
            listen(r#"listen = [ "0.0.0.0:4918", "[::]:4918", "unix//run/webdavd.sock", "unix/@webdavd" ]"#)
                .unwrap()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
        assert_eq!(
            addrs,
            [
                "0.0.0.0:4918",
                "[::]:4918",
                "unix//run/webdavd.sock",
                "unix/@webdavd"
            ]
        );
        assert_eq!(listen("listen = []"), Ok(vec![]));
        assert_eq!(listen(""), Ok(vec![]));
    }

    #[test]
    fn listen_reports_bad_address() {
        let err = listen(r#"listen = [ "0.0.0.0:4918", "unix//run/webdavd.sock|0422" ]"#).unwrap_err();
        assert!(err.contains("owner must have write permission"), "{}", err);
        assert!(listen("listen = 4918").is_err());
        assert!(listen(r#"listen = "unix/""#).is_err());
    }

    #[test]
    fn shutdown_timeout_default_and_custom() {
        let timeout = |toml: &str| toml::from_str::<Server>(toml).map(|srv| srv.shutdown_timeout);
        assert_eq!(timeout("").unwrap(), Duration::from_secs(30));
        assert_eq!(timeout("shutdown_timeout = 5").unwrap(), Duration::from_secs(5));
        assert_eq!(timeout("shutdown_timeout = 0").unwrap(), Duration::ZERO);
        assert!(timeout("shutdown_timeout = -1").is_err());
    }

    fn trusted_proxies(toml: &str) -> Result<Vec<String>, String> {
        toml::from_str::<Server>(toml)
            .map(|server| server.trusted_proxies.iter().map(ToString::to_string).collect())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn trusted_proxies_default_empty() {
        assert_eq!(trusted_proxies(""), Ok(vec![]));
        assert_eq!(trusted_proxies("trusted_proxies = []"), Ok(vec![]));
    }

    #[test]
    fn trusted_proxies_list() {
        assert_eq!(
            trusted_proxies(r#"trusted_proxies = [ "127.0.0.1", "::1", "10.0.0.0/8", "fc00::/7", "unix" ]"#),
            Ok(["127.0.0.1", "::1", "10.0.0.0/8", "fc00::/7", "unix"]
                .map(String::from)
                .to_vec())
        );
    }

    #[test]
    fn trusted_proxies_reports_bad_entry() {
        let err = trusted_proxies(r#"trusted_proxies = [ "127.0.0.1", "10.0.0.0/33" ]"#).unwrap_err();
        assert!(err.contains("10.0.0.0/33"), "{}", err);
        assert!(err.contains("must not be more than 32"), "{}", err);
        assert!(trusted_proxies(r#"trusted_proxies = [ "localhost" ]"#).is_err());
        assert!(trusted_proxies(r#"trusted_proxies = "127.0.0.1""#).is_err());
    }
}
