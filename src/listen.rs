//! Listen addresses and listeners for TCP and Unix domain sockets.
//!
//! The address syntax follows the `bind` directive of Caddy:
//!
//! - `0.0.0.0:4918`, `[::]:4918`: TCP.
//! - `unix//run/webdavd.sock`: Unix socket at `/run/webdavd.sock`.
//! - `unix/./webdavd.sock`: Unix socket at a relative path.
//! - `unix/@webdavd`: Linux abstract Unix socket `webdavd`.
//! - `unix//run/webdavd.sock|0222`: Unix socket with file mode `0222`.

use std::fmt::{self, Write as _};
use std::fs;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{lchown, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Deserializer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

/// Prefix of a Unix socket address. The `/` separates the network from
/// the address, and is not part of the path.
const UNIX_PREFIX: &str = "unix/";

/// Maximum number of pending connections of a listener.
const BACKLOG: i32 = 128;

/// An address to listen on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenAddr {
    Tcp(SocketAddr),
    Unix(UnixAddr),
}

/// A Unix socket address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnixAddr {
    /// A socket file in the filesystem.
    Path { path: PathBuf, mode: UnixMode },
    /// A Linux abstract socket name, without the leading `@`. An abstract
    /// socket has no file, and thus no mode.
    Abstract(String),
}

/// Permission bits of a Unix socket file: not more than `0777`, and with
/// the owner write bit (`0200`).
///
/// Caddy requires the owner write bit. The server itself does not need it,
/// because `accept()` does not check the permissions of the socket file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnixMode(u32);

impl UnixMode {
    const MAX: u32 = 0o777;
    const OWNER_WRITE: u32 = 0o200;

    pub fn bits(self) -> u32 {
        self.0
    }
}

impl Default for UnixMode {
    /// `0200`, as in Caddy.
    fn default() -> Self {
        UnixMode(Self::OWNER_WRITE)
    }
}

impl TryFrom<u32> for UnixMode {
    type Error = &'static str;

    fn try_from(bits: u32) -> Result<Self, Self::Error> {
        if bits > Self::MAX {
            Err("must not be more than 0777")
        } else if bits & Self::OWNER_WRITE == 0 {
            Err("owner must have write permission (0200)")
        } else {
            Ok(UnixMode(bits))
        }
    }
}

impl FromStr for UnixMode {
    type Err = String;

    /// Parses octal digits, for example `0222` or `660`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = |reason: &str| format!("permission bits {:?}: {}", s, reason);
        // `from_str_radix` also accepts a sign.
        if s.is_empty() || !s.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return Err(invalid("must be octal digits"));
        }
        // Digits that overflow are also more than 0777.
        let bits = u32::from_str_radix(s, 8).unwrap_or(u32::MAX);
        UnixMode::try_from(bits).map_err(invalid)
    }
}

impl fmt::Display for UnixMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04o}", self.0)
    }
}

// Octal, as in the config file.
impl fmt::Debug for UnixMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnixMode({})", self)
    }
}

impl FromStr for ListenAddr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.strip_prefix(UNIX_PREFIX) {
            Some(addr) => UnixAddr::from_str(addr).map(ListenAddr::Unix),
            None => {
                SocketAddr::from_str(s)
                    .map(ListenAddr::Tcp)
                    .map_err(|e| e.to_string())
            },
        }
        .map_err(|e| format!("{:?}: {}", s, e))
    }
}

impl FromStr for UnixAddr {
    type Err = String;

    /// Parses the part after `unix/`: `PATH`, `PATH|MODE` or `@NAME`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, mode) = match s.split_once('|') {
            Some((addr, mode)) => (addr, Some(mode)),
            None => (s, None),
        };
        match (addr.strip_prefix('@'), mode) {
            (Some(""), _) => Err("empty abstract socket name".to_owned()),
            (Some(_), Some(_)) => Err("abstract Unix sockets do not support file permissions".to_owned()),
            (Some(name), None) => Ok(UnixAddr::Abstract(name.to_owned())),
            (None, _) if addr.is_empty() => Err("empty socket path".to_owned()),
            (None, mode) => {
                Ok(UnixAddr::Path {
                    path: PathBuf::from(addr),
                    mode: mode.map(str::parse).transpose()?.unwrap_or_default(),
                })
            },
        }
    }
}

impl fmt::Display for ListenAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ListenAddr::Tcp(addr) => addr.fmt(f),
            ListenAddr::Unix(addr) => write!(f, "{}{}", UNIX_PREFIX, addr),
        }
    }
}

/// Formats the part after `unix/`. The default mode is not shown.
impl fmt::Display for UnixAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnixAddr::Path { path, mode } if *mode == UnixMode::default() => path.display().fmt(f),
            UnixAddr::Path { path, mode } => write!(f, "{}|{}", path.display(), mode),
            UnixAddr::Abstract(name) => write!(f, "@{}", name),
        }
    }
}

impl<'de> Deserialize<'de> for ListenAddr {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The URL scheme of a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl ListenAddr {
    /// The URL of a server on this address.
    ///
    /// - TCP: `http://IP:PORT`.
    /// - Unix socket: `http+unix://HOST`. HOST is the path of the socket
    ///   or `@NAME`, percent-encoded. For example, `/run/webdavd.sock`
    ///   gives `http+unix://%2Frun%2Fwebdavd.sock`.
    pub fn url(&self, scheme: Scheme) -> ListenUrl<'_> {
        ListenUrl { scheme, addr: self }
    }
}

/// Displays the URL of a server. See [`ListenAddr::url`].
pub struct ListenUrl<'a> {
    scheme: Scheme,
    addr:   &'a ListenAddr,
}

impl fmt::Display for ListenUrl<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        match self.addr {
            ListenAddr::Tcp(addr) => write!(f, "{}://{}", scheme, addr),
            ListenAddr::Unix(addr) => {
                write!(f, "{}+unix://", scheme)?;
                match addr {
                    UnixAddr::Path { path, .. } => percent_encode(f, path.as_os_str().as_bytes()),
                    UnixAddr::Abstract(name) => percent_encode(f, b"@".iter().chain(name.as_bytes())),
                }
            },
        }
    }
}

/// Writes `bytes` as the host of a URL. Percent-encodes all bytes except
/// the unreserved characters of RFC 3986 (`A-Z a-z 0-9 - . _ ~`).
fn percent_encode<'a>(f: &mut fmt::Formatter<'_>, bytes: impl IntoIterator<Item = &'a u8>) -> fmt::Result {
    bytes.into_iter().try_for_each(|&b| {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            f.write_char(char::from(b))
        } else {
            write!(f, "%{:02X}", b)
        }
    })
}

/// The address of a connected client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAddr {
    Tcp(SocketAddr),
    /// A client on a Unix socket. Such clients are usually unnamed.
    Unix,
}

impl PeerAddr {
    /// The IP address of the client. `None` for a Unix socket.
    // Only PAM authentication uses the client IP address.
    #[cfg_attr(not(feature = "pam"), allow(dead_code))]
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            PeerAddr::Tcp(addr) => Some(addr.ip()),
            PeerAddr::Unix => None,
        }
    }
}

impl fmt::Display for PeerAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerAddr::Tcp(addr) => addr.fmt(f),
            PeerAddr::Unix => f.write_str("unix"),
        }
    }
}

/// Server settings that apply to new listeners.
#[derive(Debug, Clone, Copy, Default)]
pub struct BindOptions<'a> {
    /// Congestion control algorithm of TCP listeners.
    pub congestion_control: Option<&'a str>,
    /// Owner `(uid, gid)` of Unix socket files. `None` keeps the owner
    /// that the process gives to new files.
    pub socket_owner:       Option<(u32, u32)>,
}

/// A bound listener.
pub enum Listener {
    Tcp(TcpListener),
    Unix(UnixSocketListener),
}

/// A listener on a Unix socket. Drop removes the socket file.
pub struct UnixSocketListener {
    listener:     UnixListener,
    /// `None` for an abstract socket, which has no file.
    _socket_file: Option<SocketFile>,
}

impl ListenAddr {
    /// Binds a listener on this address.
    pub fn bind(&self, opts: &BindOptions) -> io::Result<Listener> {
        match self {
            ListenAddr::Tcp(addr) => bind_tcp(*addr, opts.congestion_control).map(Listener::Tcp),
            ListenAddr::Unix(UnixAddr::Path { path, mode }) => {
                bind_unix_path(path, *mode, opts.socket_owner).map(Listener::Unix)
            },
            ListenAddr::Unix(UnixAddr::Abstract(name)) => bind_unix_abstract(name).map(Listener::Unix),
        }
    }
}

// Make a new TcpListener, and if it's a V6 listener, set the
// V6_V6ONLY socket option on it.
fn bind_tcp(addr: SocketAddr, congestion_control: Option<&str>) -> io::Result<TcpListener> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if let Some(cong) = congestion_control {
        crate::tcp_cong::set_congestion_control(&s, cong).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("congestion control {}: {}", cong, e),
            )
        })?;
    }
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    s.set_tcp_nodelay(true)?;
    s.set_reuse_address(true)?;
    let addr: SockAddr = addr.into();
    s.bind(&addr)?;
    s.listen(BACKLOG)?;
    let listener: std::net::TcpListener = s.into();
    TcpListener::from_std(listener)
}

/// Binds a socket file, and sets its owner and mode before `listen()`, so
/// that no client can connect while the permissions are still wrong.
fn bind_unix_path(path: &Path, mode: UnixMode, owner: Option<(u32, u32)>) -> io::Result<UnixSocketListener> {
    use socket2::{Domain, Socket, Type};

    remove_stale_socket(path)?;
    let s = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    // From here on, an error removes the socket file again.
    let socket_file = SocketFile::create(&s, path)?;
    // `lchown` does not follow a symbolic link, if another process replaced
    // the socket with one. No portable chmod has this property.
    if let Some((uid, gid)) = owner {
        lchown(path, Some(uid), Some(gid))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode.bits()))?;
    s.listen(BACKLOG)?;
    // Verify that another starting instance did not unlink or replace the
    // socket between bind() and listen().
    if !socket_file.is_current()? {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("{}: socket was replaced during startup", path.display()),
        ));
    }
    s.set_nonblocking(true)?;
    Ok(UnixSocketListener {
        listener:     UnixListener::from_std(s.into())?,
        _socket_file: Some(socket_file),
    })
}

/// Removes a socket file that no process listens on. Returns `AddrInUse`
/// if a process listens on it, or if the file is not a socket.
///
/// The probe connect is non-blocking: a listener with a full backlog must
/// not block the startup.
fn remove_stale_socket(path: &Path) -> io::Result<()> {
    use socket2::{Domain, SockAddr, Socket, Type};

    let in_use = |reason: &str| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("{}: {}", path.display(), reason),
        )
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_socket() {
        return Err(in_use("file exists and is not a socket"));
    }
    let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    probe.set_nonblocking(true)?;
    match probe.connect(&SockAddr::unix(path)?) {
        Ok(()) => Err(in_use("another process listens on this socket")),
        Err(e) if is_connect_pending(&e) => Err(in_use("another process listens on this socket")),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            info!("{}: removing stale socket", path.display());
            fs::remove_file(path)
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// True if a non-blocking connect did not complete yet. For Unix sockets,
/// this means the listen backlog is full (`EAGAIN` on Linux, `EINPROGRESS`
/// on some other systems), so a process listens on the socket.
fn is_connect_pending(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::EINPROGRESS)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_unix_abstract(name: &str) -> io::Result<UnixSocketListener> {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;

    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
    let listener = std::os::unix::net::UnixListener::bind_addr(&addr)?;
    listener.set_nonblocking(true)?;
    Ok(UnixSocketListener {
        listener:     UnixListener::from_std(listener)?,
        _socket_file: None,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn bind_unix_abstract(_name: &str) -> io::Result<UnixSocketListener> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "abstract Unix sockets are only supported on Linux",
    ))
}

/// A Unix socket file that this process created. Drop removes the file,
/// if it is still the same file.
struct SocketFile {
    path: PathBuf,
    /// `(dev, ino)` of the socket file.
    id:   (u64, u64),
}

impl SocketFile {
    /// Binds `socket` to `path`, which creates the socket file.
    fn create(socket: &socket2::Socket, path: &Path) -> io::Result<SocketFile> {
        socket.bind(&socket2::SockAddr::unix(path)?)?;
        let id = file_id(path).inspect_err(|_| {
            // No `SocketFile` exists yet to remove the file.
            let _ = fs::remove_file(path);
        })?;
        Ok(SocketFile {
            path: path.to_owned(),
            id,
        })
    }

    /// True if `self.path` still refers to the file that this process
    /// created.
    fn is_current(&self) -> io::Result<bool> {
        match file_id(&self.path) {
            Ok(id) => Ok(id == self.id),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        let removed = match self.is_current() {
            Ok(true) => fs::remove_file(&self.path),
            // Do not remove a socket file that another process created.
            Ok(false) => Ok(()),
            Err(e) => Err(e),
        };
        // Can fail after the server dropped privileges. The next start
        // then removes the stale socket.
        if let Err(e) = removed {
            warn!("{}: cannot remove socket: {}", self.path.display(), e);
        }
    }
}

/// `(dev, ino)` of the file at `path`. Does not follow a symbolic link.
fn file_id(path: &Path) -> io::Result<(u64, u64)> {
    fs::symlink_metadata(path).map(|meta| (meta.dev(), meta.ino()))
}

/// A listener that accepts connections.
pub trait Accept {
    type Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static;

    fn accept(&self) -> impl Future<Output = io::Result<(Self::Stream, PeerAddr)>> + Send;
}

impl Accept for TcpListener {
    type Stream = TcpStream;

    async fn accept(&self) -> io::Result<(TcpStream, PeerAddr)> {
        let (stream, addr) = TcpListener::accept(self).await?;
        Ok((stream, PeerAddr::Tcp(addr)))
    }
}

impl Accept for UnixSocketListener {
    type Stream = UnixStream;

    async fn accept(&self) -> io::Result<(UnixStream, PeerAddr)> {
        let (stream, _) = self.listener.accept().await?;
        Ok((stream, PeerAddr::Unix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{within, TempDir};

    fn mode(bits: u32) -> UnixMode {
        UnixMode::try_from(bits).unwrap()
    }

    fn unix_path(path: impl Into<PathBuf>, bits: u32) -> ListenAddr {
        ListenAddr::Unix(UnixAddr::Path {
            path: path.into(),
            mode: mode(bits),
        })
    }

    fn parse(s: &str) -> Result<ListenAddr, String> {
        s.parse()
    }

    #[test]
    fn parse_tcp() {
        assert_eq!(
            parse("0.0.0.0:4918"),
            Ok(ListenAddr::Tcp(([0, 0, 0, 0], 4918).into()))
        );
        assert_eq!(parse("[::]:4918"), Ok(ListenAddr::Tcp(([0u16; 8], 4918).into())));
        assert_eq!(
            parse("[::1]:80"),
            Ok(ListenAddr::Tcp("[::1]:80".parse().unwrap()))
        );
        for bad in [
            "",
            "localhost:80",
            "0.0.0.0",
            "1.2.3.4:99999",
            "unix:/run/x",
            "tcp/0.0.0.0:80",
        ] {
            assert!(parse(bad).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn parse_unix_paths() {
        assert_eq!(parse("unix//run/caddy"), Ok(unix_path("/run/caddy", 0o200)));
        assert_eq!(parse("unix/./caddy.sock"), Ok(unix_path("./caddy.sock", 0o200)));
        assert_eq!(parse("unix/caddy.sock"), Ok(unix_path("caddy.sock", 0o200)));
        assert_eq!(parse("unix//run/caddy|0222"), Ok(unix_path("/run/caddy", 0o222)));
        assert_eq!(parse("unix//run/caddy|222"), Ok(unix_path("/run/caddy", 0o222)));
        assert_eq!(parse("unix//run/caddy|0660"), Ok(unix_path("/run/caddy", 0o660)));
        assert_eq!(parse("unix//run/caddy|0777"), Ok(unix_path("/run/caddy", 0o777)));
        assert_eq!(parse("unix//run/caddy|200"), Ok(unix_path("/run/caddy", 0o200)));
    }

    #[test]
    fn parse_unix_abstract() {
        assert_eq!(
            parse("unix/@webdavd"),
            Ok(ListenAddr::Unix(UnixAddr::Abstract("webdavd".to_owned())))
        );
        assert!(parse("unix/@").is_err());
        assert!(parse("unix/@|0222").is_err());
        // Abstract sockets have no file, so no permission bits.
        assert!(parse("unix/@webdavd|0222").is_err());
        assert!(parse("unix/@webdavd|0200").is_err());
    }

    #[test]
    fn parse_unix_rejects_bad_addresses() {
        let bad = [
            // Empty path.
            "unix/",
            "unix/|0222",
            // Owner write bit missing.
            "unix//run/caddy|0422",
            "unix//run/caddy|0022",
            "unix//run/caddy|0",
            // Not octal.
            "unix//run/caddy|0888",
            "unix//run/caddy|0x1ff",
            "unix//run/caddy|",
            // More than 0777.
            "unix//run/caddy|1777",
            "unix//run/caddy|07777",
            "unix//run/caddy|77777777777777777777",
            // Symbolic or signed modes.
            "unix//run/caddy|u+w",
            "unix//run/caddy|+0222",
            "unix//run/caddy|-0222",
            "unix//run/caddy| 0222",
        ];
        for s in bad {
            assert!(parse(s).is_err(), "{:?}", s);
        }
    }

    #[test]
    fn parse_error_shows_address_and_reason() {
        assert_eq!(
            parse("unix//run/caddy|0422").unwrap_err(),
            r#""unix//run/caddy|0422": permission bits "0422": owner must have write permission (0200)"#
        );
        assert_eq!(parse("unix/").unwrap_err(), r#""unix/": empty socket path"#);
        let err = parse("localhost:80").unwrap_err();
        assert!(err.starts_with(r#""localhost:80": "#), "{}", err);
    }

    #[test]
    fn unix_mode_is_at_most_0777_with_owner_write() {
        for bits in 0..=0o7777 {
            let valid = bits <= 0o777 && bits & 0o200 != 0;
            assert_eq!(UnixMode::try_from(bits).is_ok(), valid, "{:04o}", bits);
        }
        assert!(UnixMode::try_from(u32::MAX).is_err());
        assert_eq!(UnixMode::default(), mode(0o200));
    }

    #[test]
    fn unix_mode_text_round_trips() {
        for valid in (0..=0o777).filter_map(|bits| UnixMode::try_from(bits).ok()) {
            assert_eq!(valid.to_string().parse(), Ok(valid));
        }
        // Short modes get a leading zero.
        assert_eq!("222".parse(), Ok(mode(0o222)));
        assert_eq!(mode(0o222).to_string(), "0222");
        assert_eq!(format!("{:?}", mode(0o660)), "UnixMode(0660)");
    }

    #[test]
    fn display_round_trips() {
        let cases = [
            "0.0.0.0:4918",
            "[::]:4918",
            "unix//run/caddy",
            "unix/./caddy.sock",
            "unix/@webdavd",
            "unix//run/caddy|0222",
        ];
        for s in cases {
            assert_eq!(parse(s).unwrap().to_string(), s);
        }
        // The default mode is not shown; short modes get a leading zero.
        assert_eq!(
            parse("unix//run/caddy|0200").unwrap().to_string(),
            "unix//run/caddy"
        );
        assert_eq!(
            parse("unix//run/caddy|222").unwrap().to_string(),
            "unix//run/caddy|0222"
        );
    }

    fn url(addr: &str, scheme: Scheme) -> String {
        parse(addr).unwrap().url(scheme).to_string()
    }

    #[test]
    fn url_of_tcp_address() {
        assert_eq!(url("0.0.0.0:4918", Scheme::Http), "http://0.0.0.0:4918");
        assert_eq!(url("[::]:4918", Scheme::Http), "http://[::]:4918");
        assert_eq!(url("[::1]:443", Scheme::Https), "https://[::1]:443");
    }

    #[test]
    fn url_of_unix_address() {
        let http = |addr| url(addr, Scheme::Http);
        assert_eq!(
            http("unix//run/webdavd.sock"),
            "http+unix://%2Frun%2Fwebdavd.sock"
        );
        assert_eq!(
            url("unix//run/webdavd.sock", Scheme::Https),
            "https+unix://%2Frun%2Fwebdavd.sock"
        );
        // The mode is not a part of the URL.
        assert_eq!(
            http("unix//run/webdavd.sock|0222"),
            "http+unix://%2Frun%2Fwebdavd.sock"
        );
        assert_eq!(http("unix/./webdavd.sock"), "http+unix://.%2Fwebdavd.sock");
        // `@` shows the difference between an abstract socket and a path.
        assert_eq!(http("unix/@webdavd"), "http+unix://%40webdavd");
        assert_eq!(url("unix/@webdavd", Scheme::Https), "https+unix://%40webdavd");
        assert_eq!(http("unix/./@webdavd"), "http+unix://.%2F%40webdavd");
    }

    #[test]
    fn url_host_keeps_only_unreserved_characters() {
        let http = |addr: &str| url(addr, Scheme::Http);
        let unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
        assert_eq!(
            http(&format!("unix/{}", unreserved)),
            format!("http+unix://{}", unreserved)
        );
        // Delimiters of RFC 3986, space and `%`.
        assert_eq!(
            http("unix/:/?#[]@!$&'()*+,;= %"),
            "http+unix://%3A%2F%3F%23%5B%5D%40%21%24%26%27%28%29%2A%2B%2C%3B%3D%20%25"
        );
        assert_eq!(http("unix/@a/b c"), "http+unix://%40a%2Fb%20c");
        // Each byte of a UTF-8 sequence.
        assert_eq!(http("unix//run/é.sock"), "http+unix://%2Frun%2F%C3%A9.sock");
        // Bytes that are not UTF-8, and a byte below 0x10.
        let path = std::ffi::OsStr::from_bytes(b"/run/\xff\x01.sock");
        assert_eq!(
            unix_path(path, 0o200).url(Scheme::Http).to_string(),
            "http+unix://%2Frun%2F%FF%01.sock"
        );
    }

    #[test]
    fn peer_addr_ip_and_display() {
        let tcp = |s: &str| PeerAddr::Tcp(s.parse().unwrap());
        assert_eq!(tcp("192.0.2.1:1234").ip(), Some([192, 0, 2, 1].into()));
        assert_eq!(PeerAddr::Unix.ip(), None);
        assert_eq!(PeerAddr::Unix.to_string(), "unix");
        assert_eq!(tcp("[::1]:80").to_string(), "[::1]:80");
    }

    fn bind_path(path: &Path, bits: u32) -> io::Result<Listener> {
        unix_path(path, bits).bind(&BindOptions::default())
    }

    fn file_mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    #[tokio::test]
    async fn unix_socket_gets_mode_and_is_removed_on_drop() {
        let dir = TempDir::new();
        for bits in [0o200, 0o222, 0o660, 0o777] {
            let sock = dir.0.join(format!("{:o}.sock", bits));
            let listener = bind_path(&sock, bits).unwrap();
            assert!(fs::symlink_metadata(&sock).unwrap().file_type().is_socket());
            assert_eq!(file_mode(&sock), bits);
            drop(listener);
            assert!(!sock.exists(), "socket file not removed");
        }
    }

    #[tokio::test]
    async fn unix_socket_gets_owner() {
        let dir = TempDir::new();
        let sock = dir.0.join("owned.sock");
        // A process without privileges can only set its own uid and gid.
        let owner = unsafe { (libc::geteuid(), libc::getegid()) };
        let opts = BindOptions {
            socket_owner: Some(owner),
            ..Default::default()
        };
        let _listener = unix_path(&sock, 0o200).bind(&opts).unwrap();
        let meta = fs::symlink_metadata(&sock).unwrap();
        assert_eq!((meta.uid(), meta.gid()), owner);
    }

    #[tokio::test]
    async fn unix_socket_replaces_stale_socket() {
        let dir = TempDir::new();
        let sock = dir.0.join("stale.sock");
        // A bound socket without a listener: connect gets ECONNREFUSED.
        let stale = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        drop(stale);
        assert!(sock.exists());

        let listener = bind_path(&sock, 0o222).unwrap();
        assert_eq!(file_mode(&sock), 0o222);
        within(UnixStream::connect(&sock)).await.unwrap();
        drop(listener);
    }

    #[tokio::test]
    async fn unix_socket_refuses_active_socket() {
        let dir = TempDir::new();
        let sock = dir.0.join("active.sock");
        let first = bind_path(&sock, 0o200).unwrap();
        let err = bind_path(&sock, 0o200).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        // The socket of the first listener still works.
        within(UnixStream::connect(&sock)).await.unwrap();
        drop(first);
    }

    // On Linux, a connect to a listener with a full backlog blocks (or
    // fails with EAGAIN if non-blocking). The probe must not block.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn stale_socket_probe_does_not_block_on_full_backlog() {
        use crate::testutil::TEST_TIMEOUT;
        use socket2::{Domain, SockAddr, Socket, Type};

        let dir = TempDir::new();
        let sock = dir.0.join("busy.sock");
        let addr = SockAddr::unix(&sock).unwrap();
        let busy = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        busy.bind(&addr).unwrap();
        busy.listen(0).unwrap();
        // Fill the backlog.
        let mut clients = Vec::new();
        loop {
            assert!(clients.len() < 1000, "backlog does not fill");
            let client = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            client.set_nonblocking(true).unwrap();
            match client.connect(&addr) {
                Ok(()) => clients.push(client),
                Err(e) if is_connect_pending(&e) => break,
                Err(e) => panic!("connect: {}", e),
            }
        }

        // On a regression the probe thread blocks; the test fails and the
        // thread ends with the test process.
        let (tx, rx) = std::sync::mpsc::channel();
        let probe_path = sock.clone();
        std::thread::spawn(move || tx.send(remove_stale_socket(&probe_path)));
        let err = rx.recv_timeout(TEST_TIMEOUT).expect("probe blocked").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert!(sock.exists());
    }

    #[tokio::test]
    async fn unix_socket_keeps_other_files() {
        let dir = TempDir::new();
        let file = dir.0.join("regular");
        fs::write(&file, "data").unwrap();
        let err = bind_path(&file, 0o200).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(fs::read_to_string(&file).unwrap(), "data");

        // A symlink to a socket is not a socket either.
        let target = dir.0.join("target.sock");
        let _target = bind_path(&target, 0o200).unwrap();
        let link = dir.0.join("link.sock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = bind_path(&link, 0o200).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    }

    #[tokio::test]
    async fn socket_file_keeps_replaced_socket() {
        let dir = TempDir::new();
        let sock = dir.0.join("replaced.sock");
        let first = bind_path(&sock, 0o200).unwrap();
        // Another process replaces the socket file.
        fs::remove_file(&sock).unwrap();
        let _other = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        drop(first);
        assert!(sock.exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn abstract_socket_accepts_connections() {
        use std::os::linux::net::SocketAddrExt;

        let name = format!("webdavd-test-{}", std::process::id());
        let addr: ListenAddr = format!("unix/@{}", name).parse().unwrap();
        let Listener::Unix(listener) = addr.bind(&BindOptions::default()).unwrap() else {
            panic!("not a Unix listener");
        };
        assert!(listener._socket_file.is_none());

        let client = tokio::task::spawn_blocking(move || {
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(&name).unwrap();
            std::os::unix::net::UnixStream::connect_addr(&addr)
        });
        let (_stream, peer) = within(listener.accept()).await.unwrap();
        assert_eq!(peer, PeerAddr::Unix);
        within(client).await.unwrap().unwrap();
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[test]
    fn abstract_socket_is_unsupported() {
        let err = bind_unix_abstract("webdavd-test").err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}
