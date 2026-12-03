#![doc(html_root_url = "https://docs.rs/webdavd/0.4.0")]
//! # `webdavd` is a webdav server that handles user-accounts.
//!
//! This is a webdav server that allows access to a users home directory,
//! just like an ancient FTP server would (remember those?).
//!
//! This is an application. There is no API documentation here.
//! If you want to build your _own_ webdav server, use the `dav-server` crate.
//!
//! See the [GitHub repository](https://github.com/ArcticLampyrid/webdavd-rs/)
//! for documentation on how to run the server.
//!

#[macro_use]
extern crate log;

mod auth;
mod cache;
mod config;
mod listen;
#[cfg(feature = "pam")]
mod pam;
// Without PAM, no code uses the client IP address.
#[cfg_attr(not(feature = "pam"), allow(dead_code))]
mod proxy;
#[cfg(feature = "quota")]
mod quota;
mod rootfs;
#[doc(hidden)]
pub mod router;
mod shutdown;
mod suid;
mod tcp_cong;
#[cfg(test)]
mod testutil;
mod tls;
mod unixuser;
mod userfs;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::process::exit;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use clap::{Arg, ArgAction, Command};
use dav_server::{davpath::DavPath, DavConfig, DavHandler, DavMethod, DavMethodSet};
use dav_server::{fakels::FakeLs, fs::GuardedFileSystem, ls::DavLockSystem};
use headers::{authorization::Basic, Authorization, HeaderMapExt};
use http::status::StatusCode;
use http_body_util::{combinators::BoxBody, BodyExt, Empty};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::config::{AcctType, Auth, CaseInsensitive, Handler, Location, OnNotfound};
use crate::listen::{Accept, BindOptions, ListenAddr, Listener, PeerAddr, Scheme};
use crate::rootfs::RootFs;
use crate::router::MatchedRoute;
use crate::shutdown::{Shutdown, ShutdownController, Signals};
use crate::suid::proc_switch_ugid;
use crate::tls::tls_acceptor;
use crate::userfs::UserFs;

static PROGNAME: &str = "webdavd";

// Log filter for `--debug`, if RUST_LOG is not set.
const DEBUG_LOG_FILTER: &str = "webdavd=debug,dav_server=debug";

// How long a client may take to complete the TLS handshake.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// Contains "state" and a handle to the config.
#[derive(Clone)]
struct Server {
    dh:       DavHandler,
    auth:     auth::Auth,
    config:   Arc<config::Config>,
    /// `None` when the cache is disabled.
    pw_cache: Option<moka::sync::Cache<String, Arc<unixuser::User>>>,
}

type HttpResult = Result<http::Response<dav_server::body::Body>, io::Error>;

// Request body. It's boxed so that we can construct an empty body
// when cloning a request (see `clone_httpreq`).
pub(crate) type ReqBody = BoxBody<Bytes, hyper::Error>;
pub(crate) type HttpRequest = http::Request<ReqBody>;

// Server implementation.
impl Server {
    // Constructor.
    pub fn new(config: Arc<config::Config>, auth: auth::Auth) -> Self {
        // mostly empty handler.
        let ls = FakeLs::new() as Box<dyn DavLockSystem>;
        let dh = DavHandler::builder().locksystem(ls).build_handler();

        let pw_cache = cache::new_optional_cache(config.unix.cache_timeout);

        Server {
            dh,
            auth,
            config,
            pw_cache,
        }
    }

    // check user account.
    async fn acct<'a>(
        &'a self,
        location: &Location,
        auth_user: Option<&'a String>,
        user_param: Option<&'a str>,
    ) -> Result<Option<Arc<unixuser::User>>, StatusCode> {
        // Get username - if any.
        let user = match auth_user.map(|u| u.as_str()).or(user_param) {
            Some(u) => u,
            None => return Ok(None),
        };

        // If account is not set, fine.
        let acct_type = location
            .accounts
            .acct_type
            .as_ref()
            .or(self.config.accounts.acct_type.as_ref());
        match acct_type {
            Some(&AcctType::Unix) => {},
            None => return Ok(None),
        };

        // check if user exists.
        let pwd = match self.user_by_name(user).await {
            Ok(pwd) => pwd,
            Err(_) => {
                debug!("acct: unix: user {} not found", user);
                return Err(StatusCode::UNAUTHORIZED);
            },
        };

        // check minimum uid
        if let Some(min_uid) = self.config.unix.min_uid {
            if pwd.uid < min_uid {
                debug!("acct: {}: uid {} too low (<{})", pwd.name, pwd.uid, min_uid);
                return Err(StatusCode::FORBIDDEN);
            }
        }
        Ok(Some(pwd))
    }

    // Look up a Unix account, using the cache if enabled.
    async fn user_by_name(&self, name: &str) -> io::Result<Arc<unixuser::User>> {
        if let Some(user) = self.pw_cache.as_ref().and_then(|cache| cache.get(name)) {
            return Ok(user);
        }
        let user = Arc::new(unixuser::User::by_name_async(name, self.config.unix.aux_groups).await?);
        if let Some(cache) = &self.pw_cache {
            cache.insert(name.to_owned(), user.clone());
        }
        Ok(user)
    }

    // handle a request.
    async fn route(&self, req: HttpRequest, peer: PeerAddr) -> HttpResult {
        // Get the URI path.
        let davpath = match DavPath::from_uri(req.uri()) {
            Ok(p) => p,
            Err(_) => return self.error(StatusCode::BAD_REQUEST).await,
        };
        let path = davpath.as_bytes();

        // Get the method.
        let method = match DavMethod::try_from(req.method()) {
            Ok(m) => m,
            Err(_) => return self.error(http::StatusCode::METHOD_NOT_ALLOWED).await,
        };

        // Match routes to one or more locations.
        let matched = self.config.router.matches(path, method, &["user", "path"]);

        // Request is stored here.
        let mut reqdata = Some(req);
        let mut got_match = false;

        for route in matched.routes {
            got_match = true;

            // Take the request from the option.
            let req = reqdata.take().unwrap();

            // if we might continue, store a clone of the request for the next round.
            let location = &self.config.location[*route.data];
            if let Some(OnNotfound::Continue) = location.on_notfound {
                reqdata.get_or_insert(clone_httpreq(&req));
            }

            // handle request.
            let res = self.handle(req, method, path, route, location, peer).await?;

            // no on_notfound? then this is final.
            if reqdata.is_none() || res.status() != StatusCode::NOT_FOUND {
                return Ok(res);
            }
        }

        match (got_match, matched.allowed) {
            // A location matched the path, but none allows the request method.
            (false, Some(allowed)) => {
                debug!("route: method {:?} not allowed for {:?}", method, davpath);
                Ok(no_route_response(&self.config.server, Some(allowed)))
            },
            // No location matched the path at all.
            (false, None) => {
                debug!("route: no matching route for {:?}", davpath);
                self.error(StatusCode::NOT_FOUND).await
            },
            // Every matching location answered "not found" (on_notfound).
            (true, _) => self.error(StatusCode::NOT_FOUND).await,
        }
    }

    // handle a request.
    async fn handle<'a, 't: 'a, 'p: 'a>(
        &'a self,
        req: HttpRequest,
        method: DavMethod,
        path: &'a [u8],
        route: MatchedRoute<'t, 'p, usize>,
        location: &'a Location,
        peer: PeerAddr,
    ) -> HttpResult {
        // See if we matched a :user parameter
        // If so, it must be valid UTF-8, or we return NOT_FOUND.
        let user_param = match route.params[0].as_ref() {
            Some(p) => {
                match p.as_str() {
                    Some(p) => Some(p),
                    None => {
                        debug!("handle: invalid utf-8 in :user part of path");
                        return self.error(StatusCode::NOT_FOUND).await;
                    },
                }
            },
            None => None,
        };

        // Do authentication if needed.
        let auth_hdr = req.headers().typed_get::<Authorization<Basic>>();
        let do_auth = match location.auth {
            Some(Auth::True) => true,
            Some(Auth::Write) => !DavMethodSet::WEBDAV_RO.contains(method) || auth_hdr.is_some(),
            Some(Auth::False) => false,
            Some(Auth::Opportunistic) | None => auth_hdr.is_some(),
        };
        let auth_user = if do_auth {
            let user = match self.auth.auth(&req, location, peer).await {
                Ok(user) => user,
                Err(status) => return self.auth_error(status, location).await,
            };
            // if there was a :user in the route, return error if it does not match.
            if user_param.is_some_and(|u| u != user) {
                debug!("handle: auth user and :user mismatch");
                return self.auth_error(StatusCode::UNAUTHORIZED, location).await;
            }
            Some(user)
        } else {
            None
        };

        // Now see if we want to do a account lookup, for uid/gid/homedir.
        let pwd = match self.acct(location, auth_user.as_ref(), user_param).await {
            Ok(pwd) => pwd,
            Err(status) => return self.auth_error(status, location).await,
        };

        // Expand "~" in the directory.
        let dir = match expand_directory(location.directory.as_str(), pwd.as_ref()) {
            Ok(d) => d,
            Err(_) => return self.error(StatusCode::NOT_FOUND).await,
        };

        // If :path matched, we can calculate the prefix.
        // If it didn't, the entire path _is_ the prefix.
        let prefix = match route.params[1].as_ref() {
            Some(p) => {
                let mut start = p.start();
                start = start.saturating_sub(1);
                &path[..start]
            },
            None => path,
        };
        let prefix = match std::str::from_utf8(prefix) {
            Ok(p) => p.to_string(),
            Err(_) => {
                debug!("handle: prefix is non-UTF8");
                return self.error(StatusCode::NOT_FOUND).await;
            },
        };

        // Get User-Agent for user-agent specific modes.
        let user_agent = req
            .headers()
            .get("user-agent")
            .and_then(|s| s.to_str().ok())
            .unwrap_or("");

        // Case insensitivity wanted?
        let case_insensitive = match location.case_insensitive {
            Some(CaseInsensitive::True) => true,
            Some(CaseInsensitive::Ms) => user_agent.contains("Microsoft"),
            Some(CaseInsensitive::False) | None => false,
        };

        // macOS optimizations?
        let macos = user_agent.contains("WebDAVFS/") && user_agent.contains("Darwin");

        // Get the filesystem.
        let auth_ugid = if location.setuid {
            pwd.as_ref().map(|p| (p.uid, p.gid, p.groups.as_slice()))
        } else {
            None
        };
        let fs = match location.handler {
            Handler::Virtroot => {
                let auth_user = auth_user.as_ref().map(String::to_owned);
                RootFs::new(dir, auth_user, auth_ugid) as Box<dyn GuardedFileSystem<()>>
            },
            Handler::Filesystem => {
                UserFs::new(dir, auth_ugid, true, case_insensitive, macos) as Box<dyn GuardedFileSystem<()>>
            },
        };

        // Build a handler.
        let methods = location
            .methods
            .unwrap_or_else(|| DavMethodSet::from_vec(vec!["GET", "HEAD"]).unwrap());
        let hide_symlinks = location.hide_symlinks.unwrap_or(true);

        let mut config = DavConfig::new()
            .filesystem(fs)
            .strip_prefix(prefix)
            .methods(methods)
            .hide_symlinks(hide_symlinks)
            .autoindex(location.autoindex);
        if let Some(auth_user) = auth_user {
            config = config.principal(auth_user);
        }
        if let Some(indexfile) = location.indexfile.clone() {
            config = config.indexfile(indexfile);
        }

        // All set.
        self.run_davhandler(config, req).await
    }

    async fn build_error(&self, code: StatusCode, location: Option<&Location>) -> HttpResult {
        let mut response = response_builder(&self.config.server)
            .status(code)
            .header("Content-Type", "text/xml");
        if code == StatusCode::UNAUTHORIZED {
            let realm = location.and_then(|location| location.accounts.realm.as_ref());
            let realm = realm.or(self.config.accounts.realm.as_ref());
            let realm = realm.map(|s| s.as_str()).unwrap_or("Webdav Server");
            response = response.header("WWW-Authenticate", format!("Basic realm=\"{}\"", realm).as_str());
        }
        Ok(response.body(error_body(code).into()).unwrap())
    }

    async fn auth_error(&self, code: StatusCode, location: &Location) -> HttpResult {
        self.build_error(code, Some(location)).await
    }

    async fn error(&self, code: StatusCode) -> HttpResult {
        self.build_error(code, None).await
    }

    // Call the davhandler, then add headers to the response.
    async fn run_davhandler(&self, config: DavConfig, req: HttpRequest) -> HttpResult {
        let resp = self.dh.handle_with(config, req).await;
        let (mut parts, body) = resp.into_parts();
        set_headers(&self.config.server, &mut parts.headers);
        Ok(http::Response::from_parts(parts, body))
    }
}

// Return a new response::Builder with the Server and CORS header set.
fn response_builder(srv: &config::Server) -> http::response::Builder {
    let mut builder = http::Response::builder();
    set_headers(srv, builder.headers_mut().unwrap());
    builder
}

// Set Server: webdavd-rs header, and CORS.
fn set_headers(srv: &config::Server, headers: &mut http::HeaderMap<http::header::HeaderValue>) {
    let id = srv.identification.as_deref().unwrap_or("webdavd-rs");
    if !id.is_empty() {
        headers.insert("server", id.parse().unwrap());
    }
    if srv.cors {
        headers.insert("Access-Control-Allow-Origin", "*".parse().unwrap());
        headers.insert(
            "Access-Control-Allow-Methods",
            "GET,HEAD,OPTIONS,PROPFIND".parse().unwrap(),
        );
        headers.insert("Access-Control-Allow-Headers", "DNT,Depth,Range".parse().unwrap());
    }
}

// The body of an error response.
fn error_body(code: StatusCode) -> String {
    format!(
        "<error>{} {}</error>\n",
        code.as_u16(),
        code.canonical_reason().unwrap_or("")
    )
}

// The response for a request that no location handled.
//
// If `allowed` is set, the path matched at least one location but none of them
// allows the request method: that is "405 Method Not Allowed". RFC 9110,
// section 15.5.6 requires an `Allow` header with the methods that the target
// does support.
//
// If `allowed` is `None`, the path did not match any location: "404 Not Found".
fn no_route_response(
    srv: &config::Server,
    allowed: Option<DavMethodSet>,
) -> http::Response<dav_server::body::Body> {
    let code = match allowed {
        Some(_) => StatusCode::METHOD_NOT_ALLOWED,
        None => StatusCode::NOT_FOUND,
    };
    let mut builder = response_builder(srv)
        .status(code)
        .header("Content-Type", "text/xml");
    if let Some(allowed) = allowed {
        let allow = router::methods(allowed).collect::<Vec<_>>().join(", ");
        builder = builder.header("Allow", allow);
    }
    builder.body(error_body(code).into()).unwrap()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // command line option processing.
    let cmd = Command::new(PROGNAME)
        .version(env!("CARGO_PKG_VERSION"))
        .arg(
            Arg::new("CFG")
                .short('c')
                .long("config")
                .value_name("CFG")
                .help("configuration file (/etc/webdavd.toml)"),
        )
        .arg(
            Arg::new("PORT")
                .short('p')
                .long("port")
                .value_name("PORT")
                .value_parser(clap::value_parser!(u16))
                .help("listen to this port on localhost only"),
        )
        .arg(
            Arg::new("DBG")
                .short('D')
                .long("debug")
                .action(ArgAction::SetTrue)
                .help("enable debug level logging"),
        )
        .arg(
            Arg::new("DMP")
                .short('P')
                .long("print_config")
                .action(ArgAction::SetTrue)
                .help("print configuration and exit"),
        );
    #[cfg(feature = "pam")]
    let cmd = pam::add_subcommands(cmd);
    let matches = cmd.get_matches();

    // The PAM processes are single-threaded. Run them before the server reads
    // its config or starts the runtime.
    #[cfg(feature = "pam")]
    pam::run_subcommand(&matches);

    // RUST_LOG has priority over `--debug`. The PAM processes inherit
    // RUST_LOG; if it is not set, they get the filter for `--debug`.
    let debug_log_filter =
        (matches.get_flag("DBG") && std::env::var_os("RUST_LOG").is_none()).then_some(DEBUG_LOG_FILTER);
    let mut logger = env_logger::Builder::from_default_env();
    if let Some(filter) = debug_log_filter {
        logger.parse_filters(filter);
    }
    logger.init();

    let port = matches.get_one::<u16>("PORT").copied();
    let cfg = matches
        .get_one::<String>("CFG")
        .map(|s| s.as_str())
        .unwrap_or("/etc/webdavd.toml");

    // read config.
    let mut config = match config::read(cfg) {
        Err(e) => {
            eprintln!("{}: {}: {}", PROGNAME, cfg, e);
            exit(1);
        },
        Ok(c) => c,
    };
    config::check(cfg, &config);

    if matches.get_flag("DMP") {
        println!("{:#?}", config);
        exit(0);
    }

    // build routes.
    if let Err(e) = config::build_routes(cfg, &mut config) {
        eprintln!("{}: {}: {}", PROGNAME, cfg, e);
        exit(1);
    }

    if let Some(port) = port {
        config.server.listen = vec![
            ListenAddr::Tcp(SocketAddr::from(([127, 0, 0, 1], port))),
            ListenAddr::Tcp(SocketAddr::from(([0u16; 8], port))),
        ];
    }
    let config = Arc::new(config);

    // start tokio runtime and initialize the rest from within the runtime.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_io()
        .enable_time()
        .build()?;

    let result = rt.block_on(async move {
        let srv = &config.server;

        // The uid/gid that the server runs as, and that owns its Unix socket
        // files. Check the privileges before the server starts processes or
        // creates socket files.
        let run_as = srv.uid.zip(srv.gid);
        if run_as.is_some() && !suid::have_suid_privs() {
            eprintln!(
                "{}: insufficent priviliges to switch uid/gid (not root).",
                PROGNAME
            );
            exit(1);
        }

        // Start the PAM broker while the process still has its initial privileges.
        let auth = auth::Auth::new(config.clone(), debug_log_filter).await?;
        let auth_stopped = auth.stopped();

        // build servers (one for each listen address).
        let dav_server = Server::new(config.clone(), auth);
        let tls_acceptor = (!srv.tls_listen.is_empty())
            .then(|| tls_acceptor(srv))
            .transpose()?;
        let plain = srv.listen.iter().map(|addr| (addr, None));
        let tls = srv.tls_listen.iter().map(|addr| (addr, tls_acceptor.clone()));
        let bind_opts = BindOptions {
            congestion_control: srv.congestion_control.as_deref(),
            socket_owner:       run_as,
        };

        // Register the signal handlers after PAM/TLS setup and right before
        // binding the listeners, so a signal during startup removes any
        // socket files without blocking early termination before bind.
        let mut signals = Signals::new()?;
        let controller = ShutdownController::new();

        // Bind all listeners while the process has its initial privileges.
        // If a bind fails, collect() drops the listeners that are already
        // bound, which removes their socket files.
        let servers = plain
            .chain(tls)
            .map(|(addr, tls_acceptor)| {
                let listener = addr
                    .bind(&bind_opts)
                    .map_err(|e| format!("{}: listener on {}: {}", PROGNAME, addr, e))?;
                let scheme = match tls_acceptor {
                    Some(_) => Scheme::Https,
                    None => Scheme::Http,
                };
                println!("Listening on {}", addr.url(scheme));
                Ok(accept_loop(
                    listener,
                    dav_server.clone(),
                    tls_acceptor,
                    controller.handle(),
                ))
            })
            .collect::<Result<Vec<_>, String>>()
            .unwrap_or_else(|e| {
                eprintln!("{}", e);
                exit(1);
            });
        // Only the accept loops and their connections hold a server now.
        // When they end, the PAM broker stops.
        drop(dav_server);

        // drop privs.
        if let Some((uid, gid)) = run_as {
            proc_switch_ugid(uid, gid, config.uses_setuid());
        }

        // spawn all servers, and run until a shutdown signal.
        let mut tasks: JoinSet<()> = servers.into_iter().collect();
        let result = tokio::select! {
            // Accept loops run until shutdown, so any result is a failure.
            res = tasks.join_next() => {
                let msg = match res {
                    Some(Err(e)) => format!("accept loop failed: {}", e),
                    _ => "accept loop exited unexpectedly".to_owned(),
                };
                error!("{}", msg);
                Err(msg.into())
            },
            signal = signals.recv() => {
                info!("received {}, shutting down", signal);
                Ok(())
            },
        };
        shutdown_gracefully(
            controller,
            tasks,
            auth_stopped,
            srv.shutdown_timeout,
            signals.recv(),
        )
        .await;
        result
    });
    // Do not wait for blocking file operations of connections that the
    // shutdown abandoned.
    rt.shutdown_background();
    result
}

// Stops the accept loops, waits for the open connections, then waits for
// `auth_stopped`. Gives up when `timeout` expires or `next_signal`
// completes, also if an accept loop does not stop.
async fn shutdown_gracefully(
    controller: ShutdownController,
    mut tasks: JoinSet<()>,
    auth_stopped: impl Future<Output = ()>,
    timeout: Duration,
    next_signal: impl Future<Output = &'static str>,
) {
    let draining = controller.start();
    let graceful = async {
        // When the accept loops end, they drop their listeners, which
        // removes the Unix socket files. A panic also drops the listener.
        while tasks.join_next().await.is_some() {}
        let open = draining.open_handles();
        if open > 0 {
            info!("waiting for {} open connections", open);
        }
        draining.drained().await;
        info!("all connections closed");
        auth_stopped.await;
    };
    let gave_up = tokio::select! {
        () = graceful => None,
        () = tokio::time::sleep(timeout) => {
            Some(format!("shutdown timeout of {}s expired", timeout.as_secs()))
        },
        signal = next_signal => Some(format!("received {} during shutdown", signal)),
    };
    if let Some(reason) = gave_up {
        warn!(
            "{}: stopping with {} open connections",
            reason,
            draining.open_handles()
        );
    }
}

// Accept connections on a listener, and serve each one on its own task,
// until the shutdown starts.
async fn accept_loop(
    listener: Listener,
    dav_server: Server,
    tls_acceptor: Option<TlsAcceptor>,
    shutdown: Shutdown,
) {
    match listener {
        Listener::Tcp(listener) => serve_listener(listener, dav_server, tls_acceptor, shutdown).await,
        Listener::Unix(listener) => serve_listener(listener, dav_server, tls_acceptor, shutdown).await,
    }
}

// Errors on individual connections (including failed TLS handshakes)
// only affect that connection; the accept loop keeps running.
async fn serve_listener<L: Accept>(
    listener: L,
    dav_server: Server,
    tls_acceptor: Option<TlsAcceptor>,
    mut shutdown: Shutdown,
) {
    while let Some((stream, peer)) = shutdown.until_started(accept(&listener)).await {
        let dav_server = dav_server.clone();
        let mut shutdown = shutdown.clone();
        match tls_acceptor.clone() {
            None => {
                tokio::spawn(serve_connection(dav_server, stream, peer, shutdown));
            },
            Some(tls_acceptor) => {
                tokio::spawn(async move {
                    let handshake = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, tls_acceptor.accept(stream));
                    match shutdown.until_started(handshake).await {
                        Some(Ok(Ok(stream))) => serve_connection(dav_server, stream, peer, shutdown).await,
                        Some(Ok(Err(e))) => debug!("{}: TLS handshake failed: {}", peer, e),
                        Some(Err(_)) => debug!("{}: TLS handshake timed out", peer),
                        None => debug!("{}: TLS handshake stopped by shutdown", peer),
                    }
                });
            },
        }
    }
}

// Accepts the next connection. Tries again after an error.
async fn accept<L: Accept>(listener: &L) -> (L::Stream, PeerAddr) {
    loop {
        match listener.accept().await {
            Ok(connection) => return connection,
            Err(e) if is_connection_error(&e) => {},
            Err(e) => {
                // Most likely out of filedescriptors. Back off for a bit
                // so that we do not spin on accept().
                error!("accept error: {}", e);
                tokio::time::sleep(Duration::from_secs(1)).await;
            },
        }
    }
}

// Errors from accept() that are about a single connection, not the listener.
fn is_connection_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
    )
}

// Serve HTTP/1.1 and HTTP/2 on a single connection. When the shutdown
// starts, finish the open requests, then close the connection.
async fn serve_connection<S>(dav_server: Server, stream: S, peer: PeerAddr, mut shutdown: Shutdown)
where S: AsyncRead + AsyncWrite + Send + Unpin + 'static {
    let service = service_fn(move |req: http::Request<Incoming>| {
        let dav_server = dav_server.clone();
        async move { dav_server.route(req.map(BodyExt::boxed), peer).await }
    });
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new());
    builder.http2().timer(TokioTimer::new());
    let mut conn = pin!(builder.serve_connection(TokioIo::new(stream), service));
    let result = match shutdown.until_started(conn.as_mut()).await {
        Some(result) => result,
        None => {
            conn.as_mut().graceful_shutdown();
            conn.await
        },
    };
    if let Err(e) = result {
        debug!("{}: connection error: {}", peer, e);
    }
}

// Clones a http request with an empty body.
fn clone_httpreq(req: &HttpRequest) -> HttpRequest {
    let mut builder = http::Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version());
    for (name, value) in req.headers().iter() {
        builder = builder.header(name, value);
    }
    let body = Empty::<Bytes>::new().map_err(|never| match never {}).boxed();
    builder.body(body).unwrap()
}

fn expand_directory(dir: &str, pwd: Option<&Arc<unixuser::User>>) -> Result<String, StatusCode> {
    // If it doesn't start with "~", skip.
    if !dir.starts_with('~') {
        return Ok(dir.to_string());
    }
    // ~whatever doesn't work.
    if dir.len() > 1 && !dir.starts_with("~/") {
        debug!("expand_directory: rejecting {}", dir);
        return Err(StatusCode::NOT_FOUND);
    }
    // must have a directory, and that dir must be UTF-8.
    let pwd = match pwd {
        Some(pwd) => pwd,
        None => {
            debug!("expand_directory: cannot expand {}: no account", dir);
            return Err(StatusCode::NOT_FOUND);
        },
    };
    let homedir = pwd.dir.to_str().ok_or(StatusCode::NOT_FOUND)?;
    Ok(format!("{}/{}", homedir, &dir[1..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Two locations on the same path: one read-only, one read-write.
    const TEST_CONFIG: &str = r#"
        [server]

        [[location]]
        route = [ "/files/*path" ]
        methods = [ "webdav-ro" ]
        handler = "filesystem"
        directory = "/tmp"

        [[location]]
        route = [ "/files/*path" ]
        methods = [ "http-rw" ]
        handler = "filesystem"
        directory = "/tmp"
    "#;

    // The union of the methods of both test locations.
    const TEST_ALLOW: &str = "HEAD, GET, PUT, OPTIONS, PROPFIND";

    fn test_config() -> config::Config {
        let mut config: config::Config = toml::from_str(TEST_CONFIG).unwrap();
        config::build_routes("test", &mut config).unwrap();
        config
    }

    #[test]
    fn unmatched_path_is_not_found() {
        let config = test_config();
        let router = &config.router;
        let matched = router.matches(b"/other/x", DavMethod::Put, &["user", "path"]);
        assert!(matched.routes.is_empty());
        assert!(matched.allowed.is_none());

        let res = no_route_response(&config.server, matched.allowed);
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        assert!(res.headers().get("allow").is_none());
    }

    #[test]
    fn disallowed_method_is_405_with_allow() {
        let config = test_config();
        let router = &config.router;
        // No test location allows DELETE.
        let matched = router.matches(b"/files/a.txt", DavMethod::Delete, &["user", "path"]);
        assert!(matched.routes.is_empty());
        assert!(matched.allowed.is_some());

        let res = no_route_response(&config.server, matched.allowed);
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(res.headers()["allow"], TEST_ALLOW);
    }

    #[test]
    fn allowed_method_routes_to_its_location() {
        let config = test_config();
        let router = &config.router;

        // PROPFIND is only allowed by the read-only location.
        let matched = router.matches(b"/files/a.txt", DavMethod::PropFind, &["user", "path"]);
        assert_eq!(matched.routes.iter().map(|r| *r.data).collect::<Vec<_>>(), [0]);

        // PUT is only allowed by the read-write location.
        let matched = router.matches(b"/files/a.txt", DavMethod::Put, &["user", "path"]);
        assert_eq!(matched.routes.iter().map(|r| *r.data).collect::<Vec<_>>(), [1]);

        // GET is allowed by both; the first location wins.
        let matched = router.matches(b"/files/a.txt", DavMethod::Get, &["user", "path"]);
        assert_eq!(matched.routes.iter().map(|r| *r.data).collect::<Vec<_>>(), [0, 1]);

        // The allowed methods are the union over all matching locations.
        let allowed = router::methods(matched.allowed.unwrap()).collect::<Vec<_>>();
        assert_eq!(allowed, TEST_ALLOW.split(", ").collect::<Vec<_>>());
    }

    mod server {
        use std::future::{pending, ready, Future};
        use std::path::{Path, PathBuf};
        use std::time::Instant;

        use futures::future::{BoxFuture, FutureExt};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;
        use tokio::task::JoinHandle;

        use super::*;
        use crate::testutil::{within, TempDir};

        /// A server on a Unix socket in a temporary directory. The location
        /// `/files/` serves the directory, read-write.
        struct TestServer {
            dir:  TempDir,
            sock: PathBuf,
        }

        /// What `main` passes to `shutdown_gracefully`.
        struct Running {
            controller:   ShutdownController,
            tasks:        JoinSet<()>,
            auth_stopped: BoxFuture<'static, ()>,
            timeout:      Duration,
        }

        impl TestServer {
            /// Starts a server. `server_settings` go in the `[server]` section.
            async fn start(server_settings: &str) -> (TestServer, Running) {
                let dir = TempDir::new();
                let config = format!(
                    r#"
                    [server]
                    {}
                    [[location]]
                    route = [ "/files/*path" ]
                    methods = [ "webdav-rw" ]
                    handler = "filesystem"
                    directory = "{}"
                    "#,
                    server_settings,
                    dir.0.display()
                );
                let mut config: config::Config = toml::from_str(&config).unwrap();
                config::build_routes("test", &mut config).unwrap();
                let config = Arc::new(config);
                let auth = auth::Auth::new(config.clone(), None).await.unwrap();
                let auth_stopped = auth.stopped().boxed();
                let server = Server::new(config.clone(), auth);

                let sock = dir.0.join("webdavd.sock");
                let addr: ListenAddr = format!("unix/{}|0222", sock.display()).parse().unwrap();
                let listener = addr.bind(&BindOptions::default()).unwrap();
                let controller = ShutdownController::new();
                let mut tasks = JoinSet::new();
                tasks.spawn(accept_loop(listener, server, None, controller.handle()));
                let running = Running {
                    controller,
                    tasks,
                    auth_stopped,
                    timeout: config.server.shutdown_timeout,
                };
                (TestServer { dir, sock }, running)
            }

            async fn connect(&self) -> UnixStream {
                within(UnixStream::connect(&self.sock)).await.unwrap()
            }
        }

        impl Running {
            /// Runs the shutdown sequence of `main` on a new task, without a
            /// signal during the shutdown.
            fn shutdown(self) -> JoinHandle<()> {
                self.shutdown_with_signal(pending())
            }

            /// Runs the shutdown sequence of `main` on a new task.
            /// `next_signal` stands for a SIGINT or SIGTERM during the
            /// shutdown.
            fn shutdown_with_signal(
                self,
                next_signal: impl Future<Output = &'static str> + Send + 'static,
            ) -> JoinHandle<()> {
                tokio::spawn(shutdown_gracefully(
                    self.controller,
                    self.tasks,
                    self.auth_stopped,
                    self.timeout,
                    next_signal,
                ))
            }
        }

        /// Reads one response: the head, then a body of `Content-Length`
        /// bytes.
        async fn read_response(stream: &mut UnixStream) -> String {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(within(stream.read_u8()).await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            let length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map_or(0, |(_, value)| value.trim().parse().unwrap());
            let mut body = vec![0; length];
            within(stream.read_exact(&mut body)).await.unwrap();
            head + std::str::from_utf8(&body).unwrap()
        }

        /// Reads until the server closes the connection.
        async fn read_to_end(stream: &mut UnixStream) -> String {
            let mut rest = String::new();
            within(stream.read_to_string(&mut rest)).await.unwrap();
            rest
        }

        /// Sends the head of a PUT of 10 bytes, and the first 5 bytes. Returns
        /// when the server reads the body.
        async fn start_upload(stream: &mut UnixStream, path: &str) {
            let head = format!(
                "PUT {} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n",
                path
            );
            within(stream.write_all(head.as_bytes())).await.unwrap();
            // The server sends "100 Continue" when it starts to read the body.
            let resp = read_response(stream).await;
            assert!(resp.starts_with("HTTP/1.1 100 Continue\r\n"), "{}", resp);
            within(stream.write_all(b"hello")).await.unwrap();
        }

        async fn wait_until_removed(path: &Path) {
            within(async {
                while path.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn serves_http_over_unix_socket() {
            let (srv, running) = TestServer::start("").await;
            std::fs::write(srv.dir.0.join("hello.txt"), "hello over unix\n").unwrap();

            let mut stream = srv.connect().await;
            let req = "GET /files/hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            within(stream.write_all(req.as_bytes())).await.unwrap();
            let resp = read_to_end(&mut stream).await;
            assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{}", resp);
            assert!(resp.ends_with("\r\n\r\nhello over unix\n"), "{}", resp);

            // Stopping the server removes the socket file.
            within(running.shutdown()).await.unwrap();
            assert!(!srv.sock.exists());
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn shutdown_completes_inflight_upload() {
            let (srv, running) = TestServer::start("").await;
            let mut stream = srv.connect().await;
            start_upload(&mut stream, "/files/upload.txt").await;

            // The listener stops, but the shutdown waits for the upload.
            let shutdown = running.shutdown();
            wait_until_removed(&srv.sock).await;
            assert!(within(UnixStream::connect(&srv.sock)).await.is_err());
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!shutdown.is_finished());

            // The upload completes, then the server closes the connection.
            within(stream.write_all(b"world")).await.unwrap();
            let resp = read_to_end(&mut stream).await;
            assert!(resp.starts_with("HTTP/1.1 201 Created\r\n"), "{}", resp);
            let file = std::fs::read_to_string(srv.dir.0.join("upload.txt")).unwrap();
            assert_eq!(file, "helloworld");

            // Well before the default timeout of 30s.
            within(shutdown).await.unwrap();
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn shutdown_closes_idle_keepalive_connection() {
            let (srv, running) = TestServer::start("").await;
            std::fs::write(srv.dir.0.join("hello.txt"), "hello\n").unwrap();
            let mut stream = srv.connect().await;
            let req = "GET /files/hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n";
            within(stream.write_all(req.as_bytes())).await.unwrap();
            let resp = read_response(&mut stream).await;
            assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{}", resp);
            assert!(resp.ends_with("\r\n\r\nhello\n"), "{}", resp);

            // The connection is idle: the server closes it, well before the
            // default timeout of 30s.
            let shutdown = running.shutdown();
            assert_eq!(read_to_end(&mut stream).await, "");
            within(shutdown).await.unwrap();
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn shutdown_timeout_abandons_stalled_upload() {
            let (srv, running) = TestServer::start("shutdown_timeout = 1").await;
            let mut stream = srv.connect().await;
            start_upload(&mut stream, "/files/stalled.txt").await;

            // Not before the timeout, and well before the default of 30s.
            let started = Instant::now();
            within(running.shutdown()).await.unwrap();
            assert!(started.elapsed() >= Duration::from_secs(1));
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn second_signal_stops_waiting() {
            let (srv, running) = TestServer::start("").await;
            let mut stream = srv.connect().await;
            start_upload(&mut stream, "/files/stalled.txt").await;

            // Well before the default timeout of 30s.
            let second_signal = async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                "SIGINT"
            };
            within(running.shutdown_with_signal(second_signal)).await.unwrap();
        }

        /// An accept loop that never stops, as if dropping its socket file
        /// hangs. It holds a handle, like a real accept loop.
        fn stuck_accept_loop() -> (ShutdownController, JoinSet<()>) {
            let controller = ShutdownController::new();
            let shutdown = controller.handle();
            let mut tasks = JoinSet::new();
            tasks.spawn(async move {
                let _shutdown = shutdown;
                pending::<()>().await
            });
            (controller, tasks)
        }

        #[tokio::test]
        async fn stuck_accept_loop_does_not_block_timeout() {
            for timeout in [Duration::from_millis(200), Duration::ZERO] {
                let (controller, tasks) = stuck_accept_loop();
                let started = Instant::now();
                within(shutdown_gracefully(
                    controller,
                    tasks,
                    ready(()),
                    timeout,
                    pending(),
                ))
                .await;
                assert!(started.elapsed() >= timeout);
            }
        }

        #[tokio::test]
        async fn stuck_accept_loop_does_not_block_second_signal() {
            let (controller, tasks) = stuck_accept_loop();
            let timeout = Duration::from_secs(3600);
            within(shutdown_gracefully(
                controller,
                tasks,
                ready(()),
                timeout,
                ready("SIGTERM"),
            ))
            .await;
        }

        #[tokio::test]
        async fn shutdown_waits_for_auth_to_stop() {
            let (stop_auth, auth_stopped) = tokio::sync::oneshot::channel::<()>();
            let auth_stopped = async {
                let _ = auth_stopped.await;
            };
            let timeout = Duration::from_secs(3600);
            let shutdown = tokio::spawn(shutdown_gracefully(
                ShutdownController::new(),
                JoinSet::new(),
                auth_stopped,
                timeout,
                pending(),
            ));
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!shutdown.is_finished());
            drop(stop_auth);
            within(shutdown).await.unwrap();
        }
    }
}
