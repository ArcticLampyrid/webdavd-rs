# WEBDAVD

> [!TIP]  
> [ArcticLampyrid/webdavd-rs](https://github.com/ArcticLampyrid/webdavd-rs) is a fork of [miquels/webdav-server-rs](https://github.com/miquels/webdav-server-rs) that brings a modernized codebase, bug fixes, and new features.

An implementation of a webdav server with support for user accounts,
and switching uid/gid to those users accounts. That last feature
is Linux-only, since the server is threaded and no other OSes have
support for thread-local credentials.

Uses PAM authentication and local unix accounts.

This server does not implement logging. For now, it is assumed that
most users of this software want to put an NGNIX or Apache reverse-proxy
in front of it anyway, and that frontend can implement TLS, logging,
enforcing a maximum number of connections, and timeouts.

Building this crate requires a modern Rust toolchain.

## Features.

- RFC4918: webdav, full support
- RFC4331: webdav quota support (filesystem free space, Linux and FreeBSD
  user quota, optional NFS user quota)
- locking support (fake locking, enough for macOS and Windows clients)
- can be case insensitive for Windows clients
- files starting with a dot get the HIDDEN attribute on windows
- optimizations for macOS (spotlight indexing disabled, thumbnail previews
  disabled, some light directory caching for `._` files)
- partial put support
- tested with Windows, macOS, Linux clients

## Building.

By default the server builds with **pam** and **quota** support. If your
OS does not support these one of features, use cargo command line options
to disable all features and enable only the ones your OS supports.

For example, to build on OpenBSD, which does not have pam:

```
cargo build --release --no-default-features --features=quota
```

Cargo features:

- **pam**: PAM authentication (default).
- **quota**: report free disk space and user quota to clients (default).
- **quota-nfs**: also get user quota from NFS servers (`rpc.rquotad`) (default).

## Configuration.

See the [example webdavd.toml file](webdavd.toml)

There is also an [example nginx proxy](examples/nginx-proxy.conf) configuration.

## Notes.

The built-in PAM client adds the client IP address to PAM requests.
If you use a frontend proxy, add its address to `trusted_proxies` in the
`[server]` section. Then the server gets the client IP address from the
X-Forwarded-For header. The server ignores this header from all other
clients. By default, no proxy is trusted.

## Authors.

 * [Miquel van Smoorenburg](https://github.com/miquels) — original author
 * [alampy](https://alampy.com) — maintainer of this fork

## Copyright and License.

 * © 2018~2019 [XS4ALL Internet bv](https://www.xs4all.nl/)
 * © 2018~2019 [Miquel van Smoorenburg](https://github.com/miquels)
 * © 2024~2026 [alampy](https://alampy.com)
 * [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
