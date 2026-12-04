//! Trusted proxies, and the IP address of the client behind them.
//!
//! A proxy appends the address of its peer to the `X-Forwarded-For` header.
//! A client can send any text in this header. Thus the server uses an entry
//! only if a trusted proxy added it. See [`resolve_client_ip`] for the rules.

use std::fmt;
use std::iter::successors;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use http::HeaderMap;
use serde::{Deserialize, Deserializer};

use crate::listen::PeerAddr;

const X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Literal of [`TrustedProxy::Unix`].
const UNIX: &str = "unix";

/// Prefix length of the IPv4-mapped IPv6 range `::ffff:0:0/96`.
const IPV4_MAPPED_PREFIX: u8 = 96;

/// A network of IP addresses: all addresses that start with the same
/// `prefix` bits, for example `10.0.0.0/8` or `fc00::/7`. One address is a
/// network with a full prefix: `/32` for IPv4, `/128` for IPv6.
///
/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is the IPv4 address
/// `a.b.c.d`. Thus an IPv4 network contains its addresses in the two
/// notations, and an IPv6 network contains no IPv4-mapped address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    /// The first address of the network: all bits after the prefix are
    /// zero. Never an IPv4-mapped IPv6 address.
    network: IpAddr,
    /// Not more than the bit length of `network`.
    prefix:  u8,
}

impl IpNet {
    /// The network of the first `prefix` bits of `addr`. `None` if `prefix`
    /// is more than the bit length of `addr`.
    ///
    /// A network in the IPv4-mapped range, `::ffff:a.b.c.d/(96 + n)`, is the
    /// IPv4 network `a.b.c.d/n`.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<IpNet> {
        match (addr, addr.to_canonical(), prefix.checked_sub(IPV4_MAPPED_PREFIX)) {
            (IpAddr::V6(_), v4 @ IpAddr::V4(_), Some(v4_prefix)) => IpNet::new(v4, v4_prefix),
            _ => mask(addr, prefix).map(|network| IpNet { network, prefix }),
        }
    }

    /// True if `ip` is in this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        // `mask` keeps the address family: an IPv4 address is not equal to
        // an IPv6 network, and the reverse.
        mask(ip.to_canonical(), self.prefix) == Some(self.network)
    }
}

/// The bit length of `addr`.
fn bit_len(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// `addr` with all bits after the first `prefix` bits set to zero. `None` if
/// `prefix` is more than the bit length of `addr`.
fn mask(addr: IpAddr, prefix: u8) -> Option<IpAddr> {
    let host_bits = u32::from(bit_len(addr).checked_sub(prefix)?);
    // `checked_shl` is `None` for a shift by the full bit length (prefix 0).
    // All bits are then host bits.
    Some(match addr {
        IpAddr::V4(v4) => {
            let netmask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from_bits(v4.to_bits() & netmask))
        },
        IpAddr::V6(v6) => {
            let netmask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & netmask))
        },
    })
}

impl FromStr for IpNet {
    type Err = String;

    /// Parses `ADDR` or `ADDR/PREFIX`, for example `::1` or `10.0.0.0/8`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = |reason: &dyn fmt::Display| format!("{:?}: {}", s, reason);
        let (addr, prefix) = match s.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (s, None),
        };
        let addr = addr.parse::<IpAddr>().map_err(|e| invalid(&e))?;
        let max_prefix = bit_len(addr);
        let prefix = match prefix {
            None => max_prefix,
            // `u8::from_str` also accepts a sign. Digits that overflow are
            // also more than the bit length.
            Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
                digits.parse().unwrap_or(u8::MAX)
            },
            Some(_) => return Err(invalid(&"prefix must be a decimal number")),
        };
        IpNet::new(addr, prefix)
            .ok_or_else(|| invalid(&format_args!("prefix must not be more than {}", max_prefix)))
    }
}

/// Formats as `ADDR/PREFIX`. A full prefix is not shown.
impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.prefix == bit_len(self.network) {
            self.network.fmt(f)
        } else {
            write!(f, "{}/{}", self.network, self.prefix)
        }
    }
}

/// A proxy that the server trusts: the server believes the headers that
/// this proxy adds to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedProxy {
    /// All hosts in a network, for example `127.0.0.1`, `10.0.0.0/8` or
    /// `fc00::/7`.
    Ip(IpNet),
    /// All peers on a Unix socket (`unix`).
    Unix,
}

impl FromStr for TrustedProxy {
    type Err = String;

    /// Parses `unix`, or an [`IpNet`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            UNIX => Ok(TrustedProxy::Unix),
            _ => s.parse().map(TrustedProxy::Ip),
        }
    }
}

impl fmt::Display for TrustedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrustedProxy::Ip(net) => net.fmt(f),
            TrustedProxy::Unix => f.write_str(UNIX),
        }
    }
}

impl<'de> Deserialize<'de> for TrustedProxy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// One hop on the path of a request: the connected peer, or an address from
/// `X-Forwarded-For`.
#[derive(Debug, Clone, Copy)]
enum Hop {
    Ip(IpAddr),
    /// A peer on a Unix socket. It has no IP address.
    Unix,
}

impl Hop {
    /// The IP address of the hop. Never an IPv4-mapped IPv6 address.
    fn ip(self) -> Option<IpAddr> {
        match self {
            Hop::Ip(ip) => Some(ip.to_canonical()),
            Hop::Unix => None,
        }
    }
}

impl From<PeerAddr> for Hop {
    fn from(peer: PeerAddr) -> Self {
        match peer {
            PeerAddr::Tcp(addr) => Hop::Ip(addr.ip()),
            PeerAddr::Unix => Hop::Unix,
        }
    }
}

impl TrustedProxy {
    /// True if `hop` is this proxy.
    fn matches(&self, hop: Hop) -> bool {
        match (self, hop) {
            (TrustedProxy::Ip(net), Hop::Ip(ip)) => net.contains(ip),
            (TrustedProxy::Unix, Hop::Unix) => true,
            (TrustedProxy::Ip(_), Hop::Unix) | (TrustedProxy::Unix, Hop::Ip(_)) => false,
        }
    }
}

/// The IP address of the client that sent the request.
///
/// The request comes through a chain of hops. The first hop is `peer`. The
/// next hops are the `X-Forwarded-For` entries, from right to left. The
/// server believes only the proxies in `trusted`. Thus the client is the
/// first hop that is not in `trusted`:
///
/// - If `peer` is not in `trusted`, the client is `peer`. The server does
///   not read `X-Forwarded-For`.
/// - If all hops are in `trusted`, the client is the last hop.
/// - The chain stops before an entry that is not an IP address. Thus the
///   result is never text that the server did not validate.
///
/// `None` if the client is a peer on a Unix socket: it has no IP address.
/// The result is never an IPv4-mapped IPv6 address.
pub fn resolve_client_ip(peer: PeerAddr, headers: &HeaderMap, trusted: &[TrustedProxy]) -> Option<IpAddr> {
    let is_trusted = |hop: &Hop| trusted.iter().any(|proxy| proxy.matches(*hop));
    let mut forwarded = forwarded_for(headers).map(Hop::Ip);
    // Only a trusted proxy tells which hop is behind it.
    let hop_behind = |hop: &Hop| is_trusted(hop).then(|| forwarded.next()).flatten();
    successors(Some(Hop::from(peer)), hop_behind)
        .last()
        .and_then(Hop::ip)
}

/// The addresses in `X-Forwarded-For`, from right to left, through all
/// header lines. Skips empty entries (for example in `a,,b`). Stops before
/// an entry that is not an IP address.
///
/// The iterator is lazy. Thus the bytes to the left of the entries that the
/// caller takes have no effect, even if they are not UTF-8.
fn forwarded_for(headers: &HeaderMap) -> impl Iterator<Item = IpAddr> + '_ {
    headers
        .get_all(X_FORWARDED_FOR)
        .iter()
        .rev()
        .flat_map(|line| line.as_bytes().rsplit(|&b| b == b','))
        // A header value has no other whitespace than space and tab.
        .map(<[u8]>::trim_ascii)
        .filter(|entry| !entry.is_empty())
        .map_while(|entry| std::str::from_utf8(entry).ok()?.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderName, HeaderValue};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap_or_else(|e| panic!("{}", e))
    }

    /// An `IpNet` with the given fields, not through `IpNet::new`.
    fn raw(network: &str, prefix: u8) -> IpNet {
        IpNet {
            network: ip(network),
            prefix,
        }
    }

    fn proxy(s: &str) -> TrustedProxy {
        s.parse().unwrap_or_else(|e| panic!("{}", e))
    }

    fn tcp(s: &str) -> PeerAddr {
        PeerAddr::Tcp(s.parse().unwrap())
    }

    /// Headers with one `X-Forwarded-For` line for each value.
    fn xff(lines: &[&[u8]]) -> HeaderMap {
        let name = HeaderName::from_static(X_FORWARDED_FOR);
        lines
            .iter()
            .map(|line| (name.clone(), HeaderValue::from_bytes(line).unwrap()))
            .collect()
    }

    /// The client of a request with one `X-Forwarded-For` line for each
    /// value in `lines`.
    fn client(peer: PeerAddr, lines: &[&str], trusted: &[&str]) -> Option<IpAddr> {
        let lines = lines.iter().map(|line| line.as_bytes()).collect::<Vec<_>>();
        let trusted = trusted.iter().copied().map(proxy).collect::<Vec<_>>();
        resolve_client_ip(peer, &xff(&lines), &trusted)
    }

    #[test]
    fn net_of_one_address_has_full_prefix() {
        assert_eq!(net("127.0.0.1"), raw("127.0.0.1", 32));
        assert_eq!(net("127.0.0.1/32"), raw("127.0.0.1", 32));
        assert_eq!(net("::1"), raw("::1", 128));
        assert_eq!(net("::1/128"), raw("::1", 128));
    }

    #[test]
    fn net_has_zero_host_bits() {
        assert_eq!(net("10.0.0.0/8"), raw("10.0.0.0", 8));
        assert_eq!(net("10.1.2.3/8"), raw("10.0.0.0", 8));
        assert_eq!(net("192.0.2.255/25"), raw("192.0.2.128", 25));
        assert_eq!(net("1.2.3.4/0"), raw("0.0.0.0", 0));
        assert_eq!(net("fdff::1/7"), raw("fc00::", 7));
        assert_eq!(net("2001:db8::1/0"), raw("::", 0));
        // The prefix length and the address family are parts of the network.
        assert_ne!(net("10.0.0.0/8"), net("10.0.0.0/9"));
        assert_ne!(net("0.0.0.0/0"), net("::/0"));
    }

    #[test]
    fn net_keeps_its_invariants_for_all_prefixes() {
        let ones = [
            ip("255.255.255.255"),
            ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ip("::ffff:255.255.255.255"),
        ];
        for addr in ones {
            for prefix in 0..=u8::MAX {
                let Some(net) = IpNet::new(addr, prefix) else {
                    assert!(prefix > bit_len(addr), "{}/{}", addr, prefix);
                    continue;
                };
                assert!(prefix <= bit_len(addr), "{}/{}", addr, prefix);
                assert!(net.prefix <= bit_len(net.network), "{}", net);
                assert_eq!(mask(net.network, net.prefix), Some(net.network), "{}", net);
                assert_eq!(net.network, net.network.to_canonical(), "{}", net);
                assert_eq!(net.to_string().parse(), Ok(net));
            }
        }
    }

    #[test]
    fn net_rejects_bad_input() {
        let bad = [
            "",
            "localhost",
            " 127.0.0.1",
            "127.0.0.1 ",
            "127.0.0.1:80",
            "[::1]",
            "10.0.0/8",
            "x10.0.0.0/8",
            "/8",
            // Prefix is not a decimal number.
            "10.0.0.0/",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0.0/eight",
            "10.0.0.0/8 ",
            "10.0.0.0/ 8",
            "10.0.0.0/8/8",
            // Prefix is more than the bit length.
            "10.0.0.0/33",
            "10.0.0.0/256",
            "10.0.0.0/99999999999",
            "::/129",
            "::ffff:10.0.0.0/129",
        ];
        for s in bad {
            assert!(s.parse::<IpNet>().is_err(), "{:?}", s);
        }
    }

    #[test]
    fn net_error_shows_input_and_reason() {
        let err = |s: &str| s.parse::<IpNet>().unwrap_err();
        assert_eq!(
            err("10.0.0.0/33"),
            r#""10.0.0.0/33": prefix must not be more than 32"#
        );
        assert_eq!(err("::/129"), r#""::/129": prefix must not be more than 128"#);
        assert_eq!(
            err("10.0.0.0/+8"),
            r#""10.0.0.0/+8": prefix must be a decimal number"#
        );
        assert!(err("localhost").starts_with(r#""localhost": "#));
    }

    #[test]
    fn net_display_omits_full_prefix() {
        let cases = [
            "127.0.0.1",
            "::1",
            "10.0.0.0/8",
            "192.0.2.6/31",
            "fc00::/7",
            "2001:db8::/127",
            "0.0.0.0/0",
            "::/0",
        ];
        for s in cases {
            assert_eq!(net(s).to_string(), s);
        }
        assert_eq!(net("192.0.2.7/32").to_string(), "192.0.2.7");
        assert_eq!(net("2001:db8::1/128").to_string(), "2001:db8::1");
        assert_eq!(net("10.9.8.7/8").to_string(), "10.0.0.0/8");
    }

    #[test]
    fn net_contains_addresses_with_its_prefix() {
        assert!(net("127.0.0.1").contains(ip("127.0.0.1")));
        assert!(!net("127.0.0.1").contains(ip("127.0.0.2")));
        assert!(net("10.0.0.0/8").contains(ip("10.255.0.1")));
        assert!(!net("10.0.0.0/8").contains(ip("11.0.0.1")));
        assert!(net("192.0.2.128/25").contains(ip("192.0.2.128")));
        assert!(!net("192.0.2.128/25").contains(ip("192.0.2.127")));
        assert!(net("0.0.0.0/0").contains(ip("203.0.113.5")));
        assert!(net("::1").contains(ip("::1")));
        assert!(!net("::1").contains(ip("::2")));
        assert!(net("fc00::/7").contains(ip("fd12::1")));
        assert!(!net("fc00::/7").contains(ip("fe80::1")));
        assert!(net("::/0").contains(ip("2001:db8::1")));
    }

    #[test]
    fn net_contains_no_address_of_the_other_family() {
        assert!(!net("0.0.0.0/0").contains(ip("::")));
        assert!(!net("0.0.0.0/0").contains(ip("::1")));
        assert!(!net("::/0").contains(ip("0.0.0.0")));
        assert!(!net("::/0").contains(ip("10.0.0.1")));
        // The same bits, in the other family.
        assert!(!net("0.0.0.1").contains(ip("::1")));
        assert!(!net("::1").contains(ip("0.0.0.1")));
        // `::a.b.c.d` is not IPv4-mapped: it is an IPv6 address.
        assert!(!net("10.0.0.0/8").contains(ip("::10.1.2.3")));
        assert!(net("::/96").contains(ip("::10.1.2.3")));
    }

    #[test]
    fn ipv4_mapped_net_is_ipv4_net() {
        assert_eq!(net("::ffff:127.0.0.1"), raw("127.0.0.1", 32));
        assert_eq!(net("::ffff:127.0.0.1/128"), net("127.0.0.1"));
        assert_eq!(net("::ffff:7f00:1"), net("127.0.0.1"));
        assert_eq!(net("::ffff:10.1.2.3/104"), raw("10.0.0.0", 8));
        assert_eq!(net("::ffff:0:0/96"), raw("0.0.0.0", 0));
        assert_eq!(net("::ffff:10.1.2.3/104").to_string(), "10.0.0.0/8");
        assert_eq!(net("::ffff:127.0.0.1").to_string(), "127.0.0.1");

        // A shorter prefix is not in the IPv4-mapped range: it is an IPv6
        // network. It contains no IPv4 address.
        assert_eq!(net("::ffff:10.1.2.3/95"), raw("::fffe:0:0", 95));
        assert_eq!(net("::ffff:10.1.2.3/80"), raw("::", 80));
        assert!(net("::ffff:10.1.2.3/95").contains(ip("::fffe:10.1.2.3")));
        assert!(!net("::ffff:10.1.2.3/95").contains(ip("::ffff:10.1.2.3")));
        assert!(!net("::ffff:10.1.2.3/95").contains(ip("10.1.2.3")));
    }

    #[test]
    fn ipv4_mapped_address_is_ipv4_address() {
        // An IPv4 network contains its addresses in the two notations.
        assert!(net("127.0.0.1").contains(ip("::ffff:127.0.0.1")));
        assert!(!net("127.0.0.1").contains(ip("::ffff:127.0.0.2")));
        assert!(net("10.0.0.0/8").contains(ip("::ffff:10.1.2.3")));
        assert!(!net("10.0.0.0/8").contains(ip("::ffff:11.1.2.3")));
        assert!(net("0.0.0.0/0").contains(ip("::ffff:203.0.113.5")));
        // The notation of the network has no effect.
        assert!(net("::ffff:127.0.0.1").contains(ip("127.0.0.1")));
        assert!(net("::ffff:10.0.0.0/104").contains(ip("10.1.2.3")));
        assert!(net("::ffff:10.0.0.0/104").contains(ip("::ffff:10.1.2.3")));
        assert!(net("::ffff:0:0/96").contains(ip("192.0.2.1")));
        // An IPv6 network contains no IPv4-mapped address.
        assert!(!net("::/0").contains(ip("::ffff:127.0.0.1")));
        assert!(!net("::/80").contains(ip("::ffff:127.0.0.1")));
    }

    #[test]
    fn trusted_proxy_parses_unix_or_net() {
        assert_eq!(proxy("unix"), TrustedProxy::Unix);
        assert_eq!(proxy("127.0.0.1"), TrustedProxy::Ip(net("127.0.0.1")));
        assert_eq!(proxy("fc00::/7"), TrustedProxy::Ip(net("fc00::/7")));
        assert_eq!(proxy("::ffff:10.1.2.3/104"), TrustedProxy::Ip(net("10.0.0.0/8")));
        for s in ["127.0.0.1", "10.0.0.0/8", "::1", "fc00::/7", "unix"] {
            assert_eq!(proxy(s).to_string(), s);
        }
        for bad in ["", "UNIX", "unix/", "unix/32", " unix", "localhost"] {
            assert!(bad.parse::<TrustedProxy>().is_err(), "{:?}", bad);
        }
        assert_eq!(
            "10.0.0.0/33".parse::<TrustedProxy>().unwrap_err(),
            r#""10.0.0.0/33": prefix must not be more than 32"#
        );
    }

    #[test]
    fn trusted_proxy_matches_hop_of_its_kind() {
        let matches = |s: &str, peer: PeerAddr| proxy(s).matches(Hop::from(peer));
        assert!(matches("unix", PeerAddr::Unix));
        assert!(!matches("unix", tcp("127.0.0.1:80")));
        assert!(!matches("127.0.0.1", PeerAddr::Unix));
        assert!(!matches("0.0.0.0/0", PeerAddr::Unix));
        assert!(!matches("::/0", PeerAddr::Unix));
        assert!(matches("::1", tcp("[::1]:80")));
        assert!(matches("10.0.0.0/8", tcp("10.1.2.3:80")));
        assert!(!matches("10.0.0.0/8", tcp("11.1.2.3:80")));
        assert!(matches("10.0.0.0/8", tcp("[::ffff:10.1.2.3]:80")));
    }

    #[test]
    fn untrusted_peer_is_the_client() {
        let lines = ["1.1.1.1"];
        let trusted = ["10.0.0.0/8"];
        assert_eq!(
            client(tcp("192.0.2.1:80"), &lines, &trusted),
            Some(ip("192.0.2.1"))
        );
        assert_eq!(
            client(tcp("[2001:db8::1]:80"), &lines, &trusted),
            Some(ip("2001:db8::1"))
        );
        assert_eq!(client(PeerAddr::Unix, &lines, &trusted), None);
        // No peer is trusted by default, not even a local one.
        assert_eq!(client(tcp("127.0.0.1:80"), &lines, &[]), Some(ip("127.0.0.1")));
        assert_eq!(client(tcp("[::1]:80"), &lines, &[]), Some(ip("::1")));
        assert_eq!(client(PeerAddr::Unix, &lines, &[]), None);
        // `unix` trusts no TCP peer, and a network trusts no Unix peer.
        assert_eq!(
            client(tcp("127.0.0.1:80"), &lines, &["unix"]),
            Some(ip("127.0.0.1"))
        );
        assert_eq!(client(PeerAddr::Unix, &lines, &["0.0.0.0/0", "::/0"]), None);
    }

    #[test]
    fn trusted_peer_ignores_spoofed_entries() {
        let lines = ["1.1.1.1, 203.0.113.5"];
        assert_eq!(
            client(tcp("127.0.0.1:80"), &lines, &["127.0.0.1"]),
            Some(ip("203.0.113.5"))
        );
        assert_eq!(client(PeerAddr::Unix, &lines, &["unix"]), Some(ip("203.0.113.5")));
    }

    #[test]
    fn client_is_first_hop_that_is_not_trusted() {
        let trusted = ["127.0.0.1", "10.0.0.0/8"];
        assert_eq!(
            client(tcp("127.0.0.1:80"), &["1.1.1.1, 203.0.113.5, 10.0.0.2"], &trusted),
            Some(ip("203.0.113.5"))
        );
        assert_eq!(
            client(
                tcp("127.0.0.1:80"),
                &["10.0.0.9, 2001:db8::7, 10.0.0.3, 10.0.0.2"],
                &trusted
            ),
            Some(ip("2001:db8::7"))
        );
    }

    #[test]
    fn hops_continue_through_all_header_lines() {
        let trusted = ["unix", "10.0.0.0/8"];
        assert_eq!(
            client(
                PeerAddr::Unix,
                &["1.1.1.1, 203.0.113.5", "10.0.0.2,,", " 10.0.0.3 "],
                &trusted
            ),
            Some(ip("203.0.113.5"))
        );
        assert_eq!(
            client(PeerAddr::Unix, &["203.0.113.5", "198.51.100.1"], &trusted),
            Some(ip("198.51.100.1"))
        );
    }

    #[test]
    fn last_hop_is_the_client_if_all_hops_are_trusted() {
        let trusted = ["unix", "10.0.0.0/8"];
        assert_eq!(
            client(PeerAddr::Unix, &["10.0.0.3, 10.0.0.2", "10.0.0.1"], &trusted),
            Some(ip("10.0.0.3"))
        );
    }

    #[test]
    fn peer_is_the_client_without_entries() {
        let trusted = ["unix", "127.0.0.1"];
        let no_entries: [&[&str]; 4] = [&[], &[""], &[" , ,"], &["\t", ","]];
        for lines in no_entries {
            assert_eq!(client(PeerAddr::Unix, lines, &trusted), None);
            assert_eq!(
                client(tcp("127.0.0.1:80"), lines, &trusted),
                Some(ip("127.0.0.1"))
            );
        }
    }

    #[test]
    fn entries_can_have_spaces_and_tabs() {
        let trusted = ["unix", "10.0.0.0/8"];
        assert_eq!(
            client(PeerAddr::Unix, &["\t203.0.113.5\t,\t10.0.0.2 "], &trusted),
            Some(ip("203.0.113.5"))
        );
        assert_eq!(
            client(PeerAddr::Unix, &["203.0.113.5 , ,, 10.0.0.2,"], &trusted),
            Some(ip("203.0.113.5"))
        );
    }

    #[test]
    fn chain_stops_before_entry_that_is_not_an_ip_address() {
        let trusted = ["unix", "10.0.0.0/8"];
        let unix = |lines: &[&str]| client(PeerAddr::Unix, lines, &trusted);
        // The last hop before the bad entry is a trusted proxy.
        assert_eq!(unix(&["203.0.113.5, evil, 10.0.0.2"]), Some(ip("10.0.0.2")));
        assert_eq!(unix(&["203.0.113.5", "evil", "10.0.0.2"]), Some(ip("10.0.0.2")));
        // The last hop before the bad entry is the peer.
        assert_eq!(unix(&["203.0.113.5, 10.0.0.2 evil"]), None);
        assert_eq!(unix(&["203.0.113.5", "unknown"]), None);
        assert_eq!(unix(&["198.51.100.1, 203.0.113.5:443"]), None);
        assert_eq!(unix(&["198.51.100.1, [2001:db8::1]"]), None);
        assert_eq!(
            client(tcp("10.0.0.1:80"), &["1.2.3.4, x"], &trusted),
            Some(ip("10.0.0.1"))
        );
    }

    #[test]
    fn entry_that_is_not_utf8_stops_the_chain() {
        let trusted = [proxy("unix"), proxy("10.0.0.0/8")];
        let headers = xff(&[b"203.0.113.5", b"\xff10.0.0.9", b"10.0.0.2"]);
        assert_eq!(
            resolve_client_ip(PeerAddr::Unix, &headers, &trusted),
            Some(ip("10.0.0.2"))
        );
    }

    #[test]
    fn bytes_left_of_the_client_have_no_effect() {
        let trusted = [proxy("unix"), proxy("10.0.0.0/8")];
        let headers = xff(&[b"\x80, evil", b"\xff, 203.0.113.5, 10.0.0.2"]);
        assert_eq!(
            resolve_client_ip(PeerAddr::Unix, &headers, &trusted),
            Some(ip("203.0.113.5"))
        );
    }

    #[test]
    fn ipv4_mapped_hops_are_ipv4_hops() {
        // The peer: trusted as an IPv4 proxy, and reported as IPv4.
        assert_eq!(
            client(tcp("[::ffff:10.0.0.1]:80"), &["203.0.113.5"], &["10.0.0.0/8"]),
            Some(ip("203.0.113.5"))
        );
        assert_eq!(
            client(tcp("[::ffff:192.0.2.1]:80"), &["203.0.113.5"], &["::/0"]),
            Some(ip("192.0.2.1"))
        );
        // The entries.
        let trusted = ["127.0.0.1", "10.0.0.0/8"];
        assert_eq!(
            client(
                tcp("127.0.0.1:80"),
                &["1.1.1.1, ::ffff:203.0.113.5, ::ffff:10.0.0.2"],
                &trusted
            ),
            Some(ip("203.0.113.5"))
        );
        assert_eq!(
            client(tcp("127.0.0.1:80"), &["::ffff:10.0.0.3, 10.0.0.2"], &trusted),
            Some(ip("10.0.0.3"))
        );
        // The trusted proxies.
        assert_eq!(
            client(
                tcp("10.0.0.1:80"),
                &["203.0.113.5, 10.0.0.2"],
                &["::ffff:10.0.0.0/104"]
            ),
            Some(ip("203.0.113.5"))
        );
    }
}
