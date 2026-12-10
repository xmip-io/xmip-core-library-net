//! What a connection a node accepted is for, where a reverse proxy or a
//! load balancer the cluster trusts stands in front of it and says so
//! (ADR-0079): the PROXY protocol's header before its first byte, or the
//! `Forwarded` or `X-Forwarded-For` header of the request it relays.
//!
//! The rule is a [`Front`] the node lends the process as it starts
//! ([`front_by`]), from the trusted proxies its configuration declares
//! once; the proxy library implements it. Until one is lent, a
//! connection's peer is its socket's ([`fronted`]) and no address is a
//! trusted proxy ([`tells`]). The transport reads the PROXY protocol here;
//! the ip identifier reads a header from the same declaration.

use std::fmt;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, PoisonError, RwLock};

use crate::NetError;

/// How a trusted proxy says whom a connection is for. Public and open to
/// extension (`#[non_exhaustive]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Tells {
    /// The `Forwarded` header, RFC 7239.
    Forwarded,
    /// The `X-Forwarded-For` header.
    XForwardedFor,
    /// The PROXY protocol v2 header, before the connection's first byte.
    ProxyProtocol,
}

impl Tells {
    /// Every one, in the order a configuration lists them.
    pub const ALL: [Self; 3] = [Self::Forwarded, Self::XForwardedFor, Self::ProxyProtocol];

    /// Its word, as a configuration and the evidence write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Forwarded => "forwarded",
            Self::XForwardedFor => "x-forwarded-for",
            Self::ProxyProtocol => "proxy-protocol",
        }
    }

    /// The one `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|tells| tells.word() == word)
    }
}

impl fmt::Display for Tells {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Whom an accepted connection is for. Implemented by the proxy library;
/// open to any module that reads another proxy's word.
pub trait Front: Send + Sync {
    /// The far end the connection `stream`, accepted from `peer`, is for:
    /// what a proxy trusted to say so by the PROXY protocol says, read off
    /// `stream` before anything else is, and no further; `peer` where
    /// `peer` is no such proxy.
    ///
    /// # Errors
    /// Where a trusted proxy's word is not there or not one: the
    /// connection is refused, never taken as the proxy's own.
    fn front(&self, stream: &mut TcpStream, peer: SocketAddr) -> Result<SocketAddr, NetError>;

    /// How the trusted proxy at `address` says whom a connection is for;
    /// `None` where `address` is no trusted proxy.
    fn tells(&self, address: IpAddr) -> Option<Tells>;
}

/// What every connection this process accepts is read by.
static FRONTING: RwLock<Option<Arc<dyn Front>>> = RwLock::new(None);

/// Every connection this process accepts from now on is read by `front`;
/// none, taken as its socket's peer. The node lends it as it starts.
pub fn front_by(front: Option<Arc<dyn Front>>) {
    *FRONTING.write().unwrap_or_else(PoisonError::into_inner) = front;
}

fn lent() -> Option<Arc<dyn Front>> {
    FRONTING
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// The far end `stream`, accepted from `peer`, is for, as the process's
/// [`Front`] reads it; `peer` where none is lent.
///
/// # Errors
/// The [`Front`]'s: a trusted proxy whose word is not there.
pub fn fronted(stream: &mut TcpStream, peer: SocketAddr) -> Result<SocketAddr, NetError> {
    match lent() {
        Some(lent) => lent.front(stream, peer),
        None => Ok(peer),
    }
}

/// How the trusted proxy at `address` says whom a connection is for, as
/// the process's [`Front`] declares it; `None` where none is lent.
#[must_use]
pub fn tells(address: IpAddr) -> Option<Tells> {
    lent().and_then(|lent| lent.tells(address))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Reads a two-byte port off a connection from loopback, as a proxy's
    /// word, and says it is for 192.0.2.1 at that port.
    struct Ported;

    impl Front for Ported {
        fn front(&self, stream: &mut TcpStream, peer: SocketAddr) -> Result<SocketAddr, NetError> {
            if !peer.ip().is_loopback() {
                return Ok(peer);
            }
            let mut port = [0u8; 2];
            stream
                .read_exact(&mut port)
                .map_err(|failed| NetError::from_io("reading the word", &failed))?;
            Ok(SocketAddr::from(([192, 0, 2, 1], u16::from_be_bytes(port))))
        }

        fn tells(&self, address: IpAddr) -> Option<Tells> {
            address.is_loopback().then_some(Tells::ProxyProtocol)
        }
    }

    #[test]
    fn a_lent_front_says_whom_a_connection_is_for_and_none_leaves_the_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let mut client = TcpStream::connect(address).expect("connect");
        client.write_all(&4711u16.to_be_bytes()).expect("word");
        let (mut accepted, peer) = listener.accept().expect("accept");
        assert_eq!(fronted(&mut accepted, peer).expect("unlent"), peer);
        assert_eq!(tells(peer.ip()), None, "unlent, no proxy is trusted");
        front_by(Some(Arc::new(Ported)));
        let said = fronted(&mut accepted, peer).expect("lent");
        let told = tells(peer.ip());
        front_by(None);
        assert_eq!(said, SocketAddr::from(([192, 0, 2, 1], 4711)));
        assert_eq!(told, Some(Tells::ProxyProtocol));
    }

    #[test]
    fn every_way_of_telling_reads_back_from_its_word() {
        for tells in Tells::ALL {
            assert_eq!(Tells::of(tells.word()), Some(tells));
        }
        assert_eq!(Tells::of("Forwarded"), None, "words are lower case");
    }
}
