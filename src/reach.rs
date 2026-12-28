//! A crossing's dial: the one way a node reaches a far end outside its
//! cluster, within the infrastructure's proxy settings (ADR-0079; the
//! owner, 2026-12-09: *Xmip may reach, but firewall and proxy settings make
//! the rules for reach of Xmip*).
//!
//! The rule is a [`Reach`] the node lends the process as it starts, as it
//! lends its `[tuning]` ([`reach_by`]): it routes a far end through the
//! proxy the settings name, or lets [`reach`] connect it directly. This
//! crate holds the seam and knows no proxy; the proxy library implements
//! it, and whoever composes hands it in (ADR-0068). Until one is lent, and
//! for a target that names no port, [`reach`] is [`crate::connect`].
//!
//! A crossing's dial, never every connect: the cluster's own planes —
//! Xmip Storage, the operate listeners, a node's sync — stay inside the
//! cluster, where no proxy stands, as no firewall does, and call
//! [`crate::connect`] themselves.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use crate::{NetError, authority, connect};

/// How a far end is reached: through the proxy the infrastructure's
/// settings route it through, or directly. Implemented by the proxy
/// library; open to any module that reaches another way.
pub trait Reach: Send + Sync {
    /// A connection to `host` at `port` within `timeout`, through the proxy
    /// the settings route it through, its tunnel opened, so every byte
    /// written is the far end's; `None` where the settings route it
    /// directly, which [`reach`] then connects.
    fn reach(
        &self,
        host: &str,
        port: u16,
        timeout: Option<Duration>,
    ) -> Option<Result<TcpStream, NetError>>;
}

/// What every crossing of this process is reached by.
static REACHING: RwLock<Option<Arc<dyn Reach>>> = RwLock::new(None);

/// Every crossing this process makes from now on is reached by `reach`;
/// none, directly. The node lends it as it starts, from its proxy settings.
pub fn reach_by(reach: Option<Arc<dyn Reach>>) {
    *REACHING.write().unwrap_or_else(PoisonError::into_inner) = reach;
}

/// The far end `target`, `host:port`, reached within `timeout` as the
/// process's [`Reach`] routes it: through a proxy's tunnel, or directly by
/// [`crate::connect`], with `timeout` on the connection's reads and writes
/// either way. This machine ([`authority::names_loopback`]) is reached directly
/// and at a loopback address alone, never through a proxy.
///
/// # Errors
/// [`crate::connect`]'s, or the proxy's: unreachable, or refusing the
/// tunnel, a refusal keeping the kind `ConnectionRefused`.
pub fn reach(target: &str, timeout: Option<Duration>) -> Result<TcpStream, NetError> {
    let read = authority::parse(target);
    if read.is_ok_and(|(host, _)| authority::names_loopback(host)) {
        return on_this_machine(target, timeout);
    }
    let lent = REACHING
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(lent) = lent
        && let Ok((host, Some(port))) = authority::parse(target)
        && let Some(reached) = lent.reach(host, port, timeout)
    {
        return reached;
    }
    connect(target, timeout)
}

/// `target`, which names this machine, connected at a loopback address of
/// it: whatever a hosts file or a name server says `localhost` is, what goes
/// to it stays here.
fn on_this_machine(target: &str, timeout: Option<Duration>) -> Result<TcpStream, NetError> {
    let here: Vec<SocketAddr> = target
        .to_socket_addrs()
        .map_err(|failed| NetError::from_io("resolving the peer", &failed))?
        .filter(|address| address.ip().is_loopback())
        .collect();
    connect(&here[..], timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// Routes one host through a listener of its own and every other
    /// directly, and says what it was asked.
    struct Routing {
        through: String,
        proxy: String,
        asked: Mutex<Vec<(String, u16)>>,
    }

    impl Reach for Routing {
        fn reach(
            &self,
            host: &str,
            port: u16,
            timeout: Option<Duration>,
        ) -> Option<Result<TcpStream, NetError>> {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((host.to_string(), port));
            (host == self.through).then(|| connect(self.proxy.as_str(), timeout))
        }
    }

    #[test]
    fn a_lent_reach_routes_a_crossing_and_the_rest_connect_directly() {
        let proxy = TcpListener::bind("127.0.0.1:0").expect("proxy");
        let direct = TcpListener::bind("127.0.0.1:0").expect("direct");
        let routing = Arc::new(Routing {
            through: "far.example".to_string(),
            proxy: proxy.local_addr().expect("address").to_string(),
            asked: Mutex::new(Vec::new()),
        });
        reach_by(Some(Arc::<Routing>::clone(&routing)));
        let within = Some(Duration::from_secs(5));
        let tunneled = reach("far.example:443", within).expect("through the proxy");
        assert_eq!(tunneled.peer_addr().ok(), proxy.local_addr().ok());
        let reached = reach(&direct.local_addr().expect("address").to_string(), within);
        assert_eq!(
            reached.expect("direct").peer_addr().ok(),
            direct.local_addr().ok()
        );
        assert!(
            reach("far.example", within).is_err(),
            "no port: connected, unresolvable"
        );
        reach_by(None);
        let unlent = reach(&direct.local_addr().expect("address").to_string(), within);
        assert!(unlent.is_ok(), "nothing lent: connected directly");
        let asked = routing
            .asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(
            asked,
            [("far.example".to_string(), 443)],
            "routed while lent, a portless target and this machine never"
        );
    }
}
