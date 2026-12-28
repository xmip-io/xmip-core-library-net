//! A network in prefix notation, and whether an address falls inside it.
//!
//! `10.0.0.0/8`, `192.0.2.0/24`, `2001:db8::/32`, or a bare address for the
//! one-host network. Standard library addresses; the arithmetic is a mask.
//! A trusted-proxy list and an authorization rule are both written in it.
//!
//! An IPv4 address carried in IPv6 (`::ffff:10.1.2.3`, RFC 4291 section
//! 2.5.5.2), which is how a listener on both families sees an IPv4 caller, is
//! the IPv4 address it carries, in a network and in what is held to it.

use std::fmt;
use std::net::IpAddr;

use crate::NetError;

/// The bits before the IPv4 address in an IPv6 one that carries it.
const MAPPED_PREFIX: u8 = 96;

/// A range of addresses, as a prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    /// `address/prefix`, or a bare address.
    ///
    /// # Errors
    ///
    /// When the address does not parse or the prefix is longer than the
    /// address family allows.
    pub fn parse(text: &str) -> Result<Self, NetError> {
        let text = text.trim();
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };

        #[expect(
            clippy::map_err_ignore,
            reason = "an AddrParseError says only that the syntax is wrong, which the refusal says"
        )]
        let address: IpAddr = address
            .parse()
            .map_err(|_| NetError::new(format!("'{text}' is not a network as address/prefix")))?;
        let widest = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => widest,
            Some(prefix) => prefix
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= widest)
                .ok_or_else(|| {
                    NetError::new(format!("'{text}' has a prefix longer than {widest} bits"))
                })?,
        };

        // The IPv4 networks written in IPv6 are those under `::ffff:0:0/96`.
        let carried = prefix
            .checked_sub(MAPPED_PREFIX)
            .map(|prefix| (address.to_canonical(), prefix))
            .filter(|(carried, _)| carried.is_ipv4());
        let (address, prefix) = carried.unwrap_or((address, prefix));
        Ok(Self { address, prefix })
    }

    /// Whether an address is inside this network. An address of the other
    /// family never is; an IPv4 address carried in IPv6 is of IPv4's.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        // The high `prefix` bits, set: the shift by the full width that
        // `prefix == 0` asks for is no shift there is, and leaves none set.
        let host_bits = |width: u32| width.saturating_sub(u32::from(self.prefix));
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = u32::MAX.checked_shl(host_bits(32)).unwrap_or(0);
                (u32::from(network) & mask) == (u32::from(address) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = u128::MAX.checked_shl(host_bits(128)).unwrap_or(0);
                (u128::from(network) & mask) == (u128::from(address) & mask)
            }
            _ => false,
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn network(text: &str) -> Network {
        Network::parse(text).expect("the network should parse")
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("the address should be known")
    }

    #[test]
    fn a_v4_prefix_contains_its_hosts_and_nothing_else() {
        let lan = network("192.0.2.0/24");

        assert!(lan.contains(address("192.0.2.77")));
        assert!(!lan.contains(address("192.0.3.1")));
        assert!(!lan.contains(address("2001:db8::1")), "other family");
        assert!(network("0.0.0.0/0").contains(address("8.8.8.8")));
        assert!(
            network("10.1.2.3").contains(address("10.1.2.3")),
            "one host"
        );
        assert!(!network("10.1.2.3").contains(address("10.1.2.4")));
    }

    #[test]
    fn an_ipv4_address_carried_in_ipv6_is_the_ipv4_address_on_either_side() {
        let lan = network("10.0.0.0/8");
        assert!(lan.contains(address("::ffff:10.1.2.3")));
        assert!(!lan.contains(address("::ffff:11.1.2.3")));
        assert!(!lan.contains(address("::10.1.2.3")), "not a mapped one");
        for written in ["::ffff:10.0.0.0/104", "::ffff:10.1.2.3"] {
            let mapped = network(written);
            assert!(mapped.contains(address("10.1.2.3")), "{written}");
            assert!(mapped.contains(address("::ffff:10.1.2.3")), "{written}");
            assert!(!mapped.contains(address("11.1.2.3")), "{written}");
        }
        assert_eq!(network("::ffff:0:0/96").to_string(), "0.0.0.0/0");
        assert!(!network("::/0").contains(address("::ffff:10.1.2.3")));
    }

    #[test]
    fn a_v6_prefix_masks_the_full_width() {
        let documentation = network("2001:db8::/32");

        assert!(documentation.contains(address("2001:db8:1::1")));
        assert!(!documentation.contains(address("2001:db9::1")));
        assert!(network("::/0").contains(address("fe80::1")));
        assert_eq!(documentation.to_string(), "2001:db8::/32");
    }

    #[test]
    fn a_prefix_too_long_for_the_family_is_refused() {
        assert_matches!(Network::parse("10.0.0.0/33"), Err(_));
        assert_matches!(Network::parse("2001:db8::/129"), Err(_));
        assert_matches!(Network::parse("party-x.example"), Err(_));
    }
}
