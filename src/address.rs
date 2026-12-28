//! An address as a transport writes it.

use std::net::{IpAddr, SocketAddr};

use crate::NetError;

/// Read an address as a transport writes it: bare, with a port, or an IPv6
/// address in brackets with or without one. An IPv4 address carried in IPv6,
/// as a listener on both families sees an IPv4 caller, is read as IPv4.
///
/// # Errors
///
/// Where the text is none of those.
pub fn parse(text: &str) -> Result<IpAddr, NetError> {
    let text = text.trim();

    if let Ok(address) = text.parse::<IpAddr>() {
        return Ok(address.to_canonical());
    }
    if let Ok(socket) = text.parse::<SocketAddr>() {
        return Ok(socket.ip().to_canonical());
    }
    if let Some(inner) = text.strip_circumfix('[', ']')
        && let Ok(address) = inner.parse::<IpAddr>()
    {
        return Ok(address.to_canonical());
    }

    Err(NetError::new(format!(
        "the peer address {text:?} is not an IP address"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_read_bare_with_a_port_and_in_brackets() {
        let four: IpAddr = "192.0.2.10".parse().expect("the IPv4 address should parse");
        let six: IpAddr = "2001:db8::1"
            .parse()
            .expect("the IPv6 address should parse");

        assert_eq!(
            parse("192.0.2.10").expect("the bare form should parse"),
            four
        );
        assert_eq!(
            parse(" 192.0.2.10:4711 ").expect("the form with a port should parse"),
            four
        );
        assert_eq!(
            parse("2001:db8::1").expect("the bare form should parse"),
            six
        );
        assert_eq!(
            parse("[2001:db8::1]").expect("the bracketed form should parse"),
            six
        );
        assert_eq!(
            parse("[2001:db8::1]:443").expect("the form with a port should parse"),
            six
        );
    }

    #[test]
    fn an_ipv4_address_carried_in_ipv6_is_read_as_ipv4_in_every_form() {
        for text in [
            "::ffff:192.0.2.10",
            "[::ffff:192.0.2.10]",
            "[::ffff:192.0.2.10]:4711",
        ] {
            let read = parse(text).expect("the form should parse");
            assert_eq!(read.to_string(), "192.0.2.10", "{text}");
        }
    }

    #[test]
    fn text_that_is_no_address_is_refused_and_named() {
        let error = parse("not-an-address").expect_err("the call should be refused");
        assert!(error.message.contains("not-an-address"), "{error}");
    }
}
