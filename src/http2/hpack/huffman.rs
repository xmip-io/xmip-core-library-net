//! The Huffman coding of RFC 7541 section 5.2 over the code of Appendix B:
//! a string packed most significant bit first and padded with the high bits
//! of `EOS`, and unpacked by walking the code's tree.

use std::sync::LazyLock;

use super::code::{CODES, EOS};
use crate::http2::error::Violation;

/// The octets `input` takes once encoded, without encoding it.
#[must_use]
pub fn encoded_len(input: &[u8]) -> usize {
    let bits: usize = input
        .iter()
        .map(|&octet| usize::from(code_of(octet).1))
        .sum();
    bits.div_ceil(8)
}

/// Append `input`, encoded.
pub fn encode(input: &[u8], out: &mut Vec<u8>) {
    // At most seven bits wait between octets, so a code of thirty bits
    // shifted in never pushes one still waiting past the 64.
    let mut pending: u64 = 0;
    let mut held = 0u32;
    for &octet in input {
        let (code, bits) = code_of(octet);
        pending = pending.wrapping_shl(u32::from(bits)) | u64::from(code);
        held = held.saturating_add(u32::from(bits));
        while let Some(left) = held.checked_sub(8) {
            held = left;
            out.push(low_octet(pending.wrapping_shr(held)));
        }
    }
    if held > 0 {
        // The padding is the most significant bits of EOS: all ones.
        let pad = 8u32.saturating_sub(held);
        out.push(low_octet(
            pending.wrapping_shl(pad) | 0xff_u64.wrapping_shr(held),
        ));
    }
}

/// The code of `octet`, aligned to its least significant bit, and its
/// length in bits.
fn code_of(octet: u8) -> (u32, u8) {
    CODES.get(usize::from(octet)).copied().unwrap_or_default()
}

/// `input`, decoded.
///
/// # Errors
///
/// A `COMPRESSION_ERROR` where the input holds `EOS`, a code that is not
/// one, or padding longer than seven bits or not the high bits of `EOS`
/// (section 5.2).
pub fn decode(input: &[u8]) -> Result<Vec<u8>, Violation> {
    let tree = tree();
    let mut out = Vec::with_capacity(input.len().saturating_mul(8) / 5);
    let mut node = 0usize;
    let mut depth = 0u32;
    let mut all_ones = true;
    for &octet in input {
        for shift in (0..8u32).rev() {
            let bit = octet.wrapping_shr(shift) & 1;
            all_ones &= bit == 1;
            depth = depth.saturating_add(1);
            let branch = tree
                .get(node)
                .and_then(|branches| branches.get(usize::from(bit)));
            match branch.copied().unwrap_or(Branch::None) {
                Branch::Node(next) => node = next,
                Branch::Leaf(EOS) => {
                    return Err(Violation::compression("a Huffman string holds EOS"));
                }
                Branch::Leaf(symbol) => {
                    out.push(u8::try_from(symbol).unwrap_or_default());
                    node = 0;
                    depth = 0;
                    all_ones = true;
                }
                Branch::None => return Err(Violation::compression("not a Huffman code")),
            }
        }
    }
    if depth > 7 || !all_ones {
        return Err(Violation::compression(
            "a Huffman string padded with other than the high bits of EOS",
        ));
    }
    Ok(out)
}

#[derive(Clone, Copy)]
enum Branch {
    None,
    Node(usize),
    Leaf(usize),
}

/// The code as a binary tree, built once: each node's branch for a 0 and
/// for a 1.
fn tree() -> &'static [[Branch; 2]] {
    static TREE: LazyLock<Vec<[Branch; 2]>> = LazyLock::new(|| {
        let mut nodes = vec![[Branch::None; 2]];
        for (symbol, &(code, bits)) in CODES.iter().enumerate() {
            let mut node = 0;
            for level in (0..u32::from(bits)).rev() {
                let bit = usize::from(code.wrapping_shr(level) & 1 == 1);
                let fresh = nodes.len();
                let Some(slot) = nodes
                    .get_mut(node)
                    .and_then(|branches| branches.get_mut(bit))
                else {
                    break;
                };
                if level == 0 {
                    *slot = Branch::Leaf(symbol);
                    break;
                }
                node = if let Branch::Node(next) = *slot {
                    next
                } else {
                    *slot = Branch::Node(fresh);
                    nodes.push([Branch::None; 2]);
                    fresh
                };
            }
        }
        nodes
    });
    &TREE
}

fn low_octet(bits: u64) -> u8 {
    u8::try_from(bits & 0xff).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(
                    std::str::from_utf8(pair).expect("the hex should be ASCII"),
                    16,
                )
                .expect("the pair should be hex")
            })
            .collect()
    }

    #[test]
    fn the_strings_of_appendix_c_4_and_c_6_encode_as_printed() {
        let printed = [
            ("www.example.com", "f1e3 c2e5 f23a 6ba0 ab90 f4ff"),
            ("no-cache", "a8eb 1064 9cbf"),
            ("custom-key", "25a8 49e9 5ba9 7d7f"),
            ("custom-value", "25a8 49e9 5bb8 e8b4 bf"),
            ("302", "6402"),
            ("private", "aec3 771a 4b"),
            (
                "Mon, 21 Oct 2013 20:13:21 GMT",
                "d07a be94 1054 d444 a820 0595 040b 8166 e082 a62d 1bff",
            ),
            (
                "https://www.example.com",
                "9d29 ad17 1863 c78f 0b97 c8e9 ae82 ae43 d3",
            ),
            ("gzip", "9bd9 ab"),
        ];
        for (text, wire) in printed {
            let mut out = Vec::new();
            encode(text.as_bytes(), &mut out);
            assert_eq!(out, hex(wire), "{text}");
            assert_eq!(encoded_len(text.as_bytes()), out.len(), "{text}");
            assert_eq!(
                decode(&out).expect("the input should decode"),
                text.as_bytes(),
                "{text}"
            );
        }
    }

    #[test]
    fn every_octet_round_trips_and_bad_padding_is_refused() {
        let every: Vec<u8> = (0..=255).collect();
        let mut out = Vec::new();
        encode(&every, &mut out);
        assert_eq!(decode(&out).expect("the input should decode"), every);
        // '0' is 00000 in five bits; three zero bits of padding are not EOS.
        assert_matches!(decode(&[0b0000_0000]), Err(_));
        // A whole octet of ones is padding longer than seven bits.
        assert_matches!(decode(&[0b0000_0111, 0xff]), Err(_));
        // EOS itself, thirty ones.
        assert_matches!(decode(&[0xff, 0xff, 0xff, 0xff]), Err(_));
        assert_eq!(
            decode(&[]).expect("an empty input should decode"),
            [] as [u8; 0]
        );
    }
}
