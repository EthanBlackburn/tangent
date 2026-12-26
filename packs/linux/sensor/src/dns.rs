//! Which name an address was asked for by: what makes a connection to
//! `140.82.112.3` a connection to `github.com`.
//!
//! The kernel's part sends each DNS answer that arrives over UDP, the local
//! resolver's answers to a program among them. Each address in an answer is
//! kept with the name that was asked, and a connection to that address
//! afterwards carries it as `host`, `named_by` `dns`. It is the name some
//! program on the machine asked for, not proof of what the connecting
//! program meant: two names on one address are told apart only by which
//! was asked last. A resolver that asks over TLS or HTTPS (a browser's
//! own) leaves nothing here, and its connections are named by address.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// How long an answer names its addresses: past what a program keeps one
/// for without asking again.
const KEPT: Duration = Duration::from_secs(6 * 3600);
/// The most addresses kept before the oldest are let go.
const MOST: usize = 20_000;

const A: u16 = 1;
const AAAA: u16 = 28;

#[derive(Default)]
pub struct Names {
    by_address: HashMap<IpAddr, (String, Instant)>,
}

impl Names {
    /// Takes a DNS message: each address it answers with is named by what
    /// was asked.
    pub fn answer(&mut self, message: &[u8]) {
        let Some((name, addresses)) = answered(message) else {
            return;
        };
        if addresses.is_empty() {
            return;
        }
        let now = Instant::now();
        if self.by_address.len() + addresses.len() > MOST {
            self.by_address
                .retain(|_, (_, at)| now.duration_since(*at) < KEPT / 4);
            if self.by_address.len() + addresses.len() > MOST {
                self.by_address.clear();
            }
        }
        for address in addresses {
            self.by_address.insert(address, (name.clone(), now));
        }
    }

    /// The name `address` was last asked for by, if any program asked.
    pub fn of(&self, address: &IpAddr) -> Option<&str> {
        let (name, at) = self.by_address.get(address)?;
        (at.elapsed() < KEPT).then_some(name.as_str())
    }
}

/// A name at `at` in `message`, and where what follows it starts. A name
/// may point back into the message (compression), which is followed a few
/// times and no further.
fn name_at(message: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut after = None;
    let mut jumps = 0;
    loop {
        let len = *message.get(at)? as usize;
        if len & 0xc0 == 0xc0 {
            let to = ((len & 0x3f) << 8) | *message.get(at + 1)? as usize;
            after.get_or_insert(at + 2);
            jumps += 1;
            if jumps > 8 || to >= message.len() {
                return None;
            }
            at = to;
            continue;
        }
        if len == 0 {
            return Some((name, after.unwrap_or(at + 1)));
        }
        let label = message.get(at + 1..at + 1 + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        // a name is letters, digits and hyphens: anything else is shown as it is not
        name.extend(label.iter().map(|b| match b {
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => *b as char,
            b'A'..=b'Z' => b.to_ascii_lowercase() as char,
            _ => '?',
        }));
        if name.len() > 253 {
            return None;
        }
        at += 1 + len;
    }
}

fn u16_at(message: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        message.get(at..at + 2)?.try_into().ok()?,
    ))
}

/// The name a DNS answer was asked for, and the addresses it gives; none
/// for a question, a failure, or a message that is not one. An answer cut
/// short gives the addresses before the cut.
fn answered(message: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    let flags = u16_at(message, 2)?;
    // an answer, with no error
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None;
    }
    let (questions, answers) = (u16_at(message, 4)?, u16_at(message, 6)?);
    if questions != 1 {
        return None;
    }
    let (asked, mut at) = name_at(message, 12)?;
    at += 4; // the question's type and class
    let mut addresses = Vec::new();
    for _ in 0..answers.min(64) {
        let Some((_, after)) = name_at(message, at) else {
            break;
        };
        let (Some(kind), Some(len)) = (u16_at(message, after), u16_at(message, after + 8)) else {
            break;
        };
        let data = after + 10;
        let Some(rdata) = message.get(data..data + len as usize) else {
            break;
        };
        match (kind, rdata.len()) {
            (A, 4) => addresses.push(IpAddr::V4(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            ))),
            (AAAA, 16) => {
                let bytes: [u8; 16] = rdata.try_into().ok()?;
                addresses.push(IpAddr::V6(Ipv6Addr::from(bytes)));
            }
            _ => {}
        }
        at = data + len as usize;
    }
    (!asked.is_empty()).then_some((asked, addresses))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer for `name`: a CNAME, then an A record and an AAAA record,
    /// each naming the question by a pointer, as a resolver writes one.
    fn answer(name: &str, rcode: u8) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80 | rcode, 0, 1, 0, 3, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.extend_from_slice(&[0, 0, 1, 0, 1]);
        // CNAME edge.example.net
        m.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 4, b'e', b'd', b'g', b'e', 0,
        ]);
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 5]);
        m.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        m.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);
        m
    }

    #[test]
    fn an_answers_addresses_are_named_by_what_was_asked() {
        let mut names = Names::default();
        names.answer(&answer("Evil.Example", 0));
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        let v6: IpAddr = "2001:db8::5".parse().unwrap();
        assert_eq!(names.of(&v4), Some("evil.example"));
        assert_eq!(names.of(&v6), Some("evil.example"));
        assert_eq!(names.of(&"203.0.113.6".parse().unwrap()), None);
        // the name asked last is the one an address has
        names.answer(&answer("cdn.example", 0));
        assert_eq!(names.of(&v4), Some("cdn.example"));
    }

    #[test]
    fn a_question_a_failure_and_a_cut_message_name_nothing_wrong() {
        let mut names = Names::default();
        let mut question = answer("evil.example", 0);
        question[2] = 0x01; // not an answer
        names.answer(&question);
        names.answer(&answer("evil.example", 3)); // no such name
        names.answer(&[0x12, 0x34]);
        assert_eq!(names.of(&"203.0.113.5".parse().unwrap()), None);
        // cut inside its last record: the address before the cut is kept
        let whole = answer("evil.example", 0);
        names.answer(&whole[..whole.len() - 9]);
        assert_eq!(
            names.of(&"203.0.113.5".parse().unwrap()),
            Some("evil.example")
        );
        assert_eq!(names.of(&"2001:db8::5".parse().unwrap()), None);
        // a name that points at itself ends
        let mut looped = answer("evil.example", 0);
        looped[12] = 0xc0;
        looped[13] = 12;
        names.answer(&looped);
    }
}
