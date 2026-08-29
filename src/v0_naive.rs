//! STAGE 0 -- the "obvious" layout.
//!
//! This is what you write when you translate the DNS wire format straight into
//! Rust types. It is correct, idiomatic, and it is the 953-bytes-per-entry
//! version from the article. Every problem the later stages fix is visible here:
//!
//!   * `Vec<T>` everywhere (ptr + len + **cap**) for data that never grows again
//!   * three separate section vectors (3 x 24 bytes of inline overhead)
//!   * every record heap-allocates its owner name, even when it is the qname
//!   * `RecordData` is as big as its largest variant, so an A record that needs
//!     4 bytes of payload pays for a NAPTR

use crate::model::{Msg, Rd, Rr};
use std::net::{Ipv4Addr, Ipv6Addr};

/// A domain name, stored the way a human writes it: `www.example.com`.
///
/// On the wire a name is not a string at all -- it is a chain of
/// length-prefixed labels terminated by a zero byte. Keeping the dotted text
/// form means every read and every write has to convert. `String` also costs
/// 24 inline bytes (pointer, length, **capacity**) for a name that will never
/// be appended to again.
#[derive(Clone, Debug)]
pub struct Name(pub String);

/// Start-of-authority parameters. Two names plus five 32-bit counters: about
/// 68 bytes of inline struct even before the name text on the heap.
#[derive(Clone, Debug)]
pub struct Soa {
    pub mname: Name,
    pub rname: Name,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

/// TXT RDATA: a list of character strings, each at most 255 bytes. The obvious
/// `Vec<Vec<u8>>` costs one heap allocation for the outer list plus one per
/// string, for data that is contiguous in the packet it came from.
#[derive(Clone, Debug)]
pub struct Txt(pub Vec<Vec<u8>>);

/// SRV RDATA: three 16-bit fields and a target host name.
#[derive(Clone, Debug)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: Name,
}

/// NAPTR RDATA. Three `String`s at 24 inline bytes each plus a `Name`, and this
/// struct alone decides how big `RecordData` is for *every* record type below.
#[derive(Clone, Debug)]
pub struct Naptr {
    pub order: u16,
    pub preference: u16,
    pub flags: String,
    pub services: String,
    pub regexp: String,
    pub replacement: Name,
}

/// The RDATA payload, one Rust variant per DNS record type.
///
/// This is the idiomatic modelling choice and it is the expensive one: a Rust
/// enum occupies as much space as its largest variant plus a discriminant, so
/// every `A` record -- 4 useful bytes -- is stored in a slot sized for `Naptr`.
/// A and AAAA are 80%+ of real traffic, so the rare case sets the price for the
/// common one.
#[derive(Clone, Debug)]
pub enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Name),
    Cname(Name),
    Soa(Soa),
    Txt(Txt),
    Srv(Srv),
    Naptr(Naptr),
}

/// One cached resource record: the DNS five-tuple, one field at a time.
#[derive(Clone, Debug)]
pub struct Record {
    /// The name this record is about. Always heap-allocated here, even for the
    /// common case where it is character-for-character the name that was
    /// queried and is therefore already stored in `Entry::qname`.
    pub owner: Box<Name>,
    /// TYPE. Redundant with `data`'s discriminant, but that is how the wire
    /// format is shaped and how lookups filter.
    pub rtype: u16,
    /// CLASS; always `IN` in practice, and still 2 bytes on every record.
    pub class: u16,
    /// The record's original TTL in seconds.
    pub ttl: u32,
    /// The payload -- and the field that dominates this struct's size.
    pub data: RecordData,
}

/// One cached DNS response, keyed in the cache by (qname, qtype).
#[derive(Clone, Debug)]
pub struct Entry {
    /// The queried name. Also the owner of most of the records below.
    pub qname: String,
    /// The queried TYPE; part of the cache key.
    pub qtype: u16,
    /// The response code that came back, so failures are cached too.
    pub rcode: u8,
    /// Absolute deadline, not a duration: `now + min(ttl)` at insert time. A
    /// cache stores the smallest TTL in the response, because the entry is only
    /// valid while *all* of its records still are.
    pub expires: u32,
    /// Records answering the question.
    pub answer: Vec<Record>,
    /// NS records for the zone, or the SOA on a negative answer.
    pub authority: Vec<Record>,
    /// Glue and other unrequested-but-useful records.
    pub additional: Vec<Record>,
}

fn conv_rd(rd: &Rd) -> RecordData {
    match rd {
        Rd::A(a) => RecordData::A(*a),
        Rd::Aaaa(a) => RecordData::Aaaa(*a),
        Rd::Ns(n) => RecordData::Ns(Name(n.clone())),
        Rd::Cname(n) => RecordData::Cname(Name(n.clone())),
        Rd::Soa { mname, rname, serial, refresh, retry, expire, minimum } => {
            RecordData::Soa(Soa {
                mname: Name(mname.clone()),
                rname: Name(rname.clone()),
                serial: *serial,
                refresh: *refresh,
                retry: *retry,
                expire: *expire,
                minimum: *minimum,
            })
        }
        Rd::Txt(strs) => RecordData::Txt(Txt(strs.clone())),
        Rd::Srv { priority, weight, port, target } => RecordData::Srv(Srv {
            priority: *priority,
            weight: *weight,
            port: *port,
            target: Name(target.clone()),
        }),
        Rd::Naptr { order, preference, flags, services, regexp, replacement } => {
            RecordData::Naptr(Naptr {
                order: *order,
                preference: *preference,
                flags: flags.clone(),
                services: services.clone(),
                regexp: regexp.clone(),
                replacement: Name(replacement.clone()),
            })
        }
    }
}

fn conv_section(rrs: &[Rr]) -> Vec<Record> {
    // Note the `push` loop: without `with_capacity` a Vec doubles as it grows
    // and typically retains more capacity than it needs. Even *with* capacity,
    // the `cap` field itself is 8 dead bytes per Vec.
    let mut v = Vec::new();
    for rr in rrs {
        v.push(Record {
            owner: Box::new(Name(rr.owner.clone())),
            rtype: rr.data.rtype(),
            class: rr.class,
            ttl: rr.ttl,
            data: conv_rd(&rr.data),
        });
    }
    v
}

impl Entry {
    pub fn from_msg(m: &Msg, now: u32) -> Entry {
        let min_ttl = m
            .answer
            .iter()
            .chain(&m.authority)
            .chain(&m.additional)
            .map(|r| r.ttl)
            .min()
            .unwrap_or(0);
        Entry {
            qname: m.qname.clone(),
            qtype: m.qtype,
            rcode: m.rcode,
            expires: now + min_ttl,
            answer: conv_section(&m.answer),
            authority: conv_section(&m.authority),
            additional: conv_section(&m.additional),
        }
    }

    /// What a cache does on every hit before it looks at any record.
    pub fn is_hit(&self, now: u32, qtype: u16) -> bool {
        self.qtype == qtype && self.rcode == 0 && self.expires > now
    }

    /// Representative read path: walk every record and touch its payload.
    pub fn checksum(&self) -> u64 {
        let mut acc = 0u64;
        for r in self.answer.iter().chain(&self.authority).chain(&self.additional) {
            acc = acc.wrapping_mul(31).wrapping_add(r.ttl as u64);
            acc = acc.wrapping_add(r.owner.0.len() as u64);
            acc = acc.wrapping_add(match &r.data {
                RecordData::A(a) => u32::from(*a) as u64,
                RecordData::Aaaa(a) => u128::from(*a) as u64,
                RecordData::Ns(n) | RecordData::Cname(n) => n.0.len() as u64,
                RecordData::Soa(s) => s.serial as u64 + s.mname.0.len() as u64,
                RecordData::Txt(t) => t.0.iter().map(|s| s.len() as u64).sum(),
                RecordData::Srv(s) => s.port as u64 + s.target.0.len() as u64,
                RecordData::Naptr(n) => n.order as u64 + n.regexp.len() as u64,
            });
        }
        acc
    }
}
