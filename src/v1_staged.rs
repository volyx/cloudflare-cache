//! STAGE 1 -- optimizations #1 through #4 from the article.
//!
//! #1  `Vec<T>` -> `Box<[T]>`, `String` -> `Box<str>`.
//!     Cached responses are immutable, so the `capacity` field is 8 dead bytes
//!     per collection, and `Vec`'s growth slack is dead heap.
//!
//! #2  Three section vectors -> one `Box<[Record]>` plus two `u16` offsets.
//!     Section counts always fit in a u16, so 2 x (ptr+len) becomes 2 x u16.
//!
//! #3  `owner: Box<Name>` -> `owner: Option<Box<Name>>`.
//!     `None` means "same as the cache key", which covers most answer records,
//!     so the allocation and the name bytes both disappear.
//!
//! #4  Box the large enum variants.
//!     `RecordData` shrinks from "as big as NAPTR" to "pointer sized", so A and
//!     AAAA records stop paying for record types they are not.

use crate::model::{Msg, Rd, Rr};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Still dotted text, but in a `Box<str>`: a name is fixed the moment it is
/// parsed, so the `capacity` field a `String` carries is 8 bytes that can never
/// be used. 24 inline bytes become 16.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(pub Box<str>);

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

/// TXT's list of character strings, with both levels frozen. Still one
/// allocation per string -- stage 2 is what removes those.
#[derive(Clone, Debug)]
pub struct Txt(pub Box<[Box<[u8]>]>);

#[derive(Clone, Debug)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: Name,
}

#[derive(Clone, Debug)]
pub struct Naptr {
    pub order: u16,
    pub preference: u16,
    pub flags: Box<str>,
    pub services: Box<str>,
    pub regexp: Box<str>,
    pub replacement: Name,
}

/// The same payload enum, with the size problem inverted.
///
/// `A` (4 bytes) and `Aaaa` (16 bytes) are stored inline because they are the
/// overwhelming majority of records and fit comfortably. Everything larger is
/// moved behind a `Box`, so those variants contribute only a pointer to the
/// enum's size. The enum drops from "as big as NAPTR" to 24 bytes.
///
/// The cost is a pointer chase and a separate allocation for every non-address
/// record -- which is the problem stage 2 goes on to solve.
#[derive(Clone, Debug)]
pub enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Box<Name>),
    Cname(Box<Name>),
    Soa(Box<Soa>),
    Txt(Box<Txt>),
    Srv(Box<Srv>),
    Naptr(Box<Naptr>),
}

/// A cached record, now 40 bytes instead of 120.
#[derive(Clone, Debug)]
pub struct Record {
    /// `None` means "the owner is the name that was queried", which is true for
    /// nearly every record in an answer section. The name is then read from
    /// `Entry::qname` at lookup time, so the common case costs zero bytes of
    /// heap and zero allocations. `Option<Box<T>>` is still just 8 bytes: a
    /// `Box` can never be null, so `None` reuses that impossible value.
    pub owner: Option<Box<Name>>,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: RecordData,
}

/// One cached response. 48 inline bytes, down from 104.
#[derive(Clone, Debug)]
pub struct Entry {
    /// The queried name, and the implied owner of every record whose `owner`
    /// field is `None`.
    pub qname: Box<str>,
    /// All three sections concatenated: answer, then authority, then
    /// additional -- which is how they were laid out in the packet to begin
    /// with. One allocation and one pointer for the lot.
    pub records: Box<[Record]>,
    /// Index one past the last answer record. A DNS header counts records in
    /// 16-bit fields, so a section boundary can never need more than a `u16`;
    /// two of these replace two whole `Vec` headers.
    pub answer_end: u16,
    /// Index one past the last authority record; everything after it is
    /// additional.
    pub authority_end: u16,
    pub qtype: u16,
    pub rcode: u8,
    /// Absolute expiry deadline: `now + min(ttl)` across all records.
    pub expires: u32,
}

fn conv_rd(rd: &Rd) -> RecordData {
    match rd {
        Rd::A(a) => RecordData::A(*a),
        Rd::Aaaa(a) => RecordData::Aaaa(*a),
        Rd::Ns(n) => RecordData::Ns(Box::new(Name(n.as_str().into()))),
        Rd::Cname(n) => RecordData::Cname(Box::new(Name(n.as_str().into()))),
        Rd::Soa { mname, rname, serial, refresh, retry, expire, minimum } => {
            RecordData::Soa(Box::new(Soa {
                mname: Name(mname.as_str().into()),
                rname: Name(rname.as_str().into()),
                serial: *serial,
                refresh: *refresh,
                retry: *retry,
                expire: *expire,
                minimum: *minimum,
            }))
        }
        Rd::Txt(strs) => RecordData::Txt(Box::new(Txt(
            strs.iter().map(|s| s.as_slice().into()).collect::<Vec<_>>().into(),
        ))),
        Rd::Srv { priority, weight, port, target } => RecordData::Srv(Box::new(Srv {
            priority: *priority,
            weight: *weight,
            port: *port,
            target: Name(target.as_str().into()),
        })),
        Rd::Naptr { order, preference, flags, services, regexp, replacement } => {
            RecordData::Naptr(Box::new(Naptr {
                order: *order,
                preference: *preference,
                flags: flags.as_str().into(),
                services: services.as_str().into(),
                regexp: regexp.as_str().into(),
                replacement: Name(replacement.as_str().into()),
            }))
        }
    }
}

fn conv_rr(rr: &Rr, qname: &str) -> Record {
    Record {
        // Optimization #3 in one line.
        owner: if rr.owner == qname { None } else { Some(Box::new(Name(rr.owner.as_str().into()))) },
        rtype: rr.data.rtype(),
        class: rr.class,
        ttl: rr.ttl,
        data: conv_rd(&rr.data),
    }
}

impl Entry {
    pub fn from_msg(m: &Msg, now: u32) -> Entry {
        let total = m.answer.len() + m.authority.len() + m.additional.len();
        let mut records = Vec::with_capacity(total);
        for rr in m.answer.iter().chain(&m.authority).chain(&m.additional) {
            records.push(conv_rr(rr, &m.qname));
        }
        let min_ttl = records.iter().map(|r| r.ttl).min().unwrap_or(0);
        Entry {
            qname: m.qname.as_str().into(),
            answer_end: m.answer.len() as u16,
            authority_end: (m.answer.len() + m.authority.len()) as u16,
            // `into_boxed_slice` trims the Vec down to exactly len and drops cap.
            records: records.into_boxed_slice(),
            qtype: m.qtype,
            rcode: m.rcode,
            expires: now + min_ttl,
        }
    }

    /// What a cache does on every hit before it looks at any record.
    pub fn is_hit(&self, now: u32, qtype: u16) -> bool {
        self.qtype == qtype && self.rcode == 0 && self.expires > now
    }

    pub fn answer(&self) -> &[Record] {
        &self.records[..self.answer_end as usize]
    }
    pub fn authority(&self) -> &[Record] {
        &self.records[self.answer_end as usize..self.authority_end as usize]
    }
    pub fn additional(&self) -> &[Record] {
        &self.records[self.authority_end as usize..]
    }

    pub fn owner_of<'a>(&'a self, r: &'a Record) -> &'a str {
        match &r.owner {
            Some(n) => &n.0,
            None => &self.qname,
        }
    }

    pub fn checksum(&self) -> u64 {
        let mut acc = 0u64;
        for r in self.records.iter() {
            acc = acc.wrapping_mul(31).wrapping_add(r.ttl as u64);
            acc = acc.wrapping_add(self.owner_of(r).len() as u64);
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
