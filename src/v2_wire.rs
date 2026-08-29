//! STAGE 2 -- optimizations #1..#3 plus #5: record data kept in wire format.
//!
//! Stage 1's per-variant `Box` fixed the size problem but replaced it with an
//! allocation problem: a response with 3 records could touch 4-5 separate heap
//! blocks scattered across memory, which is bad for the allocator and worse for
//! the CPU cache.
//!
//! Stage 2 stores *all* record payloads in a single contiguous `Box<[u8]>`, each
//! prefixed with a 2-byte length, in record order:
//!
//!     [len:u16][rdata bytes][len:u16][rdata bytes]...
//!
//! `Record` then holds no payload pointer at all -- it is 16 bytes of pure
//! metadata. For A, AAAA, TXT and DNSSEC types the bytes are already exactly
//! what goes back out on the wire, so responding is a `copy_from_slice` with no
//! re-serialization step.

use crate::model::*;
use std::net::{Ipv4Addr, Ipv6Addr};

/// A domain name in DNS wire format.
///
/// A name is a sequence of labels, each stored as a length byte followed by
/// that many bytes, ending with a zero-length label:
///
/// ```text
///   www.example.com  ->  \x03 w w w  \x07 e x a m p l e  \x03 c o m  \x00
/// ```
///
/// A label is at most 63 bytes and a whole name at most 255, which is why the
/// two high bits of a length byte are free -- real DNS packets use them to mark
/// a *compression pointer* back to a name earlier in the same packet. We store
/// names uncompressed, since a cache entry has no packet to point into.
///
/// Keeping names in this form means an owner name can be copied out of the
/// receive buffer and written back into a response with no conversion in
/// either direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(pub Box<[u8]>);

impl Name {
    pub fn from_text(s: &str) -> Name {
        let mut v = Vec::with_capacity(s.len() + 2);
        encode_name(s, &mut v);
        Name(v.into_boxed_slice())
    }
    pub fn to_text(&self) -> String {
        decode_name(&self.0).0
    }
}

pub fn encode_name(s: &str, out: &mut Vec<u8>) {
    for label in s.split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// Returns (text, bytes consumed).
fn decode_name(b: &[u8]) -> (String, usize) {
    let mut s = String::new();
    let mut i = 0;
    loop {
        let len = b[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if !s.is_empty() {
            s.push('.');
        }
        s.push_str(std::str::from_utf8(&b[i..i + len]).unwrap());
        i += len;
    }
    (s, i)
}

fn put_u16(v: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u32(v: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn get_u16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
fn get_u32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// Bytes occupied by the wire name at the start of `b`, without decoding it.
fn name_len(b: &[u8]) -> usize {
    let mut i = 0;
    while b[i] != 0 {
        i += 1 + b[i] as usize;
    }
    i + 1
}

/// Serialize one payload into `out`, in RFC-1035 RDATA form.
pub fn encode_rdata(rd: &Rd, out: &mut Vec<u8>) {
    match rd {
        Rd::A(a) => out.extend_from_slice(&a.octets()),
        Rd::Aaaa(a) => out.extend_from_slice(&a.octets()),
        Rd::Ns(n) | Rd::Cname(n) => encode_name(n, out),
        Rd::Soa { mname, rname, serial, refresh, retry, expire, minimum } => {
            encode_name(mname, out);
            encode_name(rname, out);
            for v in [*serial, *refresh, *retry, *expire, *minimum] {
                put_u32(v, out);
            }
        }
        Rd::Txt(strs) => {
            for s in strs {
                out.push(s.len() as u8);
                out.extend_from_slice(s);
            }
        }
        Rd::Srv { priority, weight, port, target } => {
            put_u16(*priority, out);
            put_u16(*weight, out);
            put_u16(*port, out);
            encode_name(target, out);
        }
        Rd::Naptr { order, preference, flags, services, regexp, replacement } => {
            put_u16(*order, out);
            put_u16(*preference, out);
            for s in [flags, services, regexp] {
                out.push(s.len() as u8);
                out.extend_from_slice(s.as_bytes());
            }
            encode_name(replacement, out);
        }
    }
}

/// A cached record reduced to nothing but its metadata: 16 bytes, exactly the
/// four fixed fields that precede RDATA on the wire.
///
/// There is no payload field and no payload pointer. The payload lives in
/// `Entry::blob`, at the position implied by this record's index -- the two are
/// walked together by `RecordIter`.
#[derive(Clone, Debug)]
pub struct Record {
    /// `None` = "the queried name", as in stage 1. When it is `Some`, the name
    /// is already in wire form and can be memcpy'd into a response.
    pub owner: Option<Box<Name>>,
    /// TYPE. Now the *only* thing that says how to interpret the payload
    /// bytes -- there is no enum discriminant any more, so this field does the
    /// job the wire format always intended it to do.
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
}

#[derive(Clone, Debug)]
pub struct Entry {
    /// Fixed-size metadata for every record in the response, all three sections
    /// concatenated in packet order.
    pub records: Box<[Record]>,
    /// One allocation for every variable-length byte in the entry:
    ///
    ///     [qname wire name][len:u16][rdata]...[len:u16][rdata]
    ///
    /// The rdata blocks are in the same order as `records`, so a single cursor
    /// walks both in lockstep. Folding the qname in here too means the whole
    /// entry is exactly two allocations and 48 inline bytes.
    ///
    /// The 2-byte length prefix is not an invention: DNS itself precedes every
    /// RDATA with a 16-bit RDLENGTH, for exactly the same reason -- a reader
    /// that does not understand a record type must still be able to skip over
    /// it. Storing the cache entry this way keeps that property, so a new
    /// record type needs no new code to be cached and served.
    pub blob: Box<[u8]>,
    /// Bytes of `blob` occupied by the query name, i.e. where the first length
    /// prefix begins. A name is at most 255 bytes, so a `u16` is plenty.
    pub qname_len: u16,
    /// Index one past the last answer record.
    pub answer_end: u16,
    /// Index one past the last authority record.
    pub authority_end: u16,
    /// The queried TYPE; part of the cache key.
    pub qtype: u16,
    /// Response code, so NXDOMAIN is cached rather than re-asked.
    pub rcode: u8,
    /// Absolute expiry deadline: `now + min(ttl)` across all records.
    pub expires: u32,
}

/// Which of a DNS response's three record sections a record came from.
///
/// This is derived from the record's index and the two `u16` boundaries, not
/// stored per record -- the section is a property of *where* a record sits, so
/// spending bytes on it in every record would be paying twice.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Section {
    /// Answers the question that was asked.
    Answer,
    /// The zone's NS records, or the SOA carrying the negative-caching TTL.
    Authority,
    /// Glue: addresses for the servers named above, and similar extras.
    Additional,
}

/// One record, reassembled for reading: metadata from the record array, payload
/// from the blob, owner from whichever of the two holds it.
///
/// Nothing here is owned and nothing is decoded. Constructing a `RecordView` is
/// pointer arithmetic; the caller decides whether it wants typed values (via
/// `as_a` and friends) or just the raw bytes (`wire_rdata`).
pub struct RecordView<'a> {
    /// The owner name in wire form -- borrowed from the record if it had one,
    /// otherwise from the entry's qname.
    pub owner: &'a [u8],
    /// TYPE; tells you how to read `rdata`.
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    /// The RDATA bytes, exactly as they arrived and exactly as they will be
    /// sent back out.
    pub rdata: &'a [u8],
    /// Which section this record belongs to.
    pub section: Section,
}

impl<'a> RecordView<'a> {
    /// The fast path the article cares about: hand the cached bytes straight to
    /// the response writer, no parsing, no allocation.
    pub fn wire_rdata(&self) -> &'a [u8] {
        self.rdata
    }
    pub fn as_a(&self) -> Option<Ipv4Addr> {
        (self.rtype == TYPE_A).then(|| {
            Ipv4Addr::new(self.rdata[0], self.rdata[1], self.rdata[2], self.rdata[3])
        })
    }
    pub fn as_aaaa(&self) -> Option<Ipv6Addr> {
        (self.rtype == TYPE_AAAA).then(|| {
            let mut o = [0u8; 16];
            o.copy_from_slice(&self.rdata[..16]);
            Ipv6Addr::from(o)
        })
    }
}

/// Walks `records` and the rdata blob with two slice cursors, so each step is
/// a `split_at` rather than an indexed access with its own bounds check.
pub struct RecordIter<'a> {
    qname: &'a [u8],
    records: &'a [Record],
    rest: &'a [u8],
    idx: u16,
    answer_end: u16,
    authority_end: u16,
}

impl<'a> Iterator for RecordIter<'a> {
    type Item = RecordView<'a>;
    fn next(&mut self) -> Option<RecordView<'a>> {
        let (r, tail) = self.records.split_first()?;
        self.records = tail;

        let (len_bytes, rest) = self.rest.split_at(2);
        let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
        let (rdata, rest) = rest.split_at(len);
        self.rest = rest;

        let section = if self.idx < self.answer_end {
            Section::Answer
        } else if self.idx < self.authority_end {
            Section::Authority
        } else {
            Section::Additional
        };
        self.idx += 1;

        Some(RecordView {
            owner: match &r.owner {
                Some(n) => &n.0,
                None => self.qname,
            },
            rtype: r.rtype,
            class: r.class,
            ttl: r.ttl,
            rdata,
            section,
        })
    }
}

impl Entry {
    pub fn from_msg(m: &Msg, now: u32) -> Entry {
        let total = m.answer.len() + m.authority.len() + m.additional.len();
        let mut records = Vec::with_capacity(total);

        // The packet already tells us every RDLENGTH, so the whole blob is one
        // exactly-sized allocation: no growth reallocs, and `into_boxed_slice`
        // below is free because capacity already equals len.
        let qname_len = m.qname.len() + 2;
        let blob_len: usize = qname_len
            + m.answer
                .iter()
                .chain(&m.authority)
                .chain(&m.additional)
                .map(|r| 2 + r.wire.len())
                .sum::<usize>();
        let mut blob: Vec<u8> = Vec::with_capacity(blob_len);
        encode_name(&m.qname, &mut blob);

        for rr in m.answer.iter().chain(&m.authority).chain(&m.additional) {
            records.push(Record {
                // Also a plain copy of packet bytes, not a re-encode.
                owner: if rr.owner == m.qname {
                    None
                } else {
                    Some(Box::new(Name(rr.owner_wire.clone())))
                },
                rtype: rr.data.rtype(),
                class: rr.class,
                ttl: rr.ttl,
            });
            // Caching a record is a length prefix plus a memcpy from the packet.
            blob.extend_from_slice(&(rr.wire.len() as u16).to_be_bytes());
            blob.extend_from_slice(&rr.wire);
        }
        debug_assert_eq!(blob.len(), blob_len);

        let min_ttl = records.iter().map(|r| r.ttl).min().unwrap_or(0);
        Entry {
            qname_len: qname_len as u16,
            answer_end: m.answer.len() as u16,
            authority_end: (m.answer.len() + m.authority.len()) as u16,
            records: records.into_boxed_slice(),
            blob: blob.into_boxed_slice(),
            qtype: m.qtype,
            rcode: m.rcode,
            expires: now + min_ttl,
        }
    }

    /// What a cache does on every hit before it looks at any record.
    pub fn is_hit(&self, now: u32, qtype: u16) -> bool {
        self.qtype == qtype && self.rcode == 0 && self.expires > now
    }

    /// Write this cached response back out in wire format.
    ///
    /// This is the whole point of stage 5: owner names and payloads are already
    /// wire bytes, so serving a cache hit is `extend_from_slice` and nothing
    /// else. No traversal of parsed structs, no name encoding, no allocation.
    pub fn serve(&self, out: &mut Vec<u8>) {
        out.clear();
        for v in self.iter() {
            out.extend_from_slice(v.owner);
            out.extend_from_slice(&v.rtype.to_be_bytes());
            out.extend_from_slice(&v.class.to_be_bytes());
            out.extend_from_slice(&v.ttl.to_be_bytes());
            out.extend_from_slice(&(v.rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(v.rdata);
        }
    }

    pub fn qname(&self) -> &[u8] {
        &self.blob[..self.qname_len as usize]
    }

    pub fn iter(&self) -> RecordIter<'_> {
        let (qname, rest) = self.blob.split_at(self.qname_len as usize);
        RecordIter {
            qname,
            records: &self.records,
            rest,
            idx: 0,
            answer_end: self.answer_end,
            authority_end: self.authority_end,
        }
    }

    /// Same work as the stage 0/1 `checksum`: touch the ttl, the owner and the
    /// type-specific payload fields -- but read them straight out of the blob.
    pub fn checksum(&self) -> u64 {
        let mut acc = 0u64;
        for v in self.iter() {
            acc = acc.wrapping_mul(31).wrapping_add(v.ttl as u64);
            acc = acc.wrapping_add(v.owner.len() as u64);
            let b = v.rdata;
            acc = acc.wrapping_add(match v.rtype {
                TYPE_A => get_u32(b, 0) as u64,
                TYPE_AAAA => u64::from_be_bytes(b[8..16].try_into().unwrap()),
                TYPE_NS | TYPE_CNAME => b.len() as u64,
                TYPE_SOA => {
                    let n = name_len(b);
                    get_u32(b, n + name_len(&b[n..])) as u64 + n as u64
                }
                TYPE_TXT => {
                    let (mut i, mut sum) = (0usize, 0u64);
                    while i < b.len() {
                        let l = b[i] as usize;
                        sum += l as u64;
                        i += 1 + l;
                    }
                    sum
                }
                TYPE_SRV => get_u16(b, 4) as u64 + (b.len() - 6) as u64,
                TYPE_NAPTR => {
                    let mut i = 4;
                    for _ in 0..2 {
                        i += 1 + b[i] as usize;
                    }
                    get_u16(b, 0) as u64 + b[i] as u64
                }
                _ => b.len() as u64,
            });
        }
        acc
    }
}

// ---------------------------------------------------------------------------
// Decoding back to text, to prove the wire blob is lossless.
// ---------------------------------------------------------------------------

pub fn rdata_to_text(rtype: u16, b: &[u8]) -> String {
    match rtype {
        TYPE_A => Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
        TYPE_AAAA => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            Ipv6Addr::from(o).to_string()
        }
        TYPE_NS | TYPE_CNAME => decode_name(b).0,
        TYPE_SOA => {
            let (mname, n1) = decode_name(b);
            let (rname, n2) = decode_name(&b[n1..]);
            let i = n1 + n2;
            format!(
                "{} {} {} {} {} {} {}",
                mname,
                rname,
                get_u32(b, i),
                get_u32(b, i + 4),
                get_u32(b, i + 8),
                get_u32(b, i + 12),
                get_u32(b, i + 16)
            )
        }
        TYPE_TXT => {
            let mut out = Vec::new();
            let mut i = 0;
            while i < b.len() {
                let l = b[i] as usize;
                i += 1;
                out.push(format!("\"{}\"", String::from_utf8_lossy(&b[i..i + l])));
                i += l;
            }
            out.join(" ")
        }
        TYPE_SRV => {
            let (target, _) = decode_name(&b[6..]);
            format!("{} {} {} {}", get_u16(b, 0), get_u16(b, 2), get_u16(b, 4), target)
        }
        TYPE_NAPTR => {
            let (order, pref) = (get_u16(b, 0), get_u16(b, 2));
            let mut i = 4;
            let mut strs = Vec::new();
            for _ in 0..3 {
                let l = b[i] as usize;
                i += 1;
                strs.push(String::from_utf8_lossy(&b[i..i + l]).into_owned());
                i += l;
            }
            let (repl, _) = decode_name(&b[i..]);
            format!("{} {} {} {} {} {}", order, pref, strs[0], strs[1], strs[2], repl)
        }
        _ => b.iter().map(|x| format!("{x:02x}")).collect(),
    }
}

impl Entry {
    pub fn render(&self) -> String {
        let mut s = String::new();
        for v in self.iter() {
            s.push_str(&format!(
                "{} {} {} {} {}\n",
                decode_name(v.owner).0,
                v.ttl,
                crate::type_name(v.rtype),
                v.class,
                rdata_to_text(v.rtype, v.rdata)
            ));
        }
        s
    }
}
