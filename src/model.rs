//! A neutral, "just parsed off the wire" DNS response. All three cache layouts
//! are built from the *same* `Msg` values so the comparison is apples to apples.
//!
//! # A five-minute tour of DNS, as far as a cache cares
//!
//! A DNS *message* is a request or a reply. The reply repeats the question and
//! then carries a list of **resource records** (RRs) split into three sections.
//! Every resource record is the same five things:
//!
//! ```text
//!   OWNER        which name this record is about   e.g. "www.example.com"
//!   TYPE         what kind of data it holds        e.g. A = an IPv4 address
//!   CLASS        the namespace; always IN on the Internet
//!   TTL          how many seconds it may be cached
//!   RDATA        the payload, whose shape depends entirely on TYPE
//! ```
//!
//! Note the asymmetry that drives this whole exercise: owner/type/class/ttl are
//! a fixed 12 bytes of metadata, while RDATA is variable-length and its *type*
//! is different for every record type. Modelling RDATA as a Rust enum is the
//! natural thing to do and is exactly where the memory goes.
//!
//! A record is identified by the triple (owner, type, class), and a cache is
//! keyed on roughly that triple. Because the cache key already contains the
//! name, storing the owner name again inside each record is redundant -- which
//! is optimization #3.

use std::net::{Ipv4Addr, Ipv6Addr};

// -- Record types (the TYPE field). Assigned by IANA; these are the ones that
// -- make up the overwhelming majority of real resolver traffic.
/// IPv4 address. RDATA is exactly 4 bytes. Roughly half of all queries.
pub const TYPE_A: u16 = 1;
/// Name server: delegates a zone to another server. RDATA is a domain name.
pub const TYPE_NS: u16 = 2;
/// Canonical name: "this name is an alias for that one". RDATA is a name.
pub const TYPE_CNAME: u16 = 5;
/// Start of authority: the zone's administrative parameters. One per zone.
pub const TYPE_SOA: u16 = 6;
/// Free-form text, used for SPF/DKIM/domain verification. RDATA is a list of
/// length-prefixed strings, each at most 255 bytes.
pub const TYPE_TXT: u16 = 16;
/// IPv6 address. RDATA is exactly 16 bytes.
pub const TYPE_AAAA: u16 = 28;
/// Service location: which host and port run a given service.
pub const TYPE_SRV: u16 = 33;
/// Naming Authority Pointer, used by telephony (ENUM) and URI rewriting. The
/// biggest of the common record types, and therefore the one that decides the
/// size of a naive `RecordData` enum.
pub const TYPE_NAPTR: u16 = 35;
/// The CLASS field. `IN` = Internet. The others (CH, HS) are historical
/// curiosities, which is why real caches treat class as a near-constant.
pub const CLASS_IN: u16 = 1;

/// The RDATA of a record, parsed into Rust types.
///
/// The variants differ enormously in size -- 4 bytes for `A`, over a hundred
/// for `Naptr` -- and a Rust enum is always as large as its biggest variant
/// plus a discriminant. Since A and AAAA records are ~80% of real traffic, the
/// naive version of this enum makes the common case pay for the rare one.
/// Optimizations #4 and #5 are two different ways out of that.
#[derive(Clone, Debug)]
pub enum Rd {
    /// An IPv4 address: 4 bytes on the wire, the smallest useful RDATA there is.
    A(Ipv4Addr),
    /// An IPv6 address: 16 bytes on the wire.
    Aaaa(Ipv6Addr),
    /// The name of an authoritative server for a zone. Appears in the authority
    /// section of a referral, usually alongside its A/AAAA records in the
    /// additional section (those are "glue" records).
    Ns(String),
    /// An alias target. A resolver that sees a CNAME must restart the lookup at
    /// the target name, so a single query can end up caching a chain.
    Cname(String),
    /// Start of authority. Only `minimum` matters to a cache: it is the TTL for
    /// negative (NXDOMAIN / no-data) answers about names in this zone.
    Soa {
        /// Primary name server for the zone.
        mname: String,
        /// Zone administrator's mailbox, with `@` written as a dot.
        rname: String,
        /// Version number of the zone; secondaries re-transfer when it rises.
        serial: u32,
        /// How often a secondary should check the serial.
        refresh: u32,
        /// How soon to retry after a failed check.
        retry: u32,
        /// When a secondary must stop serving the zone entirely.
        expire: u32,
        /// Negative-caching TTL.
        minimum: u32,
    },
    /// One or more character strings. TXT RDATA is *not* a single blob: it is a
    /// sequence of `<u8 length><bytes>` chunks, because no single chunk may
    /// exceed 255 bytes. Hence `Vec<Vec<u8>>`, and hence the nested-allocation
    /// problem that optimization #5 flattens away.
    Txt(Vec<Vec<u8>>),
    /// Service record, e.g. `_sip._tcp.example.com` -> host:port.
    Srv {
        /// Lower wins; clients try the lowest priority first.
        priority: u16,
        /// Relative weight for load-balancing within one priority.
        weight: u16,
        /// TCP/UDP port the service listens on.
        port: u16,
        /// Host name providing the service.
        target: String,
    },
    /// Naming Authority Pointer. Three variable-length strings *and* a domain
    /// name in one record, which is what makes it the size ceiling for the
    /// whole enum.
    Naptr {
        /// Processing order; lower is evaluated first.
        order: u16,
        /// Tie-break within the same order.
        preference: u16,
        /// Single-character flag controlling how the result is interpreted.
        flags: String,
        /// Which protocol/service this rule resolves to, e.g. `E2U+sip`.
        services: String,
        /// Substitution expression applied to the original string.
        regexp: String,
        /// Next name to query, used when `regexp` is empty.
        replacement: String,
    },
}

impl Rd {
    /// The TYPE code this payload belongs to. On the wire TYPE and RDATA are
    /// separate fields; in Rust the enum discriminant carries the same
    /// information, so the two must be kept consistent.
    pub fn rtype(&self) -> u16 {
        match self {
            Rd::A(_) => TYPE_A,
            Rd::Aaaa(_) => TYPE_AAAA,
            Rd::Ns(_) => TYPE_NS,
            Rd::Cname(_) => TYPE_CNAME,
            Rd::Soa { .. } => TYPE_SOA,
            Rd::Txt(_) => TYPE_TXT,
            Rd::Srv { .. } => TYPE_SRV,
            Rd::Naptr { .. } => TYPE_NAPTR,
        }
    }
}

/// One resource record: the five fields every DNS record has, plus the raw
/// bytes they arrived as.
#[derive(Clone, Debug)]
pub struct Rr {
    /// The name this record is about, in the familiar dotted form. Often equal
    /// to the queried name, which optimization #3 exploits.
    pub owner: String,
    /// The same owner name in DNS wire form: a sequence of length-prefixed
    /// labels ending in a zero byte, so `a.example.com` is
    /// `\x01a\x07example\x03com\x00`. This is how it appears in the packet.
    pub owner_wire: Box<[u8]>,
    /// The CLASS field; `CLASS_IN` in practice.
    pub class: u16,
    /// Seconds this record may be cached. A cache stores an absolute deadline
    /// instead, and serves the entry until the clock passes it.
    pub ttl: u32,
    /// The parsed payload. Stages 0 and 1 store a converted form of this.
    pub data: Rd,
    /// The same payload exactly as it arrived in the DNS packet. A real
    /// resolver already has these bytes in its receive buffer, which is why
    /// stage 2 can cache a payload with a `memcpy` and no serialization.
    pub wire: Vec<u8>,
}

/// A response as it comes back from an authoritative server, before caching.
///
/// The three record sections are a single flat list on the wire; the header
/// merely says how many records fall into each. That is precisely the
/// representation optimization #2 restores, after the naive Rust version splits
/// them into three separate `Vec`s.
#[derive(Clone, Debug)]
pub struct Msg {
    /// The queried name -- the cache key, and the owner most answer records
    /// will turn out to have.
    pub qname: String,
    /// The queried TYPE. The same name cached for A and for AAAA are two
    /// distinct entries, so the type is part of the key.
    pub qtype: u16,
    /// Response code: 0 = NOERROR, 3 = NXDOMAIN (the name does not exist).
    /// Failures are cached too, so a resolver does not re-ask for a name that
    /// is known not to exist.
    pub rcode: u8,
    /// Records that answer the question directly.
    pub answer: Vec<Rr>,
    /// Records that point at the servers responsible for the zone. On a
    /// referral this holds the NS set; on a negative answer, the SOA whose
    /// `minimum` sets how long the "does not exist" may be cached.
    pub authority: Vec<Rr>,
    /// Records that are useful but were not asked for -- typically the A/AAAA
    /// "glue" for the name servers named in the authority section, saving the
    /// resolver a round trip.
    pub additional: Vec<Rr>,
}

// ---------------------------------------------------------------------------
// Synthetic traffic generator: ~80% of records are A/AAAA, which is what makes
// the "size of the largest enum variant" problem so expensive in practice.
// ---------------------------------------------------------------------------

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

const TLDS: [&str; 6] = ["com", "net", "org", "io", "dev", "co.uk"];

fn rand_name(rng: &mut Rng) -> String {
    let labels = 2 + rng.below(2) as usize;
    let mut s = String::new();
    for _ in 0..labels {
        let len = 3 + rng.below(9) as usize;
        for _ in 0..len {
            s.push((b'a' + rng.below(26) as u8) as char);
        }
        s.push('.');
    }
    s.push_str(TLDS[rng.below(6) as usize]);
    s
}

fn rr(owner: String, ttl: u32, data: Rd) -> Rr {
    let mut wire = Vec::new();
    crate::v2_wire::encode_rdata(&data, &mut wire);
    let owner_wire = crate::v2_wire::Name::from_text(&owner).0;
    Rr { owner, owner_wire, class: CLASS_IN, ttl, data, wire }
}

fn rand_rd(rng: &mut Rng) -> Rd {
    match rng.below(100) {
        0..=54 => Rd::A(Ipv4Addr::from(rng.next_u64() as u32)),
        55..=79 => Rd::Aaaa(Ipv6Addr::from(
            ((rng.next_u64() as u128) << 64) | rng.next_u64() as u128,
        )),
        80..=86 => Rd::Cname(rand_name(rng)),
        87..=91 => Rd::Ns(rand_name(rng)),
        92..=95 => Rd::Txt(vec![
            format!("v=spf1 include:_spf.{} ~all", rand_name(rng)).into_bytes(),
        ]),
        96..=97 => Rd::Srv {
            priority: rng.below(20) as u16,
            weight: rng.below(100) as u16,
            port: 1 + rng.below(65535) as u16,
            target: rand_name(rng),
        },
        98 => Rd::Soa {
            mname: rand_name(rng),
            rname: rand_name(rng),
            serial: rng.next_u64() as u32,
            refresh: 7200,
            retry: 3600,
            expire: 604800,
            minimum: 300,
        },
        _ => Rd::Naptr {
            order: rng.below(100) as u16,
            preference: rng.below(100) as u16,
            flags: "u".into(),
            services: "E2U+sip".into(),
            regexp: "!^.*$!sip:info@example.com!".into(),
            replacement: rand_name(rng),
        },
    }
}

pub fn gen_messages(n: usize, seed: u64) -> Vec<Msg> {
    let mut rng = Rng::new(seed);
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let qname = rand_name(&mut rng);

        // Most answer records are owned by the queried name itself -- that is
        // exactly the redundancy optimization #3 removes.
        let n_answer = 1 + rng.below(3) as usize;
        let mut answer = Vec::with_capacity(n_answer);
        for _ in 0..n_answer {
            answer.push(rr(qname.clone(), 60 + rng.below(3600) as u32, rand_rd(&mut rng)));
        }

        let n_auth = rng.below(3) as usize;
        let mut authority = Vec::with_capacity(n_auth);
        for _ in 0..n_auth {
            let owner = rand_name(&mut rng);
            authority.push(rr(owner, 172800, Rd::Ns(rand_name(&mut rng))));
        }

        let n_add = rng.below(3) as usize;
        let mut additional = Vec::with_capacity(n_add);
        for _ in 0..n_add {
            let owner = rand_name(&mut rng);
            additional.push(rr(owner, 172800, rand_rd(&mut rng)));
        }

        out.push(Msg { qname, qtype: TYPE_A, rcode: 0, answer, authority, additional });
    }
    out
}
