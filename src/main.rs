//! Memory-layout study of a DNS cache entry, following Cloudflare's
//! "Cutting our DNS cache memory in half" work on 1.1.1.1 (Big Pineapple).
//! https://blog.cloudflare.com/dns-cache-memory-optimization-1111/
//!
//!   stage 0  v0_naive   -- the straightforward layout
//!   stage 1  v1_staged  -- Box<[T]>, section offsets, Option<owner>, boxed variants
//!   stage 2  v2_wire    -- ... plus record payloads in one contiguous wire blob
//!
//! Run with:  cargo run --release

mod alloc;
mod model;
mod render;
mod v0_naive;
mod v1_staged;
mod v2_wire;

#[global_allocator]
static A: alloc::Counting = alloc::Counting;

use model::*;
use std::collections::HashMap;
use std::mem::size_of;
use std::time::Instant;

pub fn type_name(t: u16) -> &'static str {
    match t {
        TYPE_A => "A",
        TYPE_NS => "NS",
        TYPE_CNAME => "CNAME",
        TYPE_SOA => "SOA",
        TYPE_TXT => "TXT",
        TYPE_AAAA => "AAAA",
        TYPE_SRV => "SRV",
        TYPE_NAPTR => "NAPTR",
        _ => "TYPE?",
    }
}

const N: usize = 200_000;
const ROUNDS: usize = 7;

struct Stats {
    name: &'static str,
    inline: usize,
    heap_per_entry: f64,
    allocs_per_entry: f64,
    insert_per_s: f64,
    lookup_ns: f64,
    serve_ns: f64,
}

fn report(s: &Stats, base: Option<&Stats>) {
    let total = s.inline as f64 + s.heap_per_entry;
    let delta = |v: f64, b: f64| {
        if b == 0.0 { String::new() } else { format!("  ({:+.0}%)", (v - b) / b * 100.0) }
    };
    let (bt, ba, bi, bl, bs) = match base {
        Some(b) => (
            b.inline as f64 + b.heap_per_entry,
            b.allocs_per_entry,
            b.insert_per_s,
            b.lookup_ns,
            b.serve_ns,
        ),
        None => (0.0, 0.0, 0.0, 0.0, 0.0),
    };
    println!("  {:<26} {}", "layout", s.name);
    println!("  {:<26} {} B", "size_of::<Entry>()", s.inline);
    println!("  {:<26} {:.0} B", "heap per entry", s.heap_per_entry);
    println!("  {:<26} {:.0} B{}", "TOTAL per entry", total, delta(total, bt));
    println!("  {:<26} {:.2}{}", "allocations per entry", s.allocs_per_entry, delta(s.allocs_per_entry, ba));
    println!("  {:<26} {:.0}/s{}", "insert throughput", s.insert_per_s, delta(s.insert_per_s, bi));
    println!("  {:<26} {:.0} ns{}", "lookup + decode", s.lookup_ns, delta(s.lookup_ns, bl));
    println!("  {:<26} {:.0} ns{}", "serve cache hit", s.serve_ns, delta(s.serve_ns, bs));
    println!();
}

/// Build `N` entries, then measure: retained heap, allocation count, insert
/// throughput into the cache map, and average lookup+read latency.
macro_rules! measure {
    ($name:expr, $ty:ty, $msgs:expr, $keys:expr) => {{
        let msgs: &Vec<Msg> = $msgs;
        let keys: &Vec<Box<str>> = $keys;

        // --- retained heap for the entries alone -------------------------
        let mut store: Vec<$ty> = Vec::with_capacity(msgs.len());
        let before = alloc::snapshot();
        for m in msgs.iter() {
            store.push(<$ty>::from_msg(m, 0));
        }
        let (bytes, allocs) = alloc::since(before);
        // Free the measurement copy so the timing runs below see only the map.
        drop(store);

        // --- insert throughput, best of ROUNDS ---------------------------
        let mut insert_s = f64::MAX;
        let mut map: HashMap<Box<str>, $ty> = HashMap::new();
        for _ in 0..ROUNDS {
            map = HashMap::with_capacity(msgs.len() * 2);
            let t0 = Instant::now();
            for (k, m) in keys.iter().zip(msgs.iter()) {
                map.insert(k.clone(), <$ty>::from_msg(m, 0));
            }
            insert_s = insert_s.min(t0.elapsed().as_secs_f64());
        }

        // --- lookup latency, scattered access order, best of ROUNDS -------
        let mut rng = Rng::new(0xC0FFEE);
        let probes: Vec<&Box<str>> =
            (0..msgs.len()).map(|_| &keys[rng.below(keys.len() as u64) as usize]).collect();
        let mut lookup_s = f64::MAX;
        for _ in 0..ROUNDS {
            let t1 = Instant::now();
            let mut acc = 0u64;
            for k in &probes {
                if let Some(e) = map.get(k.as_ref()) {
                    if e.is_hit(0, TYPE_A) {
                        acc = acc.wrapping_add(e.checksum());
                    }
                }
            }
            lookup_s = lookup_s.min(t1.elapsed().as_secs_f64());
            std::hint::black_box(acc);
        }
        // --- serve path: write the cached response back out on the wire ---
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let mut serve_s = f64::MAX;
        for _ in 0..ROUNDS {
            let t2 = Instant::now();
            let mut n = 0u64;
            for k in &probes {
                if let Some(e) = map.get(k.as_ref()) {
                    e.serve(&mut buf);
                    n += buf.len() as u64;
                }
            }
            serve_s = serve_s.min(t2.elapsed().as_secs_f64());
            std::hint::black_box(n);
        }
        drop(map);

        Stats {
            name: $name,
            inline: size_of::<$ty>(),
            heap_per_entry: bytes as f64 / msgs.len() as f64,
            allocs_per_entry: allocs as f64 / msgs.len() as f64,
            insert_per_s: msgs.len() as f64 / insert_s,
            lookup_ns: lookup_s * 1e9 / probes.len() as f64,
            serve_ns: serve_s * 1e9 / probes.len() as f64,
        }
    }};
}

fn main() {
    let msgs = gen_messages(N, 0x5EED);
    let keys: Vec<Box<str>> = msgs.iter().map(|m| m.qname.as_str().into()).collect();

    // ---- 1. correctness: all three layouts hold identical data ----------
    for m in msgs.iter().take(2000) {
        let a = v0_naive::Entry::from_msg(m, 0).render();
        let b = v1_staged::Entry::from_msg(m, 0).render();
        let c = v2_wire::Entry::from_msg(m, 0).render();
        assert_eq!(a, b, "stage 1 diverged");
        assert_eq!(a, c, "stage 2 diverged");

        let (mut w0, mut w1, mut w2) = (Vec::new(), Vec::new(), Vec::new());
        v0_naive::Entry::from_msg(m, 0).serve(&mut w0);
        v1_staged::Entry::from_msg(m, 0).serve(&mut w1);
        v2_wire::Entry::from_msg(m, 0).serve(&mut w2);
        assert_eq!(w0, w1, "stage 1 wire output diverged");
        assert_eq!(w0, w2, "stage 2 wire output diverged");
    }
    println!("all three layouts render and serialize identically over 2000 responses\n");

    // ---- 2. static layout ----------------------------------------------
    println!("=== inline sizes (mem::size_of) ===");
    println!("  {:<34} {:>4} B", "v0 RecordData (biggest variant wins)", size_of::<v0_naive::RecordData>());
    println!("  {:<34} {:>4} B", "v1 RecordData (large variants boxed)", size_of::<v1_staged::RecordData>());
    println!("  {:<34} {:>4} B", "v0 Record", size_of::<v0_naive::Record>());
    println!("  {:<34} {:>4} B", "v1 Record", size_of::<v1_staged::Record>());
    println!("  {:<34} {:>4} B", "v2 Record (metadata only)", size_of::<v2_wire::Record>());
    println!("  {:<34} {:>4} B", "v0 Entry", size_of::<v0_naive::Entry>());
    println!("  {:<34} {:>4} B", "v1 Entry", size_of::<v1_staged::Entry>());
    println!("  {:<34} {:>4} B", "v2 Entry", size_of::<v2_wire::Entry>());
    println!();

    // ---- 3. measured cost + throughput ---------------------------------
    println!("=== measured over {N} cached responses ===\n");
    let s0 = measure!("stage 0: naive", v0_naive::Entry, &msgs, &keys);
    let s1 = measure!("stage 1: Box<[T]> + offsets + Option<owner> + boxed variants", v1_staged::Entry, &msgs, &keys);
    let s2 = measure!("stage 2: + rdata in one wire blob", v2_wire::Entry, &msgs, &keys);
    report(&s0, None);
    report(&s1, Some(&s0));
    report(&s2, Some(&s0));

    // ---- 4. what it means at fleet scale -------------------------------
    let per0 = s0.inline as f64 + s0.heap_per_entry;
    let per2 = s2.inline as f64 + s2.heap_per_entry;
    const FLEET_ENTRIES: f64 = 250e9;
    println!("=== extrapolated to {:.0} billion cached entries ===", FLEET_ENTRIES / 1e9);
    println!("  stage 0: {:.1} TB", per0 * FLEET_ENTRIES / 1e12);
    println!("  stage 2: {:.1} TB", per2 * FLEET_ENTRIES / 1e12);
    println!("  saved:   {:.1} TB", (per0 - per2) * FLEET_ENTRIES / 1e12);

    // ---- 5. the read paths, exercised ----------------------------------
    let rich = msgs
        .iter()
        .max_by_key(|m| m.answer.len() + m.authority.len() + m.additional.len())
        .unwrap();

    let e0 = v0_naive::Entry::from_msg(rich, 0);
    let e1 = v1_staged::Entry::from_msg(rich, 0);
    println!("\n=== how each stage stores the query name (opt #1) ===");
    println!("  stage 0  String    {:>2} inline bytes + heap   {}", size_of::<String>(), e0.qname);
    println!("  stage 1  Box<str>  {:>2} inline bytes + heap   {}", size_of::<Box<str>>(), e1.qname);

    println!("\n=== stage 1: sections are slices of one array (opt #2) ===");
    println!(
        "  answer={} authority={} additional={}  (2 x u16 instead of 2 x Vec)",
        e1.answer().len(),
        e1.authority().len(),
        e1.additional().len()
    );
    let inherited = e1.records.iter().filter(|r| r.owner.is_none()).count();
    println!(
        "  {}/{} records inherit the owner from the cache key (opt #3)",
        inherited,
        e1.records.len()
    );

    let e2 = v2_wire::Entry::from_msg(rich, 0);
    println!("\n=== stage 2: reads come straight out of the blob (opt #5) ===");
    println!(
        "  qname           0 inline bytes, folded into the blob   {}",
        v2_wire::Name(e2.qname().into()).to_text()
    );
    let owner_allocs = e2.records.iter().filter(|r| r.owner.is_some()).count();
    println!(
        "  blob           {} bytes: qname + every rdata, in one allocation",
        e2.blob.len()
    );
    println!(
        "  allocations    2 (records + blob) + {} non-inherited owner names",
        owner_allocs
    );
    for v in e2.iter() {
        let typed = match (v.as_a(), v.as_aaaa()) {
            (Some(a), _) => format!("  ->  {a}"),
            (_, Some(a)) => format!("  ->  {a}"),
            _ => String::new(),
        };
        println!(
            "  {:<11} {:<6} ttl={:<6} rdata={:>3} B (memcpy, no parse){}",
            format!("{:?}", v.section),
            type_name(v.rtype),
            v.ttl,
            v.wire_rdata().len(),
            typed
        );
    }
}
