# Shrinking a DNS cache entry in Rust

A runnable study of the memory optimizations Cloudflare applied to the 1.1.1.1
resolver's DNS cache, from
[*Cutting our DNS cache memory in half*](https://blog.cloudflare.com/dns-cache-memory-optimization-1111/).

The same cached DNS responses are stored three ways, and the program measures
what each layout actually costs — inline size, retained heap, allocation count,
insert throughput, lookup latency, and cache-hit serve latency.

```
cargo run --release
```

The types carry a DNS primer in their doc comments — what an owner name, TTL,
RDATA, RDLENGTH and the three record sections actually are, and why each one
makes the layout cost what it does. `src/model.rs` is the place to start:

```
cargo doc --no-deps --open
```

## The three layouts

| file | stage | what changed |
|---|---|---|
| `src/v0_naive.rs` | 0 | the straightforward translation of the DNS wire format into Rust types |
| `src/v1_staged.rs` | 1 | optimizations #1–#4 |
| `src/v2_wire.rs` | 2 | optimizations #1–#3 plus #5 (record data kept in wire format) |

All three are built from the same `model::Msg` values, and `main` asserts that
they render and re-serialize **byte-identically** before benchmarking — the
savings do not come from storing less information.

## The optimizations, and where they live

**#1 — `Vec<T>` → `Box<[T]>`, `String` → `Box<str>`.** A cached response never
grows, so `Vec`'s `capacity` field is 8 dead bytes per collection and its growth
slack is dead heap. `v1_staged.rs`: every collection is a boxed slice; `qname`
is a `Box<str>`.

**#2 — three section vectors → one array + two `u16` offsets.** Answer,
authority and additional become `records: Box<[Record]>` with `answer_end` and
`authority_end`. Two pointer+length pairs (32 bytes) become two `u16` (4 bytes).
See `v1_staged::Entry::{answer, authority, additional}`.

**#3 — `owner: Box<Name>` → `owner: Option<Box<Name>>`.** Most answer records
are owned by the name that was queried, which is already the cache key. `None`
means "inherit from the key", removing both the pointer target and the name
bytes. Resolved on read in `owner_of` / `RecordIter`.

**#4 — box the large enum variants.** `v0::RecordData` is as big as its NAPTR
variant, so every A record pays 104 bytes to hold 4 useful ones. `v1::RecordData`
keeps `A`/`Aaaa` inline and boxes the rest: **104 B → 24 B**.

**#5 — keep record data in wire format.** #4 trades size for scattered
allocations. Stage 2 removes the payload from `Record` entirely and puts every
variable-length byte of the entry into one contiguous allocation:

```
[qname wire name][len:u16][rdata][len:u16][rdata]...
```

`Record` becomes 16 bytes of pure metadata, and `RecordIter` walks the record
array and the blob with two slice cursors in lockstep. Because the bytes are
already exactly what goes back on the wire, `v2_wire::Entry::serve` answers a
cache hit with `extend_from_slice` and no serialization at all — compare it
against the `serve` implementations in `src/render.rs`, which must walk parsed
structs and re-encode every domain name label by label.

## Measured

200 000 synthetic responses (~2.6 records each, ~80% A/AAAA to match real
traffic), best of 7 rounds, Apple silicon, `--release` with LTO. Heap is
measured by a counting `GlobalAlloc` in `src/alloc.rs`, not estimated.

| | stage 0 | stage 1 | stage 2 |
|---|---|---|---|
| `size_of::<Entry>()` | 104 B | 48 B | 48 B |
| heap per entry | 1378 B | 335 B | 245 B |
| **total per entry** | **1482 B** | **383 B** (−74%) | **293 B** (−80%) |
| allocations per entry | 13.2 | 9.5 (−28%) | 6.0 (−54%) |
| insert throughput | 4.85 M/s | 6.81 M/s (+40%) | 5.86 M/s (+21%) |
| lookup + decode | 180 ns | 166 ns (−8%) | 192 ns (+7%) |
| serve cache hit | 671 ns | 651 ns (−3%) | **369 ns (−45%)** |

At 250 billion entries that is roughly **370 TB → 73 TB**.

## Notes on the numbers

- Absolute per-entry sizes are larger than the article's 953 B → 420 B because
  the synthetic responses here carry longer names and more authority/additional
  records. The *shape* of the result is what transfers.
- Stage 2 is marginally **slower** than stage 1 on the decode-heavy read path,
  and that is the honest trade: stage 1 keeps `A` payloads inline in the record
  array, while stage 2 reads them from a second allocation. Stage 2 wins where a
  resolver actually spends its time — serving bytes back out — and it wins on
  memory, which was the goal.
- Stage 2's insert path copies rdata straight from `Rr::wire`, the bytes as they
  arrived in the packet. This is not cheating: a real resolver already has those
  bytes in its receive buffer, which is precisely why this layout is cheap to
  populate.
