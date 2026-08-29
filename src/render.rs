//! Canonical text rendering for stages 0 and 1, so `main` can assert that all
//! three layouts hold exactly the same data.

use crate::type_name;
use crate::{v0_naive as v0, v1_staged as v1};

impl v0::Entry {
    pub fn render(&self) -> String {
        let mut s = String::new();
        for r in self.answer.iter().chain(&self.authority).chain(&self.additional) {
            let rd = match &r.data {
                v0::RecordData::A(a) => a.to_string(),
                v0::RecordData::Aaaa(a) => a.to_string(),
                v0::RecordData::Ns(n) | v0::RecordData::Cname(n) => n.0.clone(),
                v0::RecordData::Soa(x) => format!(
                    "{} {} {} {} {} {} {}",
                    x.mname.0, x.rname.0, x.serial, x.refresh, x.retry, x.expire, x.minimum
                ),
                v0::RecordData::Txt(t) => t
                    .0
                    .iter()
                    .map(|b| format!("\"{}\"", String::from_utf8_lossy(b)))
                    .collect::<Vec<_>>()
                    .join(" "),
                v0::RecordData::Srv(x) => {
                    format!("{} {} {} {}", x.priority, x.weight, x.port, x.target.0)
                }
                v0::RecordData::Naptr(x) => format!(
                    "{} {} {} {} {} {}",
                    x.order, x.preference, x.flags, x.services, x.regexp, x.replacement.0
                ),
            };
            s.push_str(&format!(
                "{} {} {} {} {}\n",
                r.owner.0, r.ttl, type_name(r.rtype), r.class, rd
            ));
        }
        s
    }
}

impl v1::Entry {
    pub fn render(&self) -> String {
        let mut s = String::new();
        for r in self.records.iter() {
            let rd = match &r.data {
                v1::RecordData::A(a) => a.to_string(),
                v1::RecordData::Aaaa(a) => a.to_string(),
                v1::RecordData::Ns(n) | v1::RecordData::Cname(n) => n.0.to_string(),
                v1::RecordData::Soa(x) => format!(
                    "{} {} {} {} {} {} {}",
                    x.mname.0, x.rname.0, x.serial, x.refresh, x.retry, x.expire, x.minimum
                ),
                v1::RecordData::Txt(t) => t
                    .0
                    .iter()
                    .map(|b| format!("\"{}\"", String::from_utf8_lossy(b)))
                    .collect::<Vec<_>>()
                    .join(" "),
                v1::RecordData::Srv(x) => {
                    format!("{} {} {} {}", x.priority, x.weight, x.port, x.target.0)
                }
                v1::RecordData::Naptr(x) => format!(
                    "{} {} {} {} {} {}",
                    x.order, x.preference, x.flags, x.services, x.regexp, x.replacement.0
                ),
            };
            s.push_str(&format!(
                "{} {} {} {} {}\n",
                self.owner_of(r),
                r.ttl,
                type_name(r.rtype),
                r.class,
                rd
            ));
        }
        s
    }
}


// ---------------------------------------------------------------------------
// The serve path. Stages 0 and 1 hold *parsed* records, so answering a cache
// hit means walking those structs and re-serializing every field, including
// re-encoding every domain name label by label. Compare `v2_wire::Entry::serve`.
// ---------------------------------------------------------------------------

use crate::v2_wire::encode_name;

fn put_u16(v: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u32(v: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_char_str(s: &[u8], out: &mut Vec<u8>) {
    out.push(s.len() as u8);
    out.extend_from_slice(s);
}

fn header(owner: &str, rtype: u16, class: u16, ttl: u32, out: &mut Vec<u8>) -> usize {
    encode_name(owner, out);
    put_u16(rtype, out);
    put_u16(class, out);
    put_u32(ttl, out);
    let at = out.len();
    out.extend_from_slice(&[0, 0]); // RDLENGTH placeholder
    at
}

fn patch_len(at: usize, out: &mut Vec<u8>) {
    let len = (out.len() - at - 2) as u16;
    out[at..at + 2].copy_from_slice(&len.to_be_bytes());
}

impl v0::Entry {
    pub fn serve(&self, out: &mut Vec<u8>) {
        out.clear();
        for r in self.answer.iter().chain(&self.authority).chain(&self.additional) {
            let at = header(&r.owner.0, r.rtype, r.class, r.ttl, out);
            match &r.data {
                v0::RecordData::A(a) => out.extend_from_slice(&a.octets()),
                v0::RecordData::Aaaa(a) => out.extend_from_slice(&a.octets()),
                v0::RecordData::Ns(n) | v0::RecordData::Cname(n) => encode_name(&n.0, out),
                v0::RecordData::Soa(x) => {
                    encode_name(&x.mname.0, out);
                    encode_name(&x.rname.0, out);
                    for v in [x.serial, x.refresh, x.retry, x.expire, x.minimum] {
                        put_u32(v, out);
                    }
                }
                v0::RecordData::Txt(t) => {
                    for b in &t.0 {
                        put_char_str(b, out);
                    }
                }
                v0::RecordData::Srv(x) => {
                    put_u16(x.priority, out);
                    put_u16(x.weight, out);
                    put_u16(x.port, out);
                    encode_name(&x.target.0, out);
                }
                v0::RecordData::Naptr(x) => {
                    put_u16(x.order, out);
                    put_u16(x.preference, out);
                    for f in [&x.flags, &x.services, &x.regexp] {
                        put_char_str(f.as_bytes(), out);
                    }
                    encode_name(&x.replacement.0, out);
                }
            }
            patch_len(at, out);
        }
    }
}

impl v1::Entry {
    pub fn serve(&self, out: &mut Vec<u8>) {
        out.clear();
        for r in self.records.iter() {
            let at = header(self.owner_of(r), r.rtype, r.class, r.ttl, out);
            match &r.data {
                v1::RecordData::A(a) => out.extend_from_slice(&a.octets()),
                v1::RecordData::Aaaa(a) => out.extend_from_slice(&a.octets()),
                v1::RecordData::Ns(n) | v1::RecordData::Cname(n) => encode_name(&n.0, out),
                v1::RecordData::Soa(x) => {
                    encode_name(&x.mname.0, out);
                    encode_name(&x.rname.0, out);
                    for v in [x.serial, x.refresh, x.retry, x.expire, x.minimum] {
                        put_u32(v, out);
                    }
                }
                v1::RecordData::Txt(t) => {
                    for b in t.0.iter() {
                        put_char_str(b, out);
                    }
                }
                v1::RecordData::Srv(x) => {
                    put_u16(x.priority, out);
                    put_u16(x.weight, out);
                    put_u16(x.port, out);
                    encode_name(&x.target.0, out);
                }
                v1::RecordData::Naptr(x) => {
                    put_u16(x.order, out);
                    put_u16(x.preference, out);
                    for f in [&x.flags, &x.services, &x.regexp] {
                        put_char_str(f.as_bytes(), out);
                    }
                    encode_name(&x.replacement.0, out);
                }
            }
            patch_len(at, out);
        }
    }
}
