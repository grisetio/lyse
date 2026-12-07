#![forbid(unsafe_code)]

//! Minimal WebAssembly binary encoder for test modules (no `wat` dependency).

pub fn uleb(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

pub fn sleb(mut v: i64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            return;
        }
    }
}

pub fn name(s: &[u8], out: &mut Vec<u8>) {
    uleb(s.len() as u64, out);
    out.extend_from_slice(s);
}

fn vec_of(items: &[Vec<u8>]) -> Vec<u8> {
    let mut o = Vec::new();
    uleb(items.len() as u64, &mut o);
    for i in items {
        o.extend_from_slice(i);
    }
    o
}

/// Strings placed in a module by [`module`].
pub struct Names<'a> {
    pub import_module: &'a [u8],
    pub import_field: &'a [u8],
    pub export_func: &'a [u8],
    pub export_memory: &'a [u8],
    pub data_active: &'a [u8],
    pub data_passive: &'a [u8],
    pub module_name: &'a [u8],
    pub func_name: &'a [u8],
    pub local_name: &'a [u8],
    pub custom_name: &'a [u8],
    pub custom_data: &'a [u8],
}

/// A valid module exercising every core section kind.
pub fn module(n: &Names<'_>) -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    let mut section = |id: u8, body: Vec<u8>| {
        m.push(id);
        uleb(body.len() as u64, &mut m);
        m.extend_from_slice(&body);
    };
    // Types: 0 = (i32, i32) -> i32, 1 = () -> (), 2 = (v128) -> f64.
    section(
        1,
        vec_of(&[
            vec![0x60, 2, 0x7f, 0x7f, 1, 0x7f],
            vec![0x60, 0, 0],
            vec![0x60, 1, 0x7b, 1, 0x7c],
        ]),
    );
    // Imports: one function of type 1 and one immutable i64 global.
    let mut imp1 = Vec::new();
    name(n.import_module, &mut imp1);
    name(n.import_field, &mut imp1);
    imp1.extend_from_slice(&[0x00, 1]);
    let mut imp2 = Vec::new();
    name(n.import_module, &mut imp2);
    name(b"g", &mut imp2);
    imp2.extend_from_slice(&[0x03, 0x7e, 0]);
    section(2, vec_of(&[imp1, imp2]));
    // Functions 1 (add), 2 (start), 3 (simd).
    section(3, vec_of(&[vec![0], vec![1], vec![2]]));
    section(4, vec_of(&[vec![0x70, 0x01, 1, 2]]));
    section(5, vec_of(&[vec![0x01, 1, 2]]));
    // Global 1: mutable i32 = 42.
    section(6, vec_of(&[vec![0x7f, 1, 0x41, 42, 0x0b]]));
    let mut e1 = Vec::new();
    name(n.export_func, &mut e1);
    e1.extend_from_slice(&[0x00, 1]);
    let mut e2 = Vec::new();
    name(n.export_memory, &mut e2);
    e2.extend_from_slice(&[0x02, 0]);
    section(7, vec_of(&[e1, e2]));
    section(8, vec![2]);
    section(9, vec_of(&[vec![0x00, 0x41, 0, 0x0b, 1, 1]]));
    section(12, vec![2]);
    let body = |locals: &[u8], code: &[u8]| {
        let mut b = locals.to_vec();
        b.extend_from_slice(code);
        let mut o = Vec::new();
        uleb(b.len() as u64, &mut o);
        o.extend_from_slice(&b);
        o
    };
    let add = body(&[0], &[0x20, 0, 0x20, 1, 0x6a, 0x10, 0, 0x0b]);
    let start = body(
        &[1, 1, 0x7f],
        &[0x3f, 0, 0x1a, 0xfc, 0x09, 1, 0x41, 7, 0x24, 1, 0x0b],
    );
    let simd = body(&[0], &[0x20, 0, 0xfd, 0x21, 0, 0x0b]);
    section(10, vec_of(&[add, start, simd]));
    let mut d1 = vec![0x00, 0x41, 16, 0x0b];
    name(n.data_active, &mut d1);
    let mut d2 = vec![0x01];
    name(n.data_passive, &mut d2);
    section(11, vec_of(&[d1, d2]));
    // `name` custom section: module, function, and local names.
    let mut names = Vec::new();
    name(b"name", &mut names);
    let mut sub = Vec::new();
    name(n.module_name, &mut sub);
    names.push(0);
    uleb(sub.len() as u64, &mut names);
    names.extend_from_slice(&sub);
    let mut f = vec![1, 1];
    name(n.func_name, &mut f);
    names.push(1);
    uleb(f.len() as u64, &mut names);
    names.extend_from_slice(&f);
    let mut l = vec![1, 2, 1, 0];
    name(n.local_name, &mut l);
    names.push(2);
    uleb(l.len() as u64, &mut names);
    names.extend_from_slice(&l);
    section(0, names);
    let mut c = Vec::new();
    name(n.custom_name, &mut c);
    c.extend_from_slice(n.custom_data);
    section(0, c);
    m
}
