#![forbid(unsafe_code)]

//! Minimal arm64 Mach-O 64 writer for synthetic test binaries.
//!
//! Every section's file offset is its address minus [`IMAGE_BASE`], so
//! fixtures can compute pointers before the file exists. Callers pick
//! addresses at or above `IMAGE_BASE + 0x1000`.

pub const IMAGE_BASE: u64 = 0x1_0000_0000;

#[derive(Debug, Clone)]
pub struct Sect<'a> {
    pub seg: &'a [u8],
    pub name: &'a [u8],
    pub addr: u64,
    pub data: Vec<u8>,
}

impl<'a> Sect<'a> {
    pub fn new(seg: &'a [u8], name: &'a [u8], addr: u64, data: &[u8]) -> Self {
        Self {
            seg,
            name,
            addr,
            data: data.to_vec(),
        }
    }
}

fn name16(n: &[u8]) -> [u8; 16] {
    let mut a = [0u8; 16];
    let k = n.len().min(16);
    a[..k].copy_from_slice(&n[..k]);
    a
}

/// Build the image. `code_signature` is appended 16-byte aligned after the
/// last section and referenced by `LC_CODE_SIGNATURE`.
pub fn macho64(sects: &[Sect<'_>], code_signature: Option<&[u8]>) -> Vec<u8> {
    let mut segs: Vec<(&[u8], Vec<&Sect<'_>>)> = Vec::new();
    for s in sects {
        match segs.iter_mut().find(|(n, _)| *n == s.seg) {
            Some((_, v)) => v.push(s),
            None => segs.push((s.seg, vec![s])),
        }
    }
    let mut cmds = Vec::new();
    for (seg, ss) in &segs {
        // `__TEXT` maps the header too, as in real images.
        let lo = if *seg == b"__TEXT" {
            IMAGE_BASE
        } else {
            ss.iter().map(|s| s.addr).min().unwrap_or(IMAGE_BASE)
        };
        let hi = ss
            .iter()
            .map(|s| s.addr + s.data.len() as u64)
            .max()
            .unwrap_or(IMAGE_BASE);
        let mut c = Vec::new();
        c.extend_from_slice(&0x19u32.to_le_bytes());
        c.extend_from_slice(&((72 + 80 * ss.len()) as u32).to_le_bytes());
        c.extend_from_slice(&name16(seg));
        for v in [lo, hi - lo, lo - IMAGE_BASE, hi - lo] {
            c.extend_from_slice(&v.to_le_bytes());
        }
        c.extend_from_slice(&5u32.to_le_bytes());
        c.extend_from_slice(&5u32.to_le_bytes());
        c.extend_from_slice(&(ss.len() as u32).to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        for s in ss {
            c.extend_from_slice(&name16(s.name));
            c.extend_from_slice(&name16(seg));
            c.extend_from_slice(&s.addr.to_le_bytes());
            c.extend_from_slice(&(s.data.len() as u64).to_le_bytes());
            c.extend_from_slice(&((s.addr - IMAGE_BASE) as u32).to_le_bytes());
            c.extend_from_slice(&[0u8; 28]);
        }
        cmds.push(c);
    }
    let end = sects
        .iter()
        .map(|s| s.addr - IMAGE_BASE + s.data.len() as u64)
        .max()
        .unwrap_or(0x1000) as usize;
    let sig_off = end.div_ceil(16) * 16;
    if let Some(sig) = code_signature {
        let mut c = Vec::new();
        c.extend_from_slice(&0x1du32.to_le_bytes());
        c.extend_from_slice(&16u32.to_le_bytes());
        c.extend_from_slice(&(sig_off as u32).to_le_bytes());
        c.extend_from_slice(&(sig.len() as u32).to_le_bytes());
        cmds.push(c);
    }
    let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
    let mut f = Vec::new();
    for v in [
        0xfeed_facfu32,
        0x0100_000c,
        0,
        2,
        cmds.len() as u32,
        sizeofcmds as u32,
        0,
        0,
    ] {
        f.extend_from_slice(&v.to_le_bytes());
    }
    for c in &cmds {
        f.extend_from_slice(c);
    }
    assert!(f.len() <= 0x1000, "load commands overlap section data");
    for s in sects {
        let o = (s.addr - IMAGE_BASE) as usize;
        if f.len() < o + s.data.len() {
            f.resize(o + s.data.len(), 0);
        }
        f[o..o + s.data.len()].copy_from_slice(&s.data);
    }
    if let Some(sig) = code_signature {
        f.resize(sig_off, 0);
        f.extend_from_slice(sig);
    }
    f
}

/// Encode a `CS_SuperBlob` from `(slot, magic, payload)` blobs.
pub fn superblob(blobs: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let header = 12 + 8 * blobs.len();
    let mut body = Vec::new();
    let mut index = Vec::new();
    for (slot, magic, payload) in blobs {
        index.push((*slot, (header + body.len()) as u32));
        body.extend_from_slice(&magic.to_be_bytes());
        body.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
        body.extend_from_slice(payload);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&0xfade_0cc0u32.to_be_bytes());
    out.extend_from_slice(&((header + body.len()) as u32).to_be_bytes());
    out.extend_from_slice(&(blobs.len() as u32).to_be_bytes());
    for (slot, off) in index {
        out.extend_from_slice(&slot.to_be_bytes());
        out.extend_from_slice(&off.to_be_bytes());
    }
    out.extend_from_slice(&body);
    out
}

/// A CodeDirectory payload (after magic and length) with identifier and
/// team ID strings.
pub fn code_directory(ident: &[u8], team: &[u8]) -> Vec<u8> {
    // Fixed header through teamOffset is 0x34 bytes including magic+length;
    // the payload here starts after those 8 bytes.
    let fixed = 0x34usize;
    let ident_off = fixed;
    let team_off = ident_off + ident.len() + 1;
    let mut p = Vec::new();
    for v in [0x0002_0200u32, 0x2_0000, 0, ident_off as u32, 0, 0, 0x1000] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    // hashSize, hashType, platform, pageSize, spare2
    p.extend_from_slice(&[32, 2, 0, 12]);
    p.extend_from_slice(&0u32.to_be_bytes());
    // scatterOffset (0x20200), teamOffset (0x20200)
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&(team_off as u32).to_be_bytes());
    assert_eq!(p.len() + 8, fixed);
    p.extend_from_slice(ident);
    p.push(0);
    p.extend_from_slice(team);
    p.push(0);
    p
}
