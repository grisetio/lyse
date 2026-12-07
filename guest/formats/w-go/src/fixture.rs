#![forbid(unsafe_code)]

//! Minimal ELF64 and Mach-O 64 writers for synthetic Go test binaries.
//!
//! They emit only what `object` needs to find sections: an ELF header with a
//! section table, or a Mach-O header with `LC_SEGMENT_64` commands.

/// `(name, virtual address, contents)`.
pub type Section<'a> = (&'a [u8], u64, &'a [u8]);

/// Little-endian ELF64 executable with the given `PROGBITS` sections.
pub fn elf64(machine: u16, sections: &[Section<'_>]) -> Vec<u8> {
    let mut f = vec![0u8; 64];
    let mut placed = Vec::new();
    for (_, addr, data) in sections {
        f.resize(f.len().div_ceil(16) * 16, 0);
        placed.push((f.len(), *addr, data.len()));
        f.extend_from_slice(data);
    }
    let mut shstr = vec![0u8];
    let mut name_offs = Vec::new();
    for (name, _, _) in sections {
        name_offs.push(shstr.len() as u32);
        shstr.extend_from_slice(name);
        shstr.push(0);
    }
    let shstr_name = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");
    let shstr_off = f.len();
    f.extend_from_slice(&shstr);
    f.resize(f.len().div_ceil(8) * 8, 0);
    let shoff = f.len();
    let sh =
        |f: &mut Vec<u8>, name: u32, ty: u32, flags: u64, addr: u64, off: usize, size: usize| {
            f.extend_from_slice(&name.to_le_bytes());
            f.extend_from_slice(&ty.to_le_bytes());
            f.extend_from_slice(&flags.to_le_bytes());
            f.extend_from_slice(&addr.to_le_bytes());
            f.extend_from_slice(&(off as u64).to_le_bytes());
            f.extend_from_slice(&(size as u64).to_le_bytes());
            f.extend_from_slice(&[0u8; 8]);
            f.extend_from_slice(&1u64.to_le_bytes());
            f.extend_from_slice(&0u64.to_le_bytes());
        };
    sh(&mut f, 0, 0, 0, 0, 0, 0);
    for (i, (off, addr, size)) in placed.iter().enumerate() {
        sh(&mut f, name_offs[i], 1, 2, *addr, *off, *size);
    }
    sh(&mut f, shstr_name, 3, 0, 0, shstr_off, shstr.len());
    let shnum = sections.len() as u16 + 2;
    let h = &mut f[..64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = 2;
    h[5] = 1;
    h[6] = 1;
    h[16..18].copy_from_slice(&2u16.to_le_bytes());
    h[18..20].copy_from_slice(&machine.to_le_bytes());
    h[20..24].copy_from_slice(&1u32.to_le_bytes());
    h[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    h[52..54].copy_from_slice(&64u16.to_le_bytes());
    h[54..56].copy_from_slice(&56u16.to_le_bytes());
    h[58..60].copy_from_slice(&64u16.to_le_bytes());
    h[60..62].copy_from_slice(&shnum.to_le_bytes());
    h[62..64].copy_from_slice(&(shnum - 1).to_le_bytes());
    f
}

fn name16(n: &[u8]) -> [u8; 16] {
    let mut a = [0u8; 16];
    let k = n.len().min(16);
    a[..k].copy_from_slice(&n[..k]);
    a
}

/// `(segment name, vmaddr, sections)`; section addresses are assigned in order.
pub type Segment<'a> = (&'a [u8], u64, Vec<(&'a [u8], &'a [u8])>);

/// Little-endian arm64 Mach-O 64 executable.
pub fn macho64(segments: &[Segment<'_>]) -> Vec<u8> {
    let nsects: usize = segments.iter().map(|s| s.2.len()).sum();
    let sizeofcmds = segments.len() * 72 + nsects * 80;
    let mut data_off = (32 + sizeofcmds).div_ceil(16) * 16;
    let mut cmds = Vec::new();
    let mut body = Vec::new();
    for (segname, vmaddr, sects) in segments {
        let seg_file = data_off;
        let mut sec_hdrs = Vec::new();
        let mut addr = *vmaddr;
        for (name, data) in sects {
            let off = data_off;
            let mut s = Vec::new();
            s.extend_from_slice(&name16(name));
            s.extend_from_slice(&name16(segname));
            s.extend_from_slice(&addr.to_le_bytes());
            s.extend_from_slice(&(data.len() as u64).to_le_bytes());
            s.extend_from_slice(&(off as u32).to_le_bytes());
            s.extend_from_slice(&[0u8; 4 * 7]);
            sec_hdrs.push(s);
            body.push((off, data.to_vec()));
            let padded = data.len().div_ceil(16) * 16;
            data_off += padded;
            addr += padded as u64;
        }
        let size = (data_off - seg_file) as u64;
        let mut c = Vec::new();
        c.extend_from_slice(&0x19u32.to_le_bytes());
        c.extend_from_slice(&((72 + 80 * sects.len()) as u32).to_le_bytes());
        c.extend_from_slice(&name16(segname));
        c.extend_from_slice(&vmaddr.to_le_bytes());
        c.extend_from_slice(&size.to_le_bytes());
        c.extend_from_slice(&(seg_file as u64).to_le_bytes());
        c.extend_from_slice(&size.to_le_bytes());
        c.extend_from_slice(&5u32.to_le_bytes());
        c.extend_from_slice(&5u32.to_le_bytes());
        c.extend_from_slice(&(sects.len() as u32).to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        for s in sec_hdrs {
            c.extend_from_slice(&s);
        }
        cmds.extend_from_slice(&c);
    }
    let mut f = Vec::new();
    f.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    f.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&2u32.to_le_bytes());
    f.extend_from_slice(&(segments.len() as u32).to_le_bytes());
    f.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&cmds);
    for (off, d) in body {
        f.resize(off, 0);
        f.extend_from_slice(&d);
    }
    f.resize(data_off, 0);
    f
}
