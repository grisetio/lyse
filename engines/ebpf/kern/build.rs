//! Emits `cfg(bpf_target_arch = "...")` so the programs read the right
//! `pt_regs` fields for the kernel they run on.

fn main() -> aya_build::Result<()> {
    aya_build::emit_bpf_target_arch_cfg()
}
