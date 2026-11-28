//! CPUID registers and CPUID/RDTSC timing (portable x86_64, no OS calls).

use std::hint::black_box;
use std::time::{Duration, Instant};

use quirk_proto::vm::{CpuidInfo, CpuidLeaf, TimingInfo, TimingStat};

/// Hypervisor leaf ranges probed: `0x40000000 + n * 0x100` for n in 0..16
/// (KVM / VirtualBox / Xen move their own signature up when they also expose
/// Hyper-V compatible leaves at the base).
const HV_BASES: u32 = 16;
/// Sub-leaves read per hypervisor range (base .. base + MAX_HV_SUBLEAVES).
const MAX_HV_SUBLEAVES: u32 = 0x10;
/// Dependent multiply-adds in the timing baseline.
pub const BASELINE_OPS: u32 = 100;
const MAX_SAMPLES: u32 = 5000;
const WARMUP: Duration = Duration::from_millis(20);

#[cfg(target_arch = "x86_64")]
mod arch {
    use core::arch::x86_64::{__cpuid_count, _mm_lfence, _rdtsc};

    // These intrinsics are `unsafe fn` on older toolchains and safe on newer
    // ones; CPUID, RDTSC and LFENCE exist on every x86_64 CPU.
    #[allow(unused_unsafe)]
    pub fn cpuid(leaf: u32, sub: u32) -> [u32; 4] {
        let r = unsafe { __cpuid_count(leaf, sub) };
        [r.eax, r.ebx, r.ecx, r.edx]
    }

    #[allow(unused_unsafe)]
    pub fn rdtsc() -> u64 {
        unsafe { _rdtsc() }
    }

    #[allow(unused_unsafe)]
    pub fn lfence() {
        unsafe { _mm_lfence() }
    }

    pub const SUPPORTED: bool = true;
}

#[cfg(not(target_arch = "x86_64"))]
mod arch {
    pub fn cpuid(_leaf: u32, _sub: u32) -> [u32; 4] {
        [0; 4]
    }
    pub fn rdtsc() -> u64 {
        0
    }
    pub fn lfence() {}
    pub const SUPPORTED: bool = false;
}

fn reg_bytes(regs: &[u32]) -> Vec<u8> {
    regs.iter().flat_map(|r| r.to_le_bytes()).collect()
}

/// Printable ASCII text of register bytes, NULs and padding trimmed.
pub fn reg_text(regs: &[u32]) -> String {
    let b = reg_bytes(regs);
    let s: String = b.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { ' ' }).collect();
    s.trim().to_string()
}

fn printable(regs: &[u32]) -> bool {
    let b = reg_bytes(regs);
    b.iter().any(|&c| c.is_ascii_alphabetic()) && b.iter().all(|&c| c == 0 || (0x20..0x7f).contains(&c))
}

fn leaf(leaf: u32, subleaf: u32, r: [u32; 4]) -> CpuidLeaf {
    CpuidLeaf { leaf, subleaf, eax: r[0], ebx: r[1], ecx: r[2], edx: r[3] }
}

pub fn collect() -> CpuidInfo {
    if !arch::SUPPORTED {
        return CpuidInfo::default();
    }
    let l0 = arch::cpuid(0, 0);
    let mut info = CpuidInfo {
        supported: true,
        max_basic_leaf: l0[0],
        // Vendor is EBX, EDX, ECX.
        vendor: reg_text(&[l0[1], l0[3], l0[2]]),
        ..Default::default()
    };
    let l1 = arch::cpuid(1, 0);
    info.hypervisor_bit = l1[2] & (1 << 31) != 0;
    info.leaves.push(leaf(1, 0, l1));

    let ext = arch::cpuid(0x8000_0000, 0)[0];
    if ext >= 0x8000_0004 {
        let mut regs = Vec::with_capacity(12);
        for l in 0x8000_0002..=0x8000_0004u32 {
            regs.extend_from_slice(&arch::cpuid(l, 0));
        }
        info.brand = reg_text(&regs).split_whitespace().collect::<Vec<_>>().join(" ");
    }

    for n in 0..HV_BASES {
        let base = 0x4000_0000 + n * 0x100;
        let r = arch::cpuid(base, 0);
        let in_range = r[0] > base && r[0] <= base + 0xFF;
        let signed = printable(&r[1..4]);
        // The base range is always reported (raw), the others only when they
        // carry a plausible hypervisor signature.
        if n > 0 && !(in_range && signed) {
            continue;
        }
        info.leaves.push(leaf(base, 0, r));
        if in_range {
            let last = r[0].min(base + MAX_HV_SUBLEAVES);
            for l in base + 1..=last {
                info.leaves.push(leaf(l, 0, arch::cpuid(l, 0)));
            }
        }
    }
    info
}

fn stat(mut v: Vec<u64>) -> TimingStat {
    if v.is_empty() {
        return TimingStat::default();
    }
    v.sort_unstable();
    let at = |q: usize| v[(v.len() - 1) * q / 100];
    TimingStat { min: v[0], median: at(50), p90: at(90) }
}

#[inline(never)]
fn chain(mut x: u64, n: u32) -> u64 {
    for i in 0..n {
        x = x.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(i as u64 | 1);
    }
    x
}

#[inline(always)]
fn start() -> u64 {
    arch::lfence();
    let t = arch::rdtsc();
    arch::lfence();
    t
}

#[inline(always)]
fn stop() -> u64 {
    arch::lfence();
    arch::rdtsc()
}

/// Interleaved RDTSC / CPUID / baseline samples. Returns `None` when timing
/// was not requested or is unavailable.
pub fn measure(samples: u32) -> Option<TimingInfo> {
    if samples == 0 || !arch::SUPPORTED {
        return None;
    }
    let n = samples.min(MAX_SAMPLES);
    // Spin so power saving does not stretch the first samples.
    let t = Instant::now();
    let mut x = 1u64;
    while t.elapsed() < WARMUP {
        x = chain(black_box(x), 64);
    }
    black_box(x);

    let ops = black_box(BASELINE_OPS);
    let (mut rd, mut cp, mut bl) = (Vec::with_capacity(n as usize), Vec::with_capacity(n as usize), Vec::with_capacity(n as usize));
    for i in 0..n {
        let a = start();
        let b = stop();
        if b >= a {
            rd.push(b - a);
        }

        let a = start();
        black_box(arch::cpuid(black_box(0), 0));
        let b = stop();
        if b >= a {
            cp.push(b - a);
        }

        let a = start();
        let v = chain(black_box(i as u64), ops);
        let b = stop();
        black_box(v);
        if b >= a {
            bl.push(b - a);
        }
    }
    Some(TimingInfo { samples: n, rdtsc: stat(rd), cpuid: stat(cp), baseline: stat(bl), baseline_ops: BASELINE_OPS })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_text() {
        // "VMwareVMware" as EBX, ECX, EDX of leaf 0x40000000.
        let regs = [u32::from_le_bytes(*b"VMwa"), u32::from_le_bytes(*b"reVM"), u32::from_le_bytes(*b"ware")];
        assert_eq!(reg_text(&regs), "VMwareVMware");
        assert!(printable(&regs));
        assert_eq!(reg_text(&[u32::from_le_bytes(*b"KVMK"), u32::from_le_bytes(*b"VMKV"), u32::from_le_bytes(*b"M\0\0\0")]), "KVMKVMKVM");
        assert!(!printable(&[0x0102_0304, 0, 0]));
        assert!(!printable(&[0, 0, 0]));
    }

    #[test]
    fn stats() {
        let s = stat((1..=100).collect());
        assert_eq!((s.min, s.median, s.p90), (1, 50, 90));
        assert_eq!(stat(vec![]).median, 0);
        assert_eq!(stat(vec![7]).p90, 7);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn cpuid_and_timing_on_this_cpu() {
        let c = collect();
        assert!(c.supported);
        assert!(!c.vendor.is_empty());
        assert!(c.leaves.iter().any(|l| l.leaf == 1));
        assert!(c.leaves.iter().any(|l| l.leaf == 0x4000_0000), "base hypervisor leaf is always reported");
        let t = measure(64).expect("timing");
        assert_eq!(t.samples, 64);
        assert!(t.cpuid.median > 0 && t.baseline.median > 0);
        assert!(t.cpuid.min <= t.cpuid.median && t.cpuid.median <= t.cpuid.p90);
        assert!(measure(0).is_none());
    }
}
