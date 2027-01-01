#![no_std]
#![no_main]

mod process;
mod scheduler;

use aya_ebpf::{
    helpers::{bpf_get_smp_processor_id, bpf_ktime_get_ns},
    macros::map,
    maps::{PerCpuArray, RingBuf},
};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

#[map]
static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

const BPF_RB_NO_WAKEUP: u64 = 1;

fn emit<T: 'static>(event: T) {
    if let Some(mut entry) = EVENTS.reserve::<T>(0) {
        entry.write(event);
        entry.submit(BPF_RB_NO_WAKEUP);
    } else if let Some(n) = DROPS.get_ptr_mut(0) {
        unsafe { *n += 1 };
    }
}

fn now() -> u64 {
    unsafe { bpf_ktime_get_ns() }
}

fn cpu() -> u32 {
    unsafe { bpf_get_smp_processor_id() }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

// needed for GPL-only helpers
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
