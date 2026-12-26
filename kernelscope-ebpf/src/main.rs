#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
    helpers::{
        bpf_get_current_pid_tgid,
        bpf_get_current_comm,
        bpf_get_smp_processor_id,
        bpf_ktime_get_ns,
    },
};

use kernelscope_common::{
    ProcessEvent,
    EVENT_PROCESS_EXEC,
};

#[map]
static EVENTS: RingBuf =
    RingBuf::with_byte_size(256 * 1024, 0);

#[tracepoint]
pub fn process_exec(
    _ctx: TracePointContext,
) -> u32 {
    capture_process_event()
}

fn capture_process_event() -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();

    let event = ProcessEvent {
        timestamp_ns: unsafe {
            bpf_ktime_get_ns()
        },
        pid: (pid_tgid >> 32) as u32,
        tid: pid_tgid as u32,
        event_type: EVENT_PROCESS_EXEC,
        cpu: unsafe {
            bpf_get_smp_processor_id()
        },
        comm: bpf_get_current_comm()
            .unwrap_or([0; 16]),
    };

    if let Some(mut entry) =
        EVENTS.reserve::<ProcessEvent>(0)
    {
        entry.write(event);
        entry.submit(0);
    }

    0
}

#[panic_handler]
fn panic(
    _info: &core::panic::PanicInfo,
) -> ! {
    loop {}
}