use aya_ebpf::{
    Global,
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid},
    macros::tracepoint,
    programs::TracePointContext,
};
use kernelscope_common::*;

use crate::{cpu, emit, now};

// set by the loader from the kernel's tracepoint format file.
#[unsafe(no_mangle)]
static OFF_CHILD_PID: Global<u32> = Global::new(0);

fn process_event(event_type: u32, pid: u32, tid: u32) {
    emit(ProcessEvent {
        event_type,
        cpu: cpu(),
        timestamp_ns: now(),
        pid,
        tid,
        comm: bpf_get_current_comm().unwrap_or([0; 16]),
    });
}

fn current_event(event_type: u32) {
    let id = bpf_get_current_pid_tgid();
    process_event(event_type, (id >> 32) as u32, id as u32);
}

#[tracepoint]
pub fn process_fork(ctx: TracePointContext) -> u32 {
    // "current" is the parent here -> read child's TID from the record
    if let Ok(child) = unsafe { ctx.read_at::<u32>(OFF_CHILD_PID.load() as usize) } {
        process_event(EVENT_PROCESS_FORK, 0, child);
    }
    0
}

#[tracepoint]
pub fn process_exec(_ctx: TracePointContext) -> u32 {
    current_event(EVENT_PROCESS_EXEC);
    0
}

#[tracepoint]
pub fn process_exit(_ctx: TracePointContext) -> u32 {
    current_event(EVENT_PROCESS_EXIT);
    0
}
