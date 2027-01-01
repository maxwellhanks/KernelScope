use aya_ebpf::{
    Global, helpers::bpf_get_current_pid_tgid, macros::tracepoint, programs::TracePointContext,
};
use kernelscope_common::*;
use crate::{cpu, emit, now};

// set by the loader from the kernel's tracepoint format files.
#[unsafe(no_mangle)]
static OFF_PREV_PID: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OFF_PREV_STATE: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OFF_NEXT_PID: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OFF_NEXT_COMM: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OFF_WAKEUP_PID: Global<u32> = Global::new(0);

#[tracepoint]
pub fn sched_switch(ctx: TracePointContext) -> u32 {
    let (Ok(prev_tid), Ok(prev_state), Ok(next_tid), Ok(next_comm)) = (unsafe {
        (
            ctx.read_at::<u32>(OFF_PREV_PID.load() as usize),
            ctx.read_at::<i64>(OFF_PREV_STATE.load() as usize),
            ctx.read_at::<u32>(OFF_NEXT_PID.load() as usize),
            ctx.read_at::<[u8; 16]>(OFF_NEXT_COMM.load() as usize),
        )
    }) else {
        return 0;
    };

    emit(SwitchEvent {
        event_type: EVENT_SCHED_SWITCH,
        cpu: cpu(),
        timestamp_ns: now(),
        prev_tid,
        next_tid,
        // (this repeat is intentional), switch hasn't happened yet, so 
        // "current" is still prev
        prev_pid: (bpf_get_current_pid_tgid() >> 32) as u32,
        _pad: 0,
        prev_state,
        next_comm,
    });
    0
}

// attached to both `sched_wakeup` and `sched_wakeup_new`.
#[tracepoint]
pub fn sched_wakeup(ctx: TracePointContext) -> u32 {
    if let Ok(tid) = unsafe { ctx.read_at::<u32>(OFF_WAKEUP_PID.load() as usize) } {
        emit(WakeupEvent {
            event_type: EVENT_SCHED_WAKEUP,
            cpu: cpu(),
            timestamp_ns: now(),
            tid,
            _pad: 0,
        });
    }
    0
}
