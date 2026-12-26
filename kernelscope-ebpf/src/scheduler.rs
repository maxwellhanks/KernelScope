use aya_ebpf::{
    helpers::{bpf_get_smp_processor_id, bpf_ktime_get_ns},
    macros::tracepoint,
    programs::TracePointContext,
};
use kernelscope_common::{EVENT_SCHED_SWITCH, SwitchEvent};

use crate::emit;

#[tracepoint]
// read last three from tracepoint record
pub fn sched_switch(ctx: TracePointContext) -> u32 {
    let (Ok(prev_tid), Ok(prev_state), Ok(next_tid)) = (unsafe {
        (ctx.read_at::<u32>(24), ctx.read_at::<i64>(32), ctx.read_at::<u32>(56))
    }) else {
        return 0;
    };

    emit(SwitchEvent {
        event_type: EVENT_SCHED_SWITCH,
        cpu: unsafe { bpf_get_smp_processor_id() },
        timestamp_ns: unsafe { bpf_ktime_get_ns() },
        prev_tid,
        next_tid,
        prev_state,
    });
    0
}