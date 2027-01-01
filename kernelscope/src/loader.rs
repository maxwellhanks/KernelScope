use anyhow::{Context, Result};
use aya::{Ebpf, EbpfLoader, programs::TracePoint};

// (eBPF function, tracepoint in the `sched` category)
const PROGRAMS: [(&str, &str); 6] = [
    ("process_fork", "sched_process_fork"),
    ("process_exec", "sched_process_exec"),
    ("process_exit", "sched_process_exit"),
    ("sched_switch", "sched_switch"),
    ("sched_wakeup", "sched_wakeup"),
    ("sched_wakeup", "sched_wakeup_new"),
];

// field offsets differ between kernel versions, so read them from tracefs
fn offset(tracepoint: &str, field: &str) -> Result<u32> {
    let path = format!("/sys/kernel/tracing/events/sched/{tracepoint}/format");
    let format = std::fs::read_to_string(&path)
        .with_context(|| format!("reading {path} (need root and a mounted tracefs)"))?;
    format
        .lines()
        .find_map(|line| {
            // e.g. "field:char prev_comm[16];  offset:8;  size:16;  signed:0;"
            let (declaration, rest) = line.trim().strip_prefix("field:")?.split_once(';')?;
            let name = declaration.split_whitespace().last()?.split('[').next()?;
            let offset = rest.trim().strip_prefix("offset:")?.split(';').next()?;
            (name == field).then(|| offset.parse().ok())?
        })
        .with_context(|| format!("no field {field} in {tracepoint}"))
}

pub fn load() -> Result<Ebpf> {
    let child_pid = offset("sched_process_fork", "child_pid")?;
    let prev_pid = offset("sched_switch", "prev_pid")?;
    let prev_state = offset("sched_switch", "prev_state")?;
    let next_pid = offset("sched_switch", "next_pid")?;
    let next_comm = offset("sched_switch", "next_comm")?;
    let wakeup_pid = offset("sched_wakeup", "pid")?;

    let mut ebpf = EbpfLoader::new()
        .override_global("OFF_CHILD_PID", &child_pid, true)
        .override_global("OFF_PREV_PID", &prev_pid, true)
        .override_global("OFF_PREV_STATE", &prev_state, true)
        .override_global("OFF_NEXT_PID", &next_pid, true)
        .override_global("OFF_NEXT_COMM", &next_comm, true)
        .override_global("OFF_WAKEUP_PID", &wakeup_pid, true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/kernelscope-ebpf"
        )))?;

    for (name, tracepoint) in PROGRAMS {
        let program: &mut TracePoint = ebpf.program_mut(name).context(name)?.try_into()?;
        if program.fd().is_err() {
            program.load().with_context(|| format!("loading {name}"))?;
        }
        program
            .attach("sched", tracepoint)
            .with_context(|| format!("attaching to {tracepoint}"))?;
    }

    Ok(ebpf)
}
