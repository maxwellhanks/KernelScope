use anyhow::{Context, Result};
use aya::{Ebpf, programs::TracePoint};

pub fn load() -> Result<Ebpf> {
    let mut ebpf = Ebpf::load(
        aya::include_bytes_aligned!(
            concat!(
                env!("OUT_DIR"),
                "/kernelscope-ebpf"
            )
        )
    )?;

    let program: &mut TracePoint = ebpf
        .program_mut("process_exec")
        .context("tracepoint program not found")?
        .try_into()?;
    
    program.load()?;

    program.attach(
        "sched",
        "sched_process_exec",
    )?;

    // sanity handler run
    let program: &mut TracePoint = ebpt
        .program_mut("sched_switch")
        .context("sched_switch not found")?
        .try_into()?;
    program.load()?;
    program.attach("sched", "sched_switch")?;

    Ok(ebpf)
}