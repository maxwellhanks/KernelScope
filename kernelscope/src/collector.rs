use anyhow::{Context, Result};
use aya::{Ebpf, maps::RingBuf};
use kernelscope_common::ProcessEvent;

use std::mem::size_of;
use tokio::io::unix::AsyncFd;

pub async fn run(ebpf: &mut Ebpf) -> Result <()> {
    let ring = RingBuf::try_from(
        ebpf.take_map("EVENTS").context("EVENTS map not found")?
    )?;

    let mut fd = AsyncFd::new(ring)?;

    loop {
        tokio::select! {
            result = fd.readable_mut() => {
                let mut guard = result?;

                while let Some(record) = guard.get_inner_mut().next() {
                    if record.len() != size_of::<ProcessEvent>() {
                        continue;
                    }

                    let event = unsafe {
                        std::ptr::read_unaligned(record.as_ptr as *const ProcessEvent)
                    };

                    let comm = String::from_utf8_lossy(&event.comm);

                    println!("PID = {} TID = {} CPU = {} COMM = {}", 
                        event.pid, 
                        event.tid, 
                        event.cpu, 
                        comm.trim_end_matches('\0'),
                    );
                }

                guard.clear_ready();
            }

            result = tokio::signal::ctrl_c() => {
                result?;
                break;
            }
        }
    }

    Ok(())
}