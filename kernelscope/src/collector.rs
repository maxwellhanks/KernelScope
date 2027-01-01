use std::{os::fd::OwnedFd, time::Instant};
use anyhow::{Context, Result};
use aya::{
    Ebpf,
    maps::{MapData, PerCpuArray, RingBuf},
    sys::{Stats, enable_stats},
};
use kernelscope_common::*;
use crate::metrics::SystemMetrics;

pub struct Collector {
    ring: RingBuf<MapData>,
    drops: PerCpuArray<MapData, u64>,
    pub metrics: SystemMetrics,
    // kernel BPF run-time stats stay enabled while this is open
    _stats: Option<OwnedFd>,
    started: Instant,
    user_cpu_at_start: u64,
}

// Nanoseconds this (single-threaded) process has spent on a CPU
fn own_cpu_ns() -> u64 {
    std::fs::read_to_string("/proc/self/schedstat")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

fn decode<T: Copy>(bytes: &[u8]) -> Option<T> {
    // safety: only used with the plain-data event structs, and the length is checked
    (bytes.len() == size_of::<T>())
        .then(|| unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

fn dispatch(metrics: &mut SystemMetrics, bytes: &[u8]) {
    let Some(tag) = bytes.first_chunk::<4>().map(|b| u32::from_ne_bytes(*b)) else {
        return;
    };
    match tag {
        EVENT_SCHED_SWITCH => {
            if let Some(e) = decode::<SwitchEvent>(bytes) {
                metrics.on_switch(&e);
            }
        }
        EVENT_SCHED_WAKEUP => {
            if let Some(e) = decode::<WakeupEvent>(bytes) {
                metrics.on_wakeup(&e);
            }
        }
        EVENT_PROCESS_FORK | EVENT_PROCESS_EXEC | EVENT_PROCESS_EXIT => {
            if let Some(e) = decode::<ProcessEvent>(bytes) {
                metrics.on_process(&e);
            }
        }
        _ => {}
    }
}

impl Collector {
    pub fn new(ebpf: &mut Ebpf) -> Result<Self> {
        Ok(Self {
            ring: RingBuf::try_from(ebpf.take_map("EVENTS").context("no EVENTS map")?)?,
            drops: PerCpuArray::try_from(ebpf.take_map("DROPS").context("no DROPS map")?)?,
            metrics: SystemMetrics::default(),
            _stats: enable_stats(Stats::RunTime).ok(),
            started: Instant::now(),
            user_cpu_at_start: own_cpu_ns(),
        })
    }

    // handle queued events
    pub fn poll(&mut self) {
        for _ in 0..200_000 {
            let Some(record) = self.ring.next() else {
                break;
            };
            dispatch(&mut self.metrics, &record);
        }
    }

    pub fn refresh(&mut self) -> Result<()> {
        let dropped: u64 = self.drops.get(&0, 0)?.iter().sum();
        if dropped > self.metrics.dropped_events {
            // a transition may be missing so don't charge time from stale states
            self.metrics.forget_states();
        }
        self.metrics.dropped_events = dropped;
        self.metrics.prune();
        Ok(())
    }

    // event counts/loss/overhead
    pub fn summary(&self, ebpf: &Ebpf) -> Result<String> {
        let (mut run_ns, mut runs) = (0u128, 0u64);
        for (_, program) in ebpf.programs() {
            let info = program.info()?;
            run_ns += info.run_time().as_nanos();
            runs += info.run_count();
        }
        let elapsed = self.started.elapsed().as_nanos() as f64;
        let cpus = aya::util::online_cpus().map_or(1, |c| c.len()) as f64;
        let user = own_cpu_ns().saturating_sub(self.user_cpu_at_start) as f64;
        let m = &self.metrics;
        let loss = 100.0 * m.dropped_events as f64
            / (m.total_events + m.dropped_events).max(1) as f64;

        Ok(format!(
            "events {}  dropped {} ({loss:.2}%)  forks {}  execs {}  exits {}\n\
             overhead: eBPF {:.0} ns/run, {:.3}% of all CPU  |  user space {:.2}% of one CPU",
            m.total_events,
            m.dropped_events,
            m.forks,
            m.execs,
            m.exits,
            run_ns as f64 / runs.max(1) as f64,
            100.0 * run_ns as f64 / (elapsed * cpus),
            100.0 * user / elapsed,
        ))
    }
}
