use std::collections::HashMap;
use kernelscope_common::*;
use crate::histogram::Histogram;

#[derive(Debug, Clone, Copy, Default)]
pub enum ThreadState {
    Running { since_ns: u64 },
    Runnable { since_ns: u64 },
    Blocked { since_ns: u64 },
    Exited,
    #[default]
    Unknown,
}

#[derive(Debug, Default)]
pub struct ThreadMetrics {
    pub pid: u32,
    pub comm: [u8; 16],
    pub state: ThreadState,
    pub cpu_time_ns: u64,
    pub runnable_time_ns: u64,
    pub blocked_time_ns: u64,
    pub context_switches: u64,
}

#[derive(Default)]
pub struct SystemMetrics {
    pub threads: HashMap<u32, ThreadMetrics>,
    pub run_slices: Histogram,
    pub runnable_delays: Histogram,
    pub blocked_times: Histogram,
    pub last_event_ns: u64,
    pub total_events: u64,
    pub dropped_events: u64,
    pub forks: u64,
    pub execs: u64,
    pub exits: u64,
}

impl SystemMetrics {
    fn transition(&mut self, tid: u32, new: ThreadState, now: u64) {
        use ThreadState::*;
        let thread = self.threads.entry(tid).or_default();
        // saturating_sub: events from different CPUs can be slightly out of order
        match thread.state {
            Running { since_ns } => {
                let spent = now.saturating_sub(since_ns);
                thread.cpu_time_ns += spent;
                self.run_slices.record(spent);
            }
            Runnable { since_ns } => {
                let spent = now.saturating_sub(since_ns);
                thread.runnable_time_ns += spent;
                self.runnable_delays.record(spent);
            }
            Blocked { since_ns } => {
                let spent = now.saturating_sub(since_ns);
                thread.blocked_time_ns += spent;
                self.blocked_times.record(spent);
            }
            Exited | Unknown => {}
        }
        thread.state = new;
    }

    fn count(&mut self, timestamp_ns: u64) {
        self.total_events += 1;
        self.last_event_ns = self.last_event_ns.max(timestamp_ns);
    }

    pub fn on_switch(&mut self, e: &SwitchEvent) {
        let now = e.timestamp_ns;
        self.count(now);
        // TID 0 is each CPU's idle task
        if e.prev_tid != 0 {
            // Low byte 0 means still runnable, 16 and 32 mean dead
            let new = if e.prev_state & 0xff == 0 {
                ThreadState::Runnable { since_ns: now }
            } else if e.prev_state & 0x30 != 0 {
                ThreadState::Exited
            } else {
                ThreadState::Blocked { since_ns: now }
            };
            self.transition(e.prev_tid, new, now);
            let prev = self.threads.entry(e.prev_tid).or_default();
            prev.pid = e.prev_pid;
            prev.context_switches += 1;
        }
        if e.next_tid != 0 {
            self.transition(e.next_tid, ThreadState::Running { since_ns: now }, now);
            self.threads.entry(e.next_tid).or_default().comm = e.next_comm;
        }
    }

    pub fn on_wakeup(&mut self, e: &WakeupEvent) {
        self.count(e.timestamp_ns);
        let state = self.threads.get(&e.tid).map(|t| t.state).unwrap_or_default();
        if !matches!(state, ThreadState::Running { .. } | ThreadState::Runnable { .. }) {
            let since_ns = e.timestamp_ns;
            self.transition(e.tid, ThreadState::Runnable { since_ns }, since_ns);
        }
    }

    pub fn on_process(&mut self, e: &ProcessEvent) {
        self.count(e.timestamp_ns);
        match e.event_type {
            EVENT_PROCESS_FORK => {
                self.forks += 1;
                let child = ThreadMetrics { comm: e.comm, ..Default::default() };
                self.threads.insert(e.tid, child);
            }
            EVENT_PROCESS_EXEC => {
                self.execs += 1;
                let thread = self.threads.entry(e.tid).or_default();
                thread.pid = e.pid;
                thread.comm = e.comm;
            }
            _ => self.exits += 1,
        }
    }

    pub fn forget_states(&mut self) {
        for thread in self.threads.values_mut() {
            if !matches!(thread.state, ThreadState::Exited) {
                thread.state = ThreadState::Unknown;
            }
        }
    }

    // stop exited threads from piling up on busy systems.
    pub fn prune(&mut self) {
        if self.threads.len() > 20_000 {
            self.threads.retain(|_, t| !matches!(t.state, ThreadState::Exited));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worked_timeline() {
        let mut m = SystemMetrics::default();
        let wake = |m: &mut SystemMetrics, t| {
            let (event_type, cpu, tid, _pad) = (EVENT_SCHED_WAKEUP, 0, 7, 0);
            m.on_wakeup(&WakeupEvent { event_type, cpu, timestamp_ns: t, tid, _pad });
        };
        let switch = |m: &mut SystemMetrics, t, prev_tid, next_tid, prev_state| {
            m.on_switch(&SwitchEvent {
                event_type: EVENT_SCHED_SWITCH,
                cpu: 0,
                timestamp_ns: t,
                prev_tid,
                next_tid,
                prev_pid: 7,
                _pad: 0,
                prev_state,
                next_comm: [0; 16],
            });
        };

        wake(&mut m, 0);
        switch(&mut m, 10, 0, 7, 0);
        switch(&mut m, 30, 7, 0, 256);
        switch(&mut m, 35, 0, 7, 0);
        switch(&mut m, 50, 7, 0, 1); 
        wake(&mut m, 90);
        switch(&mut m, 100, 0, 7, 0);

        let t = &m.threads[&7];
        assert_eq!((t.cpu_time_ns, t.runnable_time_ns, t.blocked_time_ns), (35, 25, 40));
    }
}
