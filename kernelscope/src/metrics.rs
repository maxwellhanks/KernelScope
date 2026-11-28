use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct ThreadMetrics {
    pub pid: u32,
    pub tid: u32,

    pub cpu_time_ns: u64,
    pub runnable_time_ns: u64,
    pub blocked_time_ns: u64,

    pub context_switches: u64,
    pub syscall_count: u64,
    pub syscall_time_ns: u64,

    pub last_scheduled_ns: Option<u64>,
    pub last_wakeup_ns: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub enum ThreadState {
    Running {
        since_ns: u64,
        cpu: u32,
    },
    Runnable {
        since_ns: u64,
    },
    Blocked {
        since_ns: u64,
    },
    Exited,
    Unknown,
}

impl ThreadMetrics {
    pub fn observed_time_ns(&self) -> u64 {
        self.cpu_time_ns
            + self.runnable_time_ns
            + self.blocked_time_ns
    }

    pub fn cpu_fraction(&self) -> f64 {
        let total = self.observed_time_ns();

        if total == 0 {
            return 0.0;
        }

        self.cpu_time_ns as f64 / total as f64
    }
}

#[derive(Debug, Default)]
pub struct SystemMetrics {
    pub threads: HashMap<u32, ThreadMetrics>,
    pub total_events: u64,
    pub dropped_events: u64,
}