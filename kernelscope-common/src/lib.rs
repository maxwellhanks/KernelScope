#![no_std]

pub const EVENT_PROCESS_EXEC: u32 = 1;
pub const EVENT_PROCESS_EXIT: u32 = 2;
pub const EVENT_SCHED_SWITCH: u32 = 3;
pub const EVENT_SCHED_WAKEUP: u32 = 4;
pub const EVENT_SYSCALL_ENTER: u32 = 5;
pub const EVENT_SYSCALL_EXIT: u32 = 6;
pub const EVENT_PROCESS_FORK: u32 = 7;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcessEvent {
    pub event_type: u32,
    pub cpu: u32,
    pub timestamp_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub comm: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SwitchEvent {
    pub event_type: u32,
    pub cpu: u32,
    pub timestamp_ns: u64,
    pub prev_tid: u32,
    pub next_tid: u32,
    pub prev_pid: u32,
    pub _pad: u32,
    pub prev_state: i64,
    pub next_comm: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct WakeupEvent {
    pub event_type: u32,
    pub cpu: u32,
    pub timestamp_ns: u64,
    pub tid: u32,
    pub _pad: u32,
}
