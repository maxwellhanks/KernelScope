[Screencast_20270101_155420.webm](https://github.com/user-attachments/assets/bf38b503-eecc-4914-a240-85a28b375ea9)# KernelScope

A Linux observability and performance profiling tool written in Rust, using eBPF.

CPU usage alone doesn't explain why a program is slow. KernelScope aims to show whether its time is spent running on the CPU, waiting to be scheduled or blocked on a resource, by tracing kernel events without modifying the kernel.

[Screencast_20270101_155420.webm](https://github.com/user-attachments/assets/f04383f3-6b80-4414-a2ed-48f35210ee76)

## Status

Early development. Working now:

- Process fork, exec and exit tracking
- Per-thread CPU time, runnable delay and blocked time
- Latency distributions with percentiles (within about 6%)
- Terminal dashboard using [Ratatui](https://ratatui.rs)
- Dropped-event count, eBPF run time and user-space CPU use

Planned: system call and block I/O latency, filtering, JSON and CSV export.

Limitations: time is counted from the first scheduler event seen for a thread; "blocked" covers all kinds of sleep; the overhead figure excludes tracepoint dispatch cost.

## Project layout

| Crate | Purpose |
|---|---|
| `kernelscope` | User-space application that loads the eBPF programs and processes events |
| `kernelscope-ebpf` | eBPF programs that run in the kernel |
| `kernelscope-common` | Event types shared by both |

## Getting started

You'll need Linux 5.8 or later and root access.

```sh
rustup toolchain install stable
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
cargo run --release                     # dashboard: s to sort, q to quit
cargo run --release -- --headless 10    # print a 10 second report
cargo test --release
```

The workflow in `.github/workflows/ci.yml` runs the tests and a headless trace on every push.

## Acknowledgements

KernelScope is built with [Aya](https://github.com/aya-rs/aya), an eBPF library for Rust from the aya-rs project. The workspace layout follows [aya-template](https://github.com/aya-rs/aya-template), and the [Aya book](https://aya-rs.dev/book/) is a helpful introduction.

## Licence

MIT
