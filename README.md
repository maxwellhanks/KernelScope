# KernelScope

A Linux observability and performance profiling tool written in Rust, using eBPF.

CPU usage alone doesn't explain why a program is slow. KernelScope aims to show whether its time is spent running on the CPU, waiting to be scheduled or blocked on a resource, by tracing kernel events without modifying the kernel.

## Status

Early development. Process execution and scheduler tracing are being built first.

## Planned features

- Process and thread lifecycle tracking
- CPU time, scheduling latency and blocked time per thread
- System call and selected I/O latency
- Latency histograms
- Interactive terminal dashboard using [Ratatui](https://ratatui.rs)
- JSON and CSV export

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
cargo run --release
```

## Acknowledgements

KernelScope is built with [Aya](https://github.com/aya-rs/aya), an eBPF library for Rust from the aya-rs project. The workspace layout follows [aya-template](https://github.com/aya-rs/aya-template), and the [Aya book](https://aya-rs.dev/book/) is a helpful introduction.

## Licence

MIT