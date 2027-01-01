use std::time::{Duration, Instant};

use anyhow::Result;
use aya::Ebpf;
use ratatui::{
    DefaultTerminal, Frame,
    crossterm::event::{self, Event, KeyCode, KeyModifiers},
    layout::{Constraint, Layout},
    widgets::{Block, Paragraph, Row, Table},
};

use crate::{
    collector::Collector,
    histogram::Histogram,
    metrics::{SystemMetrics, ThreadState},
};

pub const LATENCY_HEADER: [&str; 5] = ["p50", "p95", "p99", "max", "samples"];
pub const THREAD_HEADER: [&str; 8] =
    ["tid", "pid", "name", "state", "cpu", "runnable", "blocked", "switches"];

#[derive(Clone, Copy, Debug)]
pub enum Sort {
    Cpu,
    Runnable,
    Blocked,
}

pub fn columns<S: AsRef<str>>(cells: &[S]) -> String {
    cells.iter().map(|c| format!("{:<13}", c.as_ref())).collect()
}

fn duration(ns: u64) -> String {
    match ns {
        0..1_000 => format!("{ns} ns"),
        1_000..1_000_000 => format!("{:.1} µs", ns as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} ms", ns as f64 / 1e6),
        _ => format!("{:.2} s", ns as f64 / 1e9),
    }
}

pub fn latency_rows(m: &SystemMetrics) -> Vec<Vec<String>> {
    let row = |name: &str, h: &Histogram| {
        let mut cells = vec![name.to_string()];
        cells.extend([50.0, 95.0, 99.0].map(|p| duration(h.percentile(p))));
        cells.extend([duration(h.max), h.count.to_string()]);
        cells
    };
    vec![
        row("runnable delay", &m.runnable_delays),
        row("on-CPU slice", &m.run_slices),
        row("blocked", &m.blocked_times),
    ]
}

pub fn thread_rows(m: &SystemMetrics, sort: Sort, limit: usize) -> Vec<Vec<String>> {
    let mut threads: Vec<_> = m
        .threads
        .iter()
        .map(|(tid, t)| {
            // Include the interval that is still open
            let open = |since| m.last_event_ns.saturating_sub(since);
            let mut times = [t.cpu_time_ns, t.runnable_time_ns, t.blocked_time_ns];
            let state = match t.state {
                ThreadState::Running { since_ns } => {
                    times[0] += open(since_ns);
                    "running"
                }
                ThreadState::Runnable { since_ns } => {
                    times[1] += open(since_ns);
                    "runnable"
                }
                ThreadState::Blocked { since_ns } => {
                    times[2] += open(since_ns);
                    "blocked"
                }
                ThreadState::Exited => "exited",
                ThreadState::Unknown => "?",
            };
            (*tid, t, state, times)
        })
        .collect();
    threads.sort_by_key(|(_, _, _, times)| std::cmp::Reverse(times[sort as usize]));

    threads
        .into_iter()
        .take(limit)
        .map(|(tid, t, state, [cpu, runnable, blocked])| {
            vec![
                tid.to_string(),
                if t.pid == 0 { "-".into() } else { t.pid.to_string() },
                String::from_utf8_lossy(&t.comm).trim_end_matches('\0').chars().take(12).collect(),
                state.into(),
                duration(cpu),
                duration(runnable),
                duration(blocked),
                t.context_switches.to_string(),
            ]
        })
        .collect()
}

fn table<'a>(title: String, header: Vec<&'a str>, rows: Vec<Vec<String>>) -> Table<'a> {
    let widths = vec![Constraint::Fill(1); header.len()];
    Table::new(rows.into_iter().map(Row::new), widths)
        .header(Row::new(header))
        .block(Block::bordered().title(title))
}

fn draw(frame: &mut Frame, m: &SystemMetrics, summary: &str, sort: Sort) {
    let [top, middle, bottom] = Layout::vertical([
        Constraint::Length(4),
        Constraint::Length(6),
        Constraint::Fill(1),
    ])
    .areas(frame.area());

    let header = Paragraph::new(summary).block(Block::bordered().title(" KernelScope "));
    frame.render_widget(header, top);

    let mut latency_header = vec!["latency"];
    latency_header.extend(LATENCY_HEADER);
    let latency = table(" Distributions ".into(), latency_header, latency_rows(m));
    frame.render_widget(latency, middle);

    let title = format!(" Threads by {sort:?} time (s: sort, q: quit) ");
    let rows = thread_rows(m, sort, bottom.height as usize);
    frame.render_widget(table(title, THREAD_HEADER.to_vec(), rows), bottom);
}

fn event_loop(terminal: &mut DefaultTerminal, ebpf: &Ebpf, collector: &mut Collector) -> Result<()> {
    let mut sort = Sort::Cpu;
    let mut drawn: Option<Instant> = None;
    loop {
        collector.poll();
        if drawn.is_none_or(|at| at.elapsed() >= Duration::from_millis(500)) {
            collector.refresh()?;
            let summary = collector.summary(ebpf)?;
            terminal.draw(|frame| draw(frame, &collector.metrics, &summary, sort))?;
            drawn = Some(Instant::now());
        }
        if event::poll(Duration::from_millis(10))?
            && let Event::Key(key) = event::read()?
        {
            match key.code {
                KeyCode::Char('q') => return Ok(()),
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Ok(());
                }
                KeyCode::Char('s') => {
                    sort = match sort {
                        Sort::Cpu => Sort::Runnable,
                        Sort::Runnable => Sort::Blocked,
                        Sort::Blocked => Sort::Cpu,
                    };
                    drawn = None;
                }
                _ => {}
            }
        }
    }
}

pub fn run(ebpf: &Ebpf, collector: &mut Collector) -> Result<()> {
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, ebpf, collector);
    ratatui::restore();
    result
}
