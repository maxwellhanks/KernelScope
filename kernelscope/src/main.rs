mod collector;
mod histogram;
mod loader;
mod metrics;
mod tui;

use std::time::{Duration, Instant};
use anyhow::{Result, bail};
use collector::Collector;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let headless = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => None,
        ["--headless"] => Some(10),
        ["--headless", seconds] => Some(seconds.parse()?),
        _ => bail!("usage: kernelscope [--headless [SECONDS]]"),
    };

    let mut ebpf = loader::load()?;
    let mut collector = Collector::new(&mut ebpf)?;

    let Some(seconds) = headless else {
        return tui::run(&ebpf, &mut collector);
    };

    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(seconds) {
        collector.poll();
        std::thread::sleep(Duration::from_millis(10));
    }
    collector.refresh()?;

    println!("{}", collector.summary(&ebpf)?);
    println!("\n{:<15}{}", "latency", tui::columns(&tui::LATENCY_HEADER));
    for row in tui::latency_rows(&collector.metrics) {
        println!("{:<15}{}", row[0], tui::columns(&row[1..]));
    }
    println!("\ntop threads by CPU time\n{}", tui::columns(&tui::THREAD_HEADER));
    for row in tui::thread_rows(&collector.metrics, tui::Sort::Cpu, 15) {
        println!("{}", tui::columns(&row));
    }
    Ok(())
}
