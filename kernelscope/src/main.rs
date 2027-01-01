mod collector;
mod histogram;
mod loader;
mod metrics;
mod tui;

use std::time::{Duration, Instant};
use anyhow::{Result, bail};
use collector::Collector;

fn main() -> Result <()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let headless = match args.iter().map(String::as_str).collect::<Vec<_ = &
}