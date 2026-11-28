mod loader;
mod collector;
mod metrics;

use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    let mut ebpf = loader::load()?;

    println!("KernelScope v0.1");
    println!("Monitoring process execution...");
    println!("Press Ctrl+C to exit.\n");

    collector::run(&mut ebpf).await?;

    Ok(())
}