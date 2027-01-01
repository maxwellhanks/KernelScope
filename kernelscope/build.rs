fn main() -> anyhow::Result<()> {
    let ebpf = aya_build::Package {
        name: "kernelscope-ebpf",
        root_dir: concat!(env!("CARGO_MANIFEST_DIR"), "/../kernelscope-ebpf"),
        ..Default::default()
    };
    aya_build::build_ebpf([ebpf], aya_build::Toolchain::default())
}
