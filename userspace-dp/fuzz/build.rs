fn main() {
    for var in [
        "XPF_DP_SOURCE_STAMP",
        "XPF_LINKED_LIBXDP_VERSION",
        "XPF_LINKED_LIBBPF_VERSION",
        "XPF_LINKED_LIBELF_VERSION",
        "XPF_LINKED_ZLIB_VERSION",
        "XPF_LINKED_ZSTD_VERSION",
        "XPF_BUILD_HOST_LIBBPF_VERSION",
    ] {
        println!("cargo:rustc-env={var}=fuzz-harness");
    }
    println!("cargo:rerun-if-changed=xsk_stubs.c");
    cc::Build::new()
        .file("xsk_stubs.c")
        .warnings(true)
        .compile("xsk_fuzz_stubs");
}
