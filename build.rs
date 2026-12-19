use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" {
        println!("cargo:rerun-if-changed=src/hv_simd.c");
        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
        let obj = out_dir.join("hv_simd.o");
        let lib = out_dir.join("libhv_simd.a");

        let status = Command::new("clang")
            .args(["-O3", "-c", "src/hv_simd.c", "-o"])
            .arg(&obj)
            .status()
            .expect("clang failed");
        assert!(status.success(), "clang failed");

        let status = Command::new("ar")
            .args(["rcs"])
            .arg(&lib)
            .arg(&obj)
            .status()
            .expect("ar failed");
        assert!(status.success(), "ar failed");

        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static=hv_simd");
        println!("cargo:rustc-link-lib=framework=Hypervisor");
    }
}
