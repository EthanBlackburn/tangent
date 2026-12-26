//! Compiles src/bpf/sensor.bpf.c and writes its skeleton, the Rust that
//! loads it.
//!
//! The C names the kernel's types by a header of them all, vmlinux.h, which
//! no package ships: it is written here from the BTF of the kernel this is
//! built on (`bpftool btf dump`), or copied from `VMLINUX_H`. Which kernel
//! that is does not matter to where the sensor runs: the programs are
//! fitted to the running kernel's own types when they are loaded.

use std::env;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let header = out.join("vmlinux.h");

    println!("cargo:rerun-if-env-changed=VMLINUX_H");
    println!("cargo:rerun-if-changed=src/bpf/sensor.bpf.c");
    match env::var_os("VMLINUX_H") {
        Some(given) => {
            std::fs::copy(&given, &header).unwrap_or_else(|e| {
                panic!(
                    "copying VMLINUX_H ({}): {e}",
                    PathBuf::from(&given).display()
                )
            });
        }
        None => {
            let dump = Command::new("bpftool")
                .args(["btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c"])
                .output()
                .expect("running bpftool, which writes vmlinux.h: install it, or name a vmlinux.h in VMLINUX_H");
            assert!(
                dump.status.success(),
                "bpftool btf dump: {}",
                String::from_utf8_lossy(&dump.stderr)
            );
            std::fs::write(&header, dump.stdout).expect("writing vmlinux.h");
        }
    }

    libbpf_cargo::SkeletonBuilder::new()
        .source("src/bpf/sensor.bpf.c")
        .clang_args([OsStr::new("-I"), out.as_os_str()])
        .build_and_generate(out.join("sensor.skel.rs"))
        .expect("compiling src/bpf/sensor.bpf.c");
}
