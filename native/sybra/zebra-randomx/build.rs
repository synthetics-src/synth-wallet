use std::{
    collections::hash_map::DefaultHasher,
    env,
    hash::{Hash, Hasher},
    path::PathBuf,
    process::Command,
};

fn run(command: &mut Command) {
    let status = command
        .status()
        .expect("CMake must be installed to build pinned RandomX");
    assert!(
        status.success(),
        "RandomX CMake command failed: {command:?}"
    );
}

fn main() {
    let source =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets manifest directory"))
            .join("vendor/randomx");
    // Cargo target caches may be shared by immutable source snapshots. CMake
    // caches absolute source paths, so each source location needs its own tree.
    let mut source_identity = DefaultHasher::new();
    source.hash(&mut source_identity);
    let build = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets output directory"))
        .join(format!("randomx-build-{:016x}", source_identity.finish()));
    let mut configure = Command::new("cmake");
    // Upstream assembles its platform-specific .S files using the C compiler.
    // Ensure these objects do not request an executable process stack on Linux.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        configure.arg("-DCMAKE_C_FLAGS=-Wa,--noexecstack");
    }
    run(configure
        .arg("-S")
        .arg(&source)
        .arg("-B")
        .arg(&build)
        .args([
            "-DCMAKE_BUILD_TYPE=Release",
            "-DBUILD_SHARED_LIBS=OFF",
            "-DARCH=default",
            "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
        ]));
    let jobs = env::var("NUM_JOBS").unwrap_or_else(|_| "1".to_owned());
    run(Command::new("cmake").arg("--build").arg(&build).args([
        "--target",
        "randomx",
        "--parallel",
        &jobs,
    ]));
    println!("cargo:rustc-link-search=native={}", build.display());
    println!("cargo:rustc-link-lib=static=randomx");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-lib=c++");
    } else {
        println!("cargo:rustc-link-lib=stdc++");
    }
    println!("cargo:rerun-if-changed=vendor/randomx");
    println!("cargo:rerun-if-changed=vendor/source.json");
}
