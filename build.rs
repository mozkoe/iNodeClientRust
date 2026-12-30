fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_FEATURE_OPENVPN3").is_none()
        || std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos")
    {
        return;
    }
    let lib = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/ovpn3-build");
    println!("cargo:rustc-link-search=native={}", lib.display());
    for name in ["inode_ovpn", "ssl", "crypto"] {
        let path = lib.join(format!("lib{name}.a"));
        assert!(path.is_file(), "Run ./scripts/build-openvpn3 first");
        println!("cargo:rerun-if-changed={}", path.display());
        println!("cargo:rustc-link-lib=static={name}");
    }
    println!("cargo:rustc-link-lib=dylib=c++");
    for framework in [
        "CoreFoundation",
        "IOKit",
        "CoreServices",
        "SystemConfiguration",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
