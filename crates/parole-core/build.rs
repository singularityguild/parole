fn main() {
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=src/macos_touchid.m");
        cc::Build::new()
            .file("src/macos_touchid.m")
            .flag("-fobjc-arc")
            .compile("parole_touchid");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    }
}
