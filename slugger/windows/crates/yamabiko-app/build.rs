fn main() {
    println!("cargo:rerun-if-changed=../../assets/yamabiko.ico");

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon_with_id("../../assets/yamabiko.ico", "1");
        res.set("ProductName", "Yamabiko");
        res.set("FileDescription", "Yamabiko Native Client for tsubasa");
        res.set("OriginalFilename", "Yamabiko.exe");
        res.set("LegalCopyright", "Copyright (c) theslugger");
        res.compile()
            .expect("failed to compile Windows icon and version resources");
    }
}
