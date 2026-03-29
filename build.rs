use std::env;

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();

    println!(
        "cargo:rustc-link-arg-cdylib=/DEF:{}/purplehunter.def",
        manifest_dir
    );
}
