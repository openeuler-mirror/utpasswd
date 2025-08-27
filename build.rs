fn main() {
    println!("cargo:rustc-link-lib=user");
    println!("cargo:rustc-link-lib=selinux");
    println!("cargo:rustc-link-lib=audit");
    println!("cargo:rustc-link-search=native=./selinux_utils/");
}
