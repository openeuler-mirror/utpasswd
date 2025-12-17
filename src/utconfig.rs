/*
 * SPDX-FileCopyrightText: 2025 UnionTech Software Technology Co., Ltd.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#![allow(unexpected_cfgs, clippy::module_inception)]
pub mod utconfig {
    // config.rs

    // Enable native language support (NLS)
    pub const ENABLE_NLS: bool = true;

    // Check if `alloca` is available (usually in C, but we don’t directly use it in Rust)
    pub const HAVE_ALLOCA: bool = true;

    // Check if we have `alloca.h` available
    pub const HAVE_ALLOCA_H: bool = true;

    // Check for the availability of GNU `dcgettext` function
    pub const HAVE_DCGETTEXT: bool = true;

    // Check for the availability of GNU `gettext` function
    pub const HAVE_GETTEXT: bool = true;

    // Check if we have `iconv` function (typically for character encoding conversion)
    // pub const HAVE_ICONV: bool = false; // Not supported in Rust directly (use `encoding_rs` crate or `iconv` crate if needed)

    // Check if we have the `<inttypes.h>` header file
    pub const HAVE_INTTYPES_H: bool = true;

    // Check if we have the `<memory.h>` header file (usually provides memory management functions)
    pub const HAVE_MEMORY_H: bool = true;

    // Check if we have the `<stdint.h>` header file (for fixed-width integer types)
    pub const HAVE_STDINT_H: bool = true;

    // Check if we have the `<stdlib.h>` header file (for functions like `malloc`, `free`, etc.)
    pub const HAVE_STDLIB_H: bool = true;

    // Check if we have the `<strings.h>` header file (typically provides string-related functions like `strcasecmp`)
    pub const HAVE_STRINGS_H: bool = true;

    // Check if we have the `<string.h>` header file (for general string manipulation functions)
    pub const HAVE_STRING_H: bool = true;

    // Check if we have the `<sys/stat.h>` header file (provides file status related functions)
    pub const HAVE_SYS_STAT_H: bool = true;

    // Check if we have the `<sys/types.h>` header file (for system types)
    pub const HAVE_SYS_TYPES_H: bool = true;

    // Check if we have the `<unistd.h>` header file (for Unix-like system calls like `getpid`, `fork`, etc.)
    pub const HAVE_UNISTD_H: bool = true;

    // Package information
    pub const PACKAGE_BUGREPORT: &str = "";
    pub const PACKAGE_NAME: &str = "passwd";
    pub const PACKAGE_STRING: &str = "passwd 0.80";
    pub const PACKAGE_TARNAME: &str = "passwd";
    pub const PACKAGE_URL: &str = "";
    pub const PACKAGE_VERSION: &str = "0.80";

    // Stack growth direction for systems that provide `alloca` (in C)
    // pub const STACK_DIRECTION: i32 = 0; // Direction unknown (we generally don’t use alloca in Rust)

    // Check if we have the ANSI C standard headers (this is a basic check)
    pub const STDC_HEADERS: bool = true;

    // Enable extensions on AIX 3, Interix.

    #[cfg(not(feature = "_ALL_SOURCE"))]
    pub const _ALL_SOURCE: bool = true; // Equivalent to `#define _ALL_SOURCE 1` in C

    // Enable GNU extensions on systems that have them.
    #[cfg(not(feature = "_GNU_SOURCE"))]
    pub const _GNU_SOURCE: bool = true; // Equivalent to `#define _GNU_SOURCE 1` in C

    // Enable threading extensions on Solaris.
    #[cfg(not(feature = "_POSIX_PTHREAD_SEMANTICS"))]
    pub const _POSIX_PTHREAD_SEMANTICS: bool = true; // Equivalent to `#define _POSIX_PTHREAD_SEMANTICS 1` in C

    // Enable extensions on HP NonStop.
    #[cfg(not(feature = "_TANDEM_SOURCE"))]
    pub const _TANDEM_SOURCE: bool = true; // Equivalent to `#define _TANDEM_SOURCE 1` in C

    // Enable general extensions on Solaris.
    #[cfg(not(feature = "__EXTENSIONS__"))]
    pub const __EXTENSIONS__: bool = true; // Equivalent to `#define __EXTENSIONS__ 1` in C

    // Check if we want to use Linux Audit (this is a configuration flag)
    pub const WITH_AUDIT: bool = true;

    // Check if we want to use SELinux (this is a configuration flag)
    pub const WITH_SELINUX: bool = true;

    // Check if we are running on MINIX (unused in this context)
    // pub const _MINIX: bool = false; // Equivalent to `#undef _MINIX` in C

    // Define if POSIX.1 features are provided
    // pub const _POSIX_1_SOURCE: bool = false; // Equivalent to `#undef _POSIX_1_SOURCE` in C

    // Define if we need certain system features for `stat` and other things to work
    // pub const _POSIX_SOURCE: bool = false; // Equivalent to `#undef _POSIX_SOURCE` in C

    // Define to `unsigned int` if <sys/types.h> does not define `size_t`
    // pub const SIZE_T_IS_UNSIGNED_INT: bool = false; // Equivalent to `#undef size_t` in C
}

#[cfg(test)]
mod tests {
    use super::utconfig::*;

    #[test]
    fn test_package_metadata_constants() {
        assert_eq!(PACKAGE_NAME, "passwd");
        assert_eq!(PACKAGE_VERSION, "0.80");
        assert_eq!(PACKAGE_STRING, "passwd 0.80");
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_feature_flags_enabled() {
        assert!(ENABLE_NLS, "ENABLE_NLS should default to true");
        assert!(WITH_SELINUX, "WITH_SELINUX should default to true");
        assert!(WITH_AUDIT, "WITH_AUDIT should default to true");
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_standard_headers_available() {
        assert!(HAVE_STDINT_H);
        assert!(HAVE_STDLIB_H);
        assert!(HAVE_STRING_H);
        assert!(STDC_HEADERS);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_have_alloca_constant() {
        assert!(HAVE_ALLOCA);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_have_alloca_h_constant() {
        assert!(HAVE_ALLOCA_H);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_have_dcgettext_constant() {
        assert!(HAVE_DCGETTEXT);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_have_gettext_constant() {
        assert!(HAVE_GETTEXT);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_have_inttypes_h_constant() {
        assert!(HAVE_INTTYPES_H);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_have_memory_h_constant() {
        assert!(HAVE_MEMORY_H);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_have_strings_h_constant() {
        assert!(HAVE_STRINGS_H);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_have_sys_stat_h_constant() {
        assert!(HAVE_SYS_STAT_H);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_have_sys_types_h_constant() {
        assert!(HAVE_SYS_TYPES_H);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_have_unistd_h_constant() {
        assert!(HAVE_UNISTD_H);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_all_source_default_true() {
        assert!(_ALL_SOURCE);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_gnu_source_default_true() {
        assert!(_GNU_SOURCE);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_posix_pthread_semantics_default_true() {
        assert!(_POSIX_PTHREAD_SEMANTICS);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_tandem_source_default_true() {
        assert!(_TANDEM_SOURCE);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_extensions_default_true() {
        assert!(__EXTENSIONS__);
    }

    #[test]
    #[allow(clippy::const_is_empty)]
    fn test_package_bugreport_is_empty() {
        assert!(PACKAGE_BUGREPORT.is_empty());
    }

    #[test]
    #[allow(clippy::const_is_empty)]
    fn test_package_url_is_empty() {
        assert!(PACKAGE_URL.is_empty());
    }

    #[test]
    fn test_package_tarnname_matches() {
        assert_eq!(PACKAGE_TARNAME, "passwd");
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_enable_nls_true() {
        assert!(ENABLE_NLS);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_with_selinux_true() {
        assert!(WITH_SELINUX);
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_with_audit_true() {
        assert!(WITH_AUDIT);
    }

    #[test]
    fn test_standard_headers_match_package_string() {
        assert_eq!(
            PACKAGE_STRING,
            format!("{} {}", PACKAGE_NAME, PACKAGE_VERSION)
        );
    }
}
