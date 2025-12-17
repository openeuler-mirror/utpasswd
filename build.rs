/*
 * SPDX-FileCopyrightText: 2025 UnionTech Software Technology Co., Ltd.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

fn main() {
    println!("cargo:rustc-link-lib=user");
    println!("cargo:rustc-link-lib=selinux");
    println!("cargo:rustc-link-lib=audit");
    println!("cargo:rustc-link-search=native=./selinux_utils/");
}
