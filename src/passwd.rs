/*
 * SPDX-FileCopyrightText: 2025 UnionTech Software Technology Co., Ltd.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

mod common;
mod libuser;
mod utconfig;

use common::*;
use libc::passwd;
use libc::{c_int, c_void, getpwnam, getpwuid, time_t};

use std::io::{self, Read};
use std::os::raw::c_char;
use std::path::Path;
use std::process::exit; // To exit with specific status
use std::ptr;
use std::ptr::addr_of;
use std::{env, process};

// Define constants
pub const PASSWD_KEEP: i32 = 0x0001;
pub const PASSWD_LOCK: i32 = 0x0002;
pub const PASSWD_UNLOCK: i32 = 0x0004;
pub const PASSWD_DELETE: i32 = 0x0008;
pub const PASSWD_STATUS: i32 = 0x0010;
pub const PASSWD_FORCE: i32 = 0x0020;
pub const PASSWD_STDIN: i32 = 0x0040;
pub const PASSWD_EXPIRE: i32 = 0x0080;
pub const PASSWD_ROOT: i32 = 0x009E;
pub const PASSWD_MIN: i32 = 0x0100;
pub const PASSWD_MAX: i32 = 0x0200;
pub const PASSWD_WARN: i32 = 0x0400;
pub const PASSWD_INACT: i32 = 0x0800;
pub const PASSWD_AGING: i32 = 0x0F00;

pub const MAX_USERNAMESIZE: usize = 32;
pub const PATH_MAX: c_int = 4096;
pub const SELINUX_CB_LOG: c_int = 0;
pub const AUDIT_USER_AVC: c_int = 1107;
pub const AUDIT_USER_CHAUTHTOK: c_int = 1108;
pub const AUDIT_ACCT_LOCK: c_int = 1135;
pub const AUDIT_ACCT_UNLOCK: c_int = 1136;
pub const AUDIT_USER_MGMT: c_int = 1102;
pub const STDIO_FILENO: c_int = 0;
pub const PAM_MAX_RESP_SIZE: usize = 512;
pub const PAM_TTY: c_int = 3;
pub const PAM_CONV_ERR: c_int = 19;
pub const PAM_SUCCESS: c_int = 0;
pub const PAM_PROMPT_ECHO_OFF: c_int = 1;
pub const PAM_CHANGE_EXPIRED_AUTHTOK: c_int = 32;

static mut conv: pam_conv = pam_conv {
    conv: Some(misc_conv),
    appdata_ptr: 0 as *const c_void as *mut c_void,
};

static mut audit_fd: libc::c_int = -1;
// static mut pamh: *mut pam_handle_t = 0 as *const pam_handle_t as *mut pam_handle_t;
static mut pamh: *mut pam_handle_t = std::ptr::null_mut();

extern "C" fn default_conv(
    num_msg: c_int,
    msg: *const *const pam_message,
    resp: *mut *mut pam_response,
    appdata_ptr: *mut c_void,
) -> c_int {
    0
}

#[derive(Copy, Clone)]
#[repr(C)]
pub struct pam_handle;

#[derive(Copy, Clone)]
#[repr(C)]
pub struct pam_message {
    pub msg_style: c_int,
    pub msg: *const c_char,
}

#[derive(Copy, Clone)]
#[repr(C)]
pub struct pam_response {
    pub resp: *mut c_char,
    pub resp_retcode: c_int,
}

pub struct pam_conv {
    pub conv: Option<
        unsafe extern "C" fn(
            num_msg: c_int,
            msg: *const *const pam_message,
            resp: *mut *mut pam_response,
            appdata_ptr: *mut c_void,
        ) -> c_int,
    >,
    pub appdata_ptr: *mut c_void, // Equivalent to void* in C
}

pub type pam_handle_t = pam_handle;

#[link(name = "pam")]
#[link(name = "pam_misc")]
extern "C" {

    pub fn misc_conv(
        num_msg: c_int,
        msgm: *const *const pam_message,
        response: *mut *mut pam_response,
        appdata_ptr: *mut c_void,
    ) -> c_int;
}

fn main() {
    println!("Hello, world!");
}
