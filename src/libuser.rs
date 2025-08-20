/*
 * SPDX-FileCopyrightText: 2025 UnionTech Software Technology Co., Ltd.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

use crate::common::*;

use std::os::raw::{c_char, c_int, c_longlong, c_void};

// Attributes carried by all user structures.
pub const LU_USERNAME: &str = "pw_name";
pub const LU_USERPASSWORD: &str = "pw_passwd";
pub const LU_UIDNUMBER: &str = "pw_uid";
pub const LU_GIDNUMBER: &str = "pw_gid";
pub const LU_GECOS: &str = "pw_gecos";
pub const LU_HOMEDIRECTORY: &str = "pw_dir";
pub const LU_LOGINSHELL: &str = "pw_shell";

// Attributes carried by group structures.
pub const LU_GROUPNAME: &str = "gr_name";
pub const LU_GROUPPASSWORD: &str = "gr_passwd";
pub const LU_MEMBERNAME: &str = "gr_mem";
pub const LU_ADMINISTRATORNAME: &str = "gr_adm";

// Attributes carried by shadow user structures.
pub const LU_SHADOWNAME: &str = LU_USERNAME; // Note: LU_SHADOWNAME is not distinct from LU_USERNAME.
pub const LU_SHADOWPASSWORD: &str = "sp_pwdp";
pub const LU_SHADOWLASTCHANGE: &str = "sp_lstchg";
pub const LU_SHADOWMIN: &str = "sp_min";
pub const LU_SHADOWMAX: &str = "sp_max";
pub const LU_SHADOWWARNING: &str = "sp_warn";
pub const LU_SHADOWINACTIVE: &str = "sp_inact";
pub const LU_SHADOWEXPIRE: &str = "sp_expire";
pub const LU_SHADOWFLAG: &str = "sp_flag";

// Additional fields carried by some structures. If they have them, it's safe to change them.
pub const LU_COMMONNAME: &str = "cn";
pub const LU_GIVENNAME: &str = "givenName";
pub const LU_SN: &str = "sn";
pub const LU_ROOMNUMBER: &str = "roomNumber";
pub const LU_TELEPHONENUMBER: &str = "telephoneNumber";
pub const LU_HOMEPHONE: &str = "homePhone";
pub const LU_EMAIL: &str = "mail";

// Define the function pointer type for `lu_prompt_fn`
pub type lu_prompt_fn = unsafe extern "C" fn(
    prompts: *mut lu_prompt,
    count: c_int,
    callback_data: *mut c_void,
    error: *mut *mut lu_error,
) -> bool;

pub fn strncmp(s1: &str, s2: &str, n: usize) -> i32 {
    let len1 = s1.len();
    let len2 = s2.len();

    let n = n.min(len1).min(len2); // 确保比较长度不超过字符串长度

    let sub1 = &s1[..n];
    let sub2 = &s2[..n];

    if sub1 == sub2 {
        0
    } else {
        sub1.cmp(sub2) as i32 // 将 Ordering 转换为 i32
    }
}
