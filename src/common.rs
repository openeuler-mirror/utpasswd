/*
 * SPDX-FileCopyrightText: 2025 UnionTech Software Technology Co., Ltd.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#![allow(
    dead_code,
    mutable_transmutes,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unused_assignments,
    unused_mut
)]

use libc::{c_char, c_void};
use std::sync::Mutex;

pub type gint8 = i8;
pub type guint8 = u8;
pub type gint64 = libc::c_long;
pub type guint64 = libc::c_ulong;
pub type gsize = libc::c_ulong;
pub type gchar = libc::c_char;
pub type glong = libc::c_long;
pub type gint = libc::c_int;
pub type gboolean = gint;
pub type gulong = libc::c_ulong;
pub type guint = libc::c_uint;
pub type gfloat = libc::c_float;
pub type gdouble = libc::c_double;
pub type gpointer = *mut libc::c_void;
pub type GType = gsize;

// #[link(name = "user")]
#[derive(Copy, Clone)]
#[repr(C)]
pub struct _GValue {
    pub g_type: GType,
    pub data: [C2RustUnnamed; 2],
}
#[derive(Copy, Clone)]
#[repr(C)]
pub union C2RustUnnamed {
    pub v_int: gint,
    pub v_uint: guint,
    pub v_long: glong,
    pub v_ulong: gulong,
    pub v_int64: gint64,
    pub v_uint64: guint64,
    pub v_float: gfloat,
    pub v_double: gdouble,
    pub v_pointer: gpointer,
}
pub type GValue = _GValue;
#[derive(Copy, Clone)]
#[repr(C)]
pub struct _GValueArray {
    pub n_values: guint,
    pub values: *mut GValue,
    pub n_prealloced: guint,
}
pub type GValueArray = _GValueArray;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[repr(i32)]
pub enum lu_status {
    /* Non-fatal. */
    lu_success = 0,
    lu_warning_config_disabled,

    /* Fatal. */
    lu_error_generic,
    lu_error_privilege,
    lu_error_access_denied,

    /* Data validation errors. */
    lu_error_name_bad,
    lu_error_id_bad,
    lu_error_name_used,
    lu_error_id_used,

    /* Terminal manipulation errors. */
    lu_error_terminal,

    /* File I/O errors. */
    lu_error_open,
    lu_error_lock,
    lu_error_stat,
    lu_error_read,
    lu_error_write,
    lu_error_search,

    /* Initialization or module-loading errors. */
    lu_error_init,
    lu_error_module_load,
    lu_error_module_sym,
    lu_error_module_version,

    /* Since 0.53 */
    lu_error_unlock_empty,

    /* Since 0.56 */
    lu_error_invalid_attribute_value,

    /* Since 0.57 */
    lu_error_invalid_module_combination,

    /* Since 0.60 */
    lu_error_homedir_not_owned,
}

impl lu_status {
    pub fn is_success(&self) -> bool {
        matches!(self, lu_status::lu_success)
    }

    pub fn is_warning(&self) -> bool {
        matches!(self, lu_status::lu_warning_config_disabled)
    }

    pub fn is_error(&self) -> bool {
        !self.is_success() && !self.is_warning()
    }

    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            lu_status::lu_error_generic
                | lu_status::lu_error_privilege
                | lu_status::lu_error_access_denied
                | lu_status::lu_error_name_bad
                | lu_status::lu_error_id_bad
                | lu_status::lu_error_name_used
                | lu_status::lu_error_id_used
                | lu_status::lu_error_terminal
                | lu_status::lu_error_open
                | lu_status::lu_error_lock
                | lu_status::lu_error_stat
                | lu_status::lu_error_read
                | lu_status::lu_error_write
                | lu_status::lu_error_search
                | lu_status::lu_error_init
                | lu_status::lu_error_module_load
                | lu_status::lu_error_module_sym
                | lu_status::lu_error_module_version
                | lu_status::lu_error_unlock_empty
                | lu_status::lu_error_invalid_attribute_value
                | lu_status::lu_error_invalid_module_combination
                | lu_status::lu_error_homedir_not_owned
        )
    }
}

impl From<i32> for lu_status {
    fn from(value: i32) -> Self {
        match value {
            0 => lu_status::lu_success,
            1 => lu_status::lu_warning_config_disabled,
            2 => lu_status::lu_error_generic,
            3 => lu_status::lu_error_privilege,
            4 => lu_status::lu_error_access_denied,
            5 => lu_status::lu_error_name_bad,
            6 => lu_status::lu_error_id_bad,
            7 => lu_status::lu_error_name_used,
            8 => lu_status::lu_error_id_used,
            9 => lu_status::lu_error_terminal,
            10 => lu_status::lu_error_open,
            11 => lu_status::lu_error_lock,
            12 => lu_status::lu_error_stat,
            13 => lu_status::lu_error_read,
            14 => lu_status::lu_error_write,
            15 => lu_status::lu_error_search,
            16 => lu_status::lu_error_init,
            17 => lu_status::lu_error_module_load,
            18 => lu_status::lu_error_module_sym,
            19 => lu_status::lu_error_module_version,
            20 => lu_status::lu_error_unlock_empty,
            21 => lu_status::lu_error_invalid_attribute_value,
            22 => lu_status::lu_error_invalid_module_combination,
            23 => lu_status::lu_error_homedir_not_owned,
            _ => lu_status::lu_error_generic, // Default to a generic error for unknown values
        }
    }
}

impl From<lu_status> for i32 {
    fn from(status: lu_status) -> Self {
        status as i32
    }
}
