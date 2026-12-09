//! Test-only. Plays the part of `node.exe` for `fgt-addon`: a module outside Windows that
//! exports an opaque `napi_*` function for the addon to import.

#[no_mangle]
pub extern "C" fn napi_fgt_noop() {}
