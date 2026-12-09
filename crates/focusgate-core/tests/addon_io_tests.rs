//! The pure rules behind `addon_io`: which host imports are opaque, what makes a module an
//! opaque-API Node addon, and which mapped images count as Windows modules.

use focusgate_core::addon_io::{
    host_import_is_opaque, imports_describe_opaque_addon, is_windows_device_path,
};

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn opaque_host_imports_are_the_napi_and_uv_calls_that_cannot_return_host_buffers() {
    for ok in [
        "napi_create_function",
        "napi_get_value_string_utf8",
        "napi_get_cb_info",
        "uv_async_send",
        "uv_buf_init",
        "uv_read_start",
        "uv_pipe_connect",
    ] {
        assert!(host_import_is_opaque(ok), "{ok}");
    }
    for not_ok in [
        "napi_get_buffer_info",
        "napi_create_buffer",
        "napi_create_external_buffer",
        "napi_get_arraybuffer_info",
        "napi_get_typedarray_info",
        "napi_get_dataview_info",
        "napi_get_value_external",
        "NAPI_GET_BUFFER_INFO",
        // Anything that is not the C API: V8 or node internals by mangled name, ordinals.
        "?Data@ArrayBuffer@v8@@QEBAPEAXXZ",
        "?Data@Buffer@node@@YAPEADV?$Local@VValue@v8@@@v8@@@Z",
        "#12",
        "malloc",
        "GetHandleVerifier",
    ] {
        assert!(!host_import_is_opaque(not_ok), "{not_ok}");
    }
}

#[test]
fn a_module_is_an_opaque_addon_only_with_napi_imports_and_nothing_else_from_the_host() {
    // discord_utils.node (app 1.0.9272), abridged.
    assert!(imports_describe_opaque_addon(&names(&[
        "napi_create_function",
        "napi_get_value_string_utf8",
        "napi_create_reference",
        "uv_loop_init",
        "uv_run",
        "uv_pipe_init",
        "uv_read_start",
        "uv_fs_event_start",
    ])));
    // No host imports at all: the browser's own DLL, a codec, a driver. Not an addon.
    assert!(!imports_describe_opaque_addon(&[]));
    // libuv alone does not make it a Node addon.
    assert!(!imports_describe_opaque_addon(&names(&["uv_run", "uv_loop_init"])));
    // One buffer accessor spoils it.
    assert!(!imports_describe_opaque_addon(&names(&[
        "napi_create_function",
        "napi_get_buffer_info"
    ])));
    // So does anything that is not napi_/uv_.
    assert!(!imports_describe_opaque_addon(&names(&[
        "napi_create_function",
        "?New@Buffer@node@@YA?AV?$MaybeLocal@VObject@v8@@@v8@@PEAVIsolate@3@_K@Z"
    ])));
    assert!(!imports_describe_opaque_addon(&names(&["napi_create_function", "#3"])));
}

#[test]
fn windows_modules_are_recognised_by_device_path() {
    let windir = "\\windows\\";
    assert!(is_windows_device_path(
        "\\device\\harddiskvolume3\\windows\\system32\\ntdll.dll",
        windir
    ));
    assert!(is_windows_device_path(
        "\\device\\harddiskvolume3\\windows\\system32\\driverstore\\filerepository\\nv_dispi.inf_amd64_1\\nvwgf2umx.dll",
        windir
    ));
    assert!(!is_windows_device_path(
        "\\device\\harddiskvolume3\\users\\me\\appdata\\local\\discord\\app-1.0.9272\\discord.exe",
        windir
    ));
    // A folder merely named like the Windows directory further down the path does not count.
    assert!(!is_windows_device_path(
        "\\device\\harddiskvolume3\\games\\windows\\system32\\evil.dll",
        windir
    ));
    assert!(!is_windows_device_path("\\device\\harddiskvolume3\\windowsapps\\x.dll", windir));
    assert!(!is_windows_device_path("ntdll.dll", windir));
    assert!(!is_windows_device_path("", windir));
}
