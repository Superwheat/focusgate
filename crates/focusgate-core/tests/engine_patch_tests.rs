//! Engine patches, on program files built here: the settings table is found by name in both
//! layouts the engine has used, only the asked bytes change, and undo puts them back.

use focusgate_core::engine_patch::{
    apply_patch, live_values, map_engine, plan_patch, undo_patch, MapError, PlanError, SettingType,
    TableLayout,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

const BASE: u64 = 0x1_8000_0000;
const RDATA_VA: u32 = 0x1000;
const HEADERS: usize = 0x400;

#[derive(Clone)]
struct Spec {
    name: String,
    ty: u32,
    default: u64,
    read_only: bool,
}

fn spec(name: &str, ty: u32, default: u64) -> Spec {
    Spec {
        name: name.to_string(),
        ty,
        default,
        read_only: false,
    }
}

/// The settings every built image carries: the well-known ones with their real types, one that
/// is compiled in, one text setting, and enough others to make a table of realistic length.
fn specs() -> Vec<Spec> {
    let mut v = vec![
        spec("max_semi_space_size", 6, 0),
        spec("max_old_space_size", 6, 0),
        spec("heap_growing_percent", 2, 0),
        spec("bytecode_old_time", 2, 180),
        spec("stack_size", 2, 984),
        spec("memory_reducer", 0, 1),
        spec("incremental_marking", 0, 1),
        spec("flush_bytecode", 0, 1),
        spec("optimize_for_size", 0, 0),
        spec("flush_baseline_code", 0, 0),
        spec("memory_reducer_delay_ms", 3, 8000),
        spec("semi_space_growth_factor", 5, 2.0f64.to_bits()),
        spec("trace_file_name", 7, 0),
        Spec {
            read_only: true,
            ..spec("compiled_in_choice", 0, 1)
        },
    ];
    for i in 0..330 {
        v.push(spec(&format!("filler_setting_{i:03}"), 2, i as u64));
    }
    v
}

fn pad_to(v: &mut Vec<u8>, align: usize) {
    while v.len() % align != 0 {
        v.push(0);
    }
}

struct Built {
    bytes: Vec<u8>,
    /// File offset of each setting's value, by name.
    value_offsets: std::collections::HashMap<String, usize>,
    /// File offset of each setting's type field in the table.
    type_offsets: std::collections::HashMap<String, usize>,
}

/// Builds a 64-bit program file holding an engine settings table in the given layout.
fn build(layout: TableLayout, specs: &[Spec]) -> Built {
    // Read-only data: names, default values, and (split layout) the name table.
    let mut rdata = vec![0u8];
    let mut name_va = Vec::new();
    for s in specs {
        name_va.push(BASE + RDATA_VA as u64 + rdata.len() as u64);
        rdata.extend_from_slice(s.name.as_bytes());
        rdata.push(0);
    }
    let alias_va = BASE + RDATA_VA as u64 + rdata.len() as u64;
    rdata.extend_from_slice(b"another_name_for_the_first\0");
    let about_va = BASE + RDATA_VA as u64 + rdata.len() as u64;
    rdata.extend_from_slice(b"what the setting does, in words\0");
    pad_to(&mut rdata, 8);
    let mut default_va = Vec::new();
    for s in specs {
        default_va.push(BASE + RDATA_VA as u64 + rdata.len() as u64);
        rdata.extend_from_slice(&s.default.to_le_bytes());
    }
    // Index of each setting in the value table: settings in order, none skipped.
    if layout == TableLayout::Split {
        rdata.extend_from_slice(&[0xEE; 16]); // not a record
        for (i, _) in specs.iter().enumerate() {
            rdata.extend_from_slice(&name_va[i].to_le_bytes());
            rdata.extend_from_slice(&about_va.to_le_bytes()); // description
            rdata.extend_from_slice(&(i as u32).to_le_bytes());
            rdata.extend_from_slice(&(i as u32).to_le_bytes());
        }
        // An alias: its own row, pointing at the first setting.
        rdata.extend_from_slice(&alias_va.to_le_bytes());
        rdata.extend_from_slice(&about_va.to_le_bytes());
        rdata.extend_from_slice(&0u32.to_le_bytes());
        rdata.extend_from_slice(&0u32.to_le_bytes());
        rdata.extend_from_slice(&[0xEE; 16]);
    }
    pad_to(&mut rdata, 0x200);
    let data_va = RDATA_VA + (rdata.len() as u32).next_multiple_of(0x1000);
    let data_raw = HEADERS + rdata.len();

    // Writable data: the block of values, then the table.
    let mut data = Vec::new();
    let mut value_va = Vec::new();
    let mut value_offsets = std::collections::HashMap::new();
    for s in specs {
        value_va.push(BASE + data_va as u64 + data.len() as u64);
        value_offsets.insert(s.name.clone(), data_raw + data.len());
        data.extend_from_slice(&s.default.to_le_bytes());
    }
    data.extend_from_slice(&[0u8; 64]);
    let mut type_offsets = std::collections::HashMap::new();
    for (i, s) in specs.iter().enumerate() {
        type_offsets.insert(s.name.clone(), data_raw + data.len());
        data.extend_from_slice(&s.ty.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        if layout == TableLayout::Inline {
            data.extend_from_slice(&name_va[i].to_le_bytes());
        }
        let value = if s.read_only { 0 } else { value_va[i] };
        data.extend_from_slice(&value.to_le_bytes());
        data.extend_from_slice(&default_va[i].to_le_bytes());
        if layout == TableLayout::Inline {
            data.extend_from_slice(&about_va.to_le_bytes()); // description
        }
        data.extend_from_slice(&0u64.to_le_bytes()); // owns, set_by
        data.extend_from_slice(&0u64.to_le_bytes()); // implied_by
    }
    pad_to(&mut data, 0x200);

    let mut bytes = vec![0u8; HEADERS];
    bytes[..2].copy_from_slice(b"MZ");
    let pe = 0x80usize;
    bytes[0x3C..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
    bytes[pe..pe + 4].copy_from_slice(b"PE\0\0");
    bytes[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[pe + 6..pe + 8].copy_from_slice(&2u16.to_le_bytes());
    bytes[pe + 20..pe + 22].copy_from_slice(&240u16.to_le_bytes());
    let opt = pe + 24;
    bytes[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    bytes[opt + 24..opt + 32].copy_from_slice(&BASE.to_le_bytes());
    let image_size = data_va + (data.len() as u32).next_multiple_of(0x1000);
    bytes[opt + 56..opt + 60].copy_from_slice(&image_size.to_le_bytes());
    let mut section = |at: usize, name: &[u8], va: u32, raw: usize, len: usize, flags: u32| {
        bytes[at..at + name.len()].copy_from_slice(name);
        bytes[at + 8..at + 12].copy_from_slice(&(len as u32).to_le_bytes());
        bytes[at + 12..at + 16].copy_from_slice(&va.to_le_bytes());
        bytes[at + 16..at + 20].copy_from_slice(&(len as u32).to_le_bytes());
        bytes[at + 20..at + 24].copy_from_slice(&(raw as u32).to_le_bytes());
        bytes[at + 36..at + 40].copy_from_slice(&flags.to_le_bytes());
    };
    section(opt + 240, b".rdata", RDATA_VA, HEADERS, rdata.len(), 0x4000_0040);
    section(opt + 280, b".data", data_va, data_raw, data.len(), 0xC000_0040);
    bytes.extend_from_slice(&rdata);
    bytes.extend_from_slice(&data);
    Built {
        bytes,
        value_offsets,
        type_offsets,
    }
}

fn temp_file(bytes: &[u8]) -> (PathBuf, PathBuf) {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir();
    let file = dir.join(format!("focusgate-engine-patch-test-{}-{n}.bin", std::process::id()));
    let record = dir.join(format!("focusgate-engine-patch-test-{}-{n}.json", std::process::id()));
    std::fs::write(&file, bytes).unwrap();
    let _ = std::fs::remove_file(&record);
    (file, record)
}

fn wants(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()
}

#[test]
fn settings_are_found_by_name_in_both_table_layouts() {
    for layout in [TableLayout::Inline, TableLayout::Split] {
        let all = specs();
        let built = build(layout, &all);
        let map = map_engine(&built.bytes).unwrap();
        assert_eq!(map.layout, layout);
        assert_eq!(map.settings.len(), all.len(), "{layout:?}: every setting, and no alias");
        assert!(!map.settings.contains_key("another_name_for_the_first"));

        let s = &map.settings["bytecode_old_time"];
        assert_eq!(s.ty, SettingType::Int);
        assert_eq!(s.in_file.as_deref(), Some("180"));
        assert_eq!(s.default.as_deref(), Some("180"));
        assert_eq!(s.value_offset, Some(built.value_offsets["bytecode_old_time"]));

        assert_eq!(map.settings["memory_reducer"].in_file.as_deref(), Some("true"));
        assert_eq!(map.settings["memory_reducer_delay_ms"].ty, SettingType::Uint);
        assert_eq!(map.settings["semi_space_growth_factor"].in_file.as_deref(), Some("2"));
        assert_eq!(map.settings["filler_setting_217"].in_file.as_deref(), Some("217"));
        assert!(map.settings["compiled_in_choice"].read_only);
        assert_eq!(map.settings["trace_file_name"].in_file, None);
    }
}

#[test]
fn a_file_that_is_not_a_program_or_has_no_engine_is_refused() {
    assert_eq!(map_engine(b"just some text, not a program").unwrap_err(), MapError::NotAnImage);
    // A real program with no script engine in it: this test binary.
    let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    assert_eq!(map_engine(&me).unwrap_err(), MapError::NoEngine);
    // Too few settings to be an engine's table.
    let few: Vec<Spec> = specs().into_iter().take(40).collect();
    for layout in [TableLayout::Inline, TableLayout::Split] {
        let built = build(layout, &few);
        assert!(matches!(map_engine(&built.bytes), Err(MapError::UnknownLayout(_))), "{layout:?}");
    }
}

#[test]
fn a_table_whose_known_settings_have_the_wrong_type_is_refused() {
    for layout in [TableLayout::Inline, TableLayout::Split] {
        let mut built = build(layout, &specs());
        // The engine source says this one is an on/off setting; make the table call it a number.
        let at = built.type_offsets["flush_bytecode"];
        built.bytes[at..at + 4].copy_from_slice(&2u32.to_le_bytes());
        match map_engine(&built.bytes) {
            Err(MapError::UnknownLayout(why)) => assert!(why.contains("flush_bytecode"), "{why}"),
            other => panic!("{layout:?}: {other:?}"),
        }
    }
}

#[test]
fn a_patch_changes_only_the_asked_bytes_and_undo_puts_them_back() {
    for layout in [TableLayout::Inline, TableLayout::Split] {
        let built = build(layout, &specs());
        let (file, record) = temp_file(&built.bytes);
        let map = map_engine(&built.bytes).unwrap();
        let plan = plan_patch(
            &built.bytes,
            &map,
            &wants(&[
                ("max_semi_space_size", "2"),
                ("heap_growing_percent", "15"),
                ("memory_reducer_delay_ms", "2000"),
                ("flush_baseline_code", "true"),
                ("semi_space_growth_factor", "1.5"),
            ]),
        )
        .unwrap();
        apply_patch(&file, &record, &plan).unwrap();

        let patched = std::fs::read(&file).unwrap();
        assert_eq!(patched.len(), built.bytes.len());
        let changed: Vec<usize> = (0..patched.len()).filter(|&i| patched[i] != built.bytes[i]).collect();
        let allowed: Vec<std::ops::Range<usize>> = plan
            .iter()
            .map(|p| p.offset as usize..p.offset as usize + p.new.len())
            .collect();
        assert!(!changed.is_empty());
        assert!(changed.iter().all(|i| allowed.iter().any(|r| r.contains(i))), "{layout:?}");

        // The patched file maps to the new values, with the engine's defaults still on record.
        let after = map_engine(&patched).unwrap();
        assert_eq!(after.settings["max_semi_space_size"].in_file.as_deref(), Some("2"));
        assert_eq!(after.settings["max_semi_space_size"].default.as_deref(), Some("0"));
        assert_eq!(after.settings["heap_growing_percent"].in_file.as_deref(), Some("15"));
        assert_eq!(after.settings["memory_reducer_delay_ms"].in_file.as_deref(), Some("2000"));
        assert_eq!(after.settings["flush_baseline_code"].in_file.as_deref(), Some("true"));
        assert_eq!(after.settings["semi_space_growth_factor"].in_file.as_deref(), Some("1.5"));
        assert_eq!(after.settings["bytecode_old_time"].in_file.as_deref(), Some("180"));

        assert_eq!(undo_patch(&file, &record).unwrap(), 5);
        assert_eq!(std::fs::read(&file).unwrap(), built.bytes);
        assert!(!record.exists());
        let _ = std::fs::remove_file(&file);
    }
}

#[test]
fn requests_that_cannot_be_made_are_refused_and_plan_nothing() {
    let built = build(TableLayout::Split, &specs());
    let map = map_engine(&built.bytes).unwrap();
    let plan = |pairs: &[(&str, &str)]| plan_patch(&built.bytes, &map, &wants(pairs));
    assert_eq!(plan(&[("no_such_setting", "1")]), Err(PlanError::Unknown("no_such_setting".into())));
    assert_eq!(plan(&[("compiled_in_choice", "false")]), Err(PlanError::ReadOnly("compiled_in_choice".into())));
    assert_eq!(plan(&[("trace_file_name", "x")]), Err(PlanError::Unsupported("trace_file_name".into())));
    assert_eq!(
        plan(&[("flush_baseline_code", "maybe")]),
        Err(PlanError::BadValue("flush_baseline_code".into(), "maybe".into()))
    );
    assert_eq!(
        plan(&[("max_semi_space_size", "-1")]),
        Err(PlanError::BadValue("max_semi_space_size".into(), "-1".into()))
    );
    assert_eq!(
        plan(&[("semi_space_growth_factor", "inf")]),
        Err(PlanError::BadValue("semi_space_growth_factor".into(), "inf".into()))
    );
    // One bad request among good ones plans nothing at all.
    assert!(plan(&[("max_semi_space_size", "2"), ("no_such_setting", "1")]).is_err());
}

#[test]
fn a_setting_someone_already_changed_is_left_alone() {
    let mut built = build(TableLayout::Split, &specs());
    let at = built.value_offsets["bytecode_old_time"];
    built.bytes[at..at + 4].copy_from_slice(&45u32.to_le_bytes());
    let map = map_engine(&built.bytes).unwrap();
    assert_eq!(map.settings["bytecode_old_time"].in_file.as_deref(), Some("45"));
    assert_eq!(
        plan_patch(&built.bytes, &map, &wants(&[("bytecode_old_time", "30")])),
        Err(PlanError::AlreadyChanged("bytecode_old_time".into()))
    );
}

#[test]
fn a_file_is_never_patched_twice_or_from_a_stale_plan() {
    let built = build(TableLayout::Inline, &specs());
    let (file, record) = temp_file(&built.bytes);
    let map = map_engine(&built.bytes).unwrap();
    let plan = plan_patch(&built.bytes, &map, &wants(&[("bytecode_old_time", "30")])).unwrap();

    // The file changed between planning and writing: nothing is written, no record is left.
    let mut other = built.bytes.clone();
    let at = built.value_offsets["bytecode_old_time"];
    other[at] = 99;
    std::fs::write(&file, &other).unwrap();
    assert!(apply_patch(&file, &record, &plan).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), other);
    assert!(!record.exists());

    std::fs::write(&file, &built.bytes).unwrap();
    apply_patch(&file, &record, &plan).unwrap();
    let once = std::fs::read(&file).unwrap();
    let err = apply_patch(&file, &record, &plan).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&file).unwrap(), once);

    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_file(&record);
}

#[test]
fn undo_leaves_a_file_the_app_replaced_alone() {
    let built = build(TableLayout::Split, &specs());
    let (file, record) = temp_file(&built.bytes);
    let map = map_engine(&built.bytes).unwrap();
    let plan = plan_patch(
        &built.bytes,
        &map,
        &wants(&[("bytecode_old_time", "30"), ("heap_growing_percent", "15")]),
    )
    .unwrap();
    apply_patch(&file, &record, &plan).unwrap();

    // An update put a different file of the same length there.
    let mut updated = built.bytes.clone();
    let at = built.value_offsets["bytecode_old_time"];
    updated[at..at + 4].copy_from_slice(&77u32.to_le_bytes());
    std::fs::write(&file, &updated).unwrap();
    assert_eq!(undo_patch(&file, &record).unwrap(), 0);
    assert_eq!(std::fs::read(&file).unwrap(), updated);
    assert!(!record.exists());

    // And one of a different length.
    apply_patch(&file, &record, &plan_patch(&updated, &map_engine(&updated).unwrap(), &wants(&[("heap_growing_percent", "15")])).unwrap()).unwrap();
    let mut longer = built.bytes.clone();
    longer.extend_from_slice(&[0u8; 512]);
    std::fs::write(&file, &longer).unwrap();
    assert_eq!(undo_patch(&file, &record).unwrap(), 0);
    assert_eq!(std::fs::read(&file).unwrap(), longer);

    let _ = std::fs::remove_file(&file);
}

#[test]
fn values_are_read_back_out_of_a_running_process() {
    // This process, at the start of its own program file: the two letters every program
    // file begins with.
    let exe = std::env::current_exe().unwrap();
    let module = exe.file_name().unwrap().to_str().unwrap().to_string();
    let got = live_values(std::process::id(), &module, &[("start".to_string(), 0, 2)]).unwrap();
    assert_eq!(got, vec![("start".to_string(), b"MZ".to_vec())]);
    assert!(live_values(std::process::id(), "not-loaded-here.dll", &[("start".to_string(), 0, 2)]).is_none());
}
