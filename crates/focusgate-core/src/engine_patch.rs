//! Engine patches: change the built-in defaults of an app's script engine inside its engine file.
//!
//! Every Chromium-based app (browsers, Electron and CEF apps) ships the V8 script engine, and
//! every V8 build carries a table of named settings: how eagerly it cleans up, how long it keeps
//! compiled code, how large the young generation may grow. The table is found here by setting
//! name, so no per-version addresses are needed, and a setting's default is changed by writing
//! its few bytes in the file. The app then starts with the new default in every process, however
//! it was launched.
//!
//! Several independent checks must agree before anything is called patchable:
//!   1. the file is a 64-bit Windows image;
//!   2. at least five well-known setting names exist as strings and are pointed at;
//!   3. the pointers sit in a regular table of at least 300 named records, in one of the two
//!      layouts V8 has used (one record per setting, or names and values in separate tables);
//!   4. every well-known setting has the type the engine source gives it, which catches a table
//!      whose start was misjudged;
//!   5. every setting's value lies in one small block of the image, as the engine lays it out;
//!   6. per setting: the value stored in the file equals the engine's own recorded default.
//! After the app is reopened, [`live_values`] reads the settings back out of a running process.
//!
//! This module only reads and writes files it is pointed at. Choosing which app to patch, and
//! closing and reopening it, is the caller's business.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingType {
    Bool,
    MaybeBool,
    Int,
    Uint,
    Uint64,
    Float,
    SizeT,
    String,
}

impl SettingType {
    fn from_raw(raw: u32) -> Option<Self> {
        Some(match raw {
            0 => Self::Bool,
            1 => Self::MaybeBool,
            2 => Self::Int,
            3 => Self::Uint,
            4 => Self::Uint64,
            5 => Self::Float,
            6 => Self::SizeT,
            7 => Self::String,
            _ => return None,
        })
    }

    /// Bytes a value of this type occupies, for the types that can be patched.
    fn width(self) -> Option<usize> {
        match self {
            Self::Bool => Some(1),
            Self::Int | Self::Uint => Some(4),
            Self::Uint64 | Self::Float | Self::SizeT => Some(8),
            Self::MaybeBool | Self::String => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TableLayout {
    /// One record per setting holding type, name, value and default.
    Inline,
    /// Names in one table, types and values in another.
    Split,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Setting {
    pub ty: SettingType,
    /// Compiled in: the engine has no storage for it, so it cannot be changed.
    pub read_only: bool,
    /// Where the value lives in the loaded image, relative to the image start.
    pub value_rva: u32,
    /// Where the value lives in the file.
    pub value_offset: Option<usize>,
    /// The value in the file, as text (`None` for types that are not patchable).
    pub in_file: Option<String>,
    /// The engine's own recorded default, as text.
    pub default: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EngineMap {
    pub layout: TableLayout,
    pub image_base: u64,
    pub settings: BTreeMap<String, Setting>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapError {
    NotAnImage,
    /// Fewer than five well-known setting names are present and pointed at.
    NoEngine,
    /// Names were found but no table passed every check.
    UnknownLayout(String),
}

impl std::fmt::Display for MapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAnImage => write!(f, "not a 64-bit Windows program file"),
            Self::NoEngine => write!(f, "no script engine settings found in this file"),
            Self::UnknownLayout(why) => write!(f, "settings table not understood: {why}"),
        }
    }
}

/// Well-known settings and the type the engine source gives them. `Int` also accepts `Uint`:
/// several settings changed signedness between engine versions.
const KNOWN: &[(&str, SettingType)] = &[
    ("max_semi_space_size", SettingType::SizeT),
    ("max_old_space_size", SettingType::SizeT),
    ("heap_growing_percent", SettingType::Int),
    ("bytecode_old_time", SettingType::Int),
    ("stack_size", SettingType::Int),
    ("memory_reducer", SettingType::Bool),
    ("incremental_marking", SettingType::Bool),
    ("flush_bytecode", SettingType::Bool),
    ("optimize_for_size", SettingType::Bool),
    ("flush_baseline_code", SettingType::Bool),
    ("concurrent_sweeping", SettingType::Bool),
    ("parallel_compaction", SettingType::Bool),
];

const MIN_TABLE: usize = 300;
/// The engine keeps all values in one block; this is far above its real size (about 12 KiB).
const MAX_VALUE_BLOCK: u32 = 1024 * 1024;

struct Section {
    va: u32,
    vsize: u32,
    raw: usize,
    rsize: usize,
    writable: bool,
    code: bool,
}

struct Image<'a> {
    bytes: &'a [u8],
    base: u64,
    size: u64,
    sections: Vec<Section>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

impl<'a> Image<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.get(..2)? != b"MZ" {
            return None;
        }
        let pe = u32_at(bytes, 0x3C)? as usize;
        if bytes.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let count = u16_at(bytes, pe + 6)? as usize;
        let opt_size = u16_at(bytes, pe + 20)? as usize;
        let opt = pe + 24;
        if u16_at(bytes, opt)? != 0x20B {
            return None;
        }
        let base = u64_at(bytes, opt + 24)?;
        let size = u32_at(bytes, opt + 56)? as u64;
        let mut sections = Vec::with_capacity(count);
        for i in 0..count {
            let at = opt + opt_size + i * 40;
            let flags = u32_at(bytes, at + 36)?;
            let raw = u32_at(bytes, at + 20)? as usize;
            let rsize = (u32_at(bytes, at + 16)? as usize).min(bytes.len().saturating_sub(raw));
            sections.push(Section {
                vsize: u32_at(bytes, at + 8)?,
                va: u32_at(bytes, at + 12)?,
                raw,
                rsize,
                writable: flags & 0x8000_0000 != 0,
                code: flags & 0x2000_0000 != 0,
            });
        }
        Some(Self {
            bytes,
            base,
            size,
            sections,
        })
    }

    fn data_sections(&self) -> impl Iterator<Item = &Section> {
        self.sections.iter().filter(|s| s.rsize > 0 && !s.code)
    }

    fn offset_to_va(&self, off: usize) -> Option<u64> {
        let s = self
            .sections
            .iter()
            .find(|s| off >= s.raw && off < s.raw + s.rsize)?;
        Some(self.base + s.va as u64 + (off - s.raw) as u64)
    }

    fn in_image(&self, va: u64) -> bool {
        va >= self.base && va < self.base + self.size
    }

    /// File offset of an address that has bytes in the file.
    fn va_to_offset(&self, va: u64) -> Option<usize> {
        if !self.in_image(va) {
            return None;
        }
        let rva = (va - self.base) as usize;
        let s = self
            .sections
            .iter()
            .find(|s| rva >= s.va as usize && rva < s.va as usize + s.rsize)?;
        Some(s.raw + rva - s.va as usize)
    }

    /// Whether an address lies in a section at all (it may have no bytes in the file).
    fn in_section(&self, va: u64) -> bool {
        if !self.in_image(va) {
            return false;
        }
        let rva = (va - self.base) as u32;
        self.sections
            .iter()
            .any(|s| rva >= s.va && rva - s.va < s.vsize.max(s.rsize as u32))
    }

    /// The setting name an address points at, if it points at one.
    fn name_at(&self, va: u64) -> Option<&'a str> {
        let off = self.va_to_offset(va)?;
        let rest = self.bytes.get(off..(off + 96).min(self.bytes.len()))?;
        let len = rest.iter().position(|&b| b == 0)?;
        let name = &rest[..len];
        let ok = len >= 2
            && name[0].is_ascii_alphabetic()
            && name
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        ok.then(|| std::str::from_utf8(name).ok()).flatten()
    }
}

fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return out;
    }
    let first = needle[0];
    let last = hay.len() - needle.len();
    let mut at = 0;
    while at <= last {
        match hay[at..=last].iter().position(|&b| b == first) {
            None => break,
            Some(skip) => {
                at += skip;
                if &hay[at..at + needle.len()] == needle {
                    out.push(at);
                }
                at += 1;
            }
        }
    }
    out
}

/// File offsets of pointers to each well-known name, keyed by name.
fn name_pointer_sites(img: &Image) -> HashMap<&'static str, Vec<usize>> {
    let mut wanted: HashMap<u64, &'static str> = HashMap::new();
    for s in img.data_sections() {
        let hay = &img.bytes[s.raw..s.raw + s.rsize];
        for (name, _) in KNOWN {
            let mut needle = Vec::with_capacity(name.len() + 2);
            needle.push(0);
            needle.extend_from_slice(name.as_bytes());
            needle.push(0);
            for hit in find_all(hay, &needle) {
                if let Some(va) = img.offset_to_va(s.raw + hit + 1) {
                    wanted.insert(va, name);
                }
            }
        }
    }
    let mut sites: HashMap<&'static str, Vec<usize>> = HashMap::new();
    if wanted.is_empty() {
        return sites;
    }
    for s in img.data_sections() {
        let start = s.raw.next_multiple_of(8);
        let mut at = start;
        while at + 8 <= s.raw + s.rsize {
            let v = u64::from_le_bytes(img.bytes[at..at + 8].try_into().unwrap());
            if let Some(name) = wanted.get(&v) {
                sites.entry(name).or_default().push(at);
            }
            at += 8;
        }
    }
    sites
}

/// A type-and-pointers record: type in range, padding zero, value pointer null or in the image,
/// default pointer in the image.
fn value_record(img: &Image, at: usize, value_at: usize, default_at: usize) -> Option<(u32, u64, u64)> {
    let ty = u32_at(img.bytes, at)?;
    if ty > 7 || u32_at(img.bytes, at + 4)? != 0 {
        return None;
    }
    let value = u64_at(img.bytes, at + value_at)?;
    let default = u64_at(img.bytes, at + default_at)?;
    if (value != 0 && !img.in_section(value)) || !img.in_section(default) {
        return None;
    }
    Some((ty, value, default))
}

/// Extends a table of `stride`-byte records, each naming a setting at `name_at`, both ways from
/// the record that holds `site`. Returns the first record's offset and the record count.
fn walk_names(img: &Image, site: usize, stride: usize, name_at: usize) -> (usize, usize) {
    let named = |rec: usize| {
        u64_at(img.bytes, rec + name_at)
            .and_then(|va| img.name_at(va))
            .is_some()
    };
    let mut lo = site - name_at;
    while lo >= stride && named(lo - stride) {
        lo -= stride;
    }
    let mut hi = site - name_at;
    while named(hi + stride) {
        hi += stride;
    }
    (lo, (hi - lo) / stride + 1)
}

/// The longest run of valid 40-byte value records in writable data (split layout).
fn find_value_table(img: &Image) -> Option<(usize, usize)> {
    const STRIDE: usize = 40;
    let mut best: Option<(usize, usize)> = None;
    for s in img.sections.iter().filter(|s| s.writable && !s.code && s.rsize >= STRIDE) {
        for phase in (0..STRIDE).step_by(8) {
            let mut at = s.raw.next_multiple_of(8) + phase;
            let (mut run_start, mut run) = (at, 0usize);
            while at + STRIDE <= s.raw + s.rsize {
                if value_record(img, at, 8, 16).is_some() {
                    if run == 0 {
                        run_start = at;
                    }
                    run += 1;
                } else {
                    if run > best.map_or(0, |b| b.1) {
                        best = Some((run_start, run));
                    }
                    run = 0;
                }
                at += STRIDE;
            }
            if run > best.map_or(0, |b| b.1) {
                best = Some((run_start, run));
            }
        }
    }
    best.filter(|b| b.1 >= MIN_TABLE)
}

fn render(img: &Image, ty: SettingType, va: u64) -> Option<String> {
    let off = img.va_to_offset(va)?;
    let b = img.bytes;
    Some(match ty {
        SettingType::Bool => match *b.get(off)? {
            0 => "false".to_string(),
            1 => "true".to_string(),
            _ => return None,
        },
        SettingType::Int => (u32_at(b, off)? as i32).to_string(),
        SettingType::Uint => u32_at(b, off)?.to_string(),
        SettingType::Uint64 | SettingType::SizeT => u64_at(b, off)?.to_string(),
        SettingType::Float => f64::from_bits(u64_at(b, off)?).to_string(),
        SettingType::MaybeBool | SettingType::String => return None,
    })
}

fn setting_from(img: &Image, record: (u32, u64, u64)) -> Option<Setting> {
    let (raw_ty, value, default) = record;
    let ty = SettingType::from_raw(raw_ty)?;
    Some(Setting {
        ty,
        read_only: value == 0,
        value_rva: if value == 0 { 0 } else { (value - img.base) as u32 },
        value_offset: img.va_to_offset(value),
        in_file: if value == 0 { None } else { render(img, ty, value) },
        default: render(img, ty, default),
    })
}

fn type_matches(found: SettingType, expected: SettingType) -> bool {
    found == expected || (expected == SettingType::Int && found == SettingType::Uint)
}

/// Checks 4 and 5 of the module comment, on a finished candidate table.
fn verify(settings: &BTreeMap<String, Setting>) -> Result<(), String> {
    let mut seen = 0;
    for (name, expected) in KNOWN {
        if let Some(s) = settings.get(*name) {
            if !type_matches(s.ty, *expected) {
                return Err(format!("{name} has type {:?}, expected {expected:?}", s.ty));
            }
            seen += 1;
        }
    }
    if seen < 5 {
        return Err(format!("only {seen} well-known settings resolved"));
    }
    let rvas = settings.values().filter(|s| !s.read_only).map(|s| s.value_rva);
    let (lo, hi) = rvas.fold((u32::MAX, 0), |(lo, hi), r| (lo.min(r), hi.max(r)));
    if lo > hi || hi - lo > MAX_VALUE_BLOCK {
        return Err("setting values are not in one block".to_string());
    }
    Ok(())
}

/// Maps the engine settings in a program file's bytes.
pub fn map_engine(bytes: &[u8]) -> Result<EngineMap, MapError> {
    let img = Image::parse(bytes).ok_or(MapError::NotAnImage)?;
    let sites = name_pointer_sites(&img);
    if sites.len() < 5 {
        return Err(MapError::NoEngine);
    }
    // The first reason a full-length table was turned down; later candidates are usually the
    // same table entered at another pointer, and say less.
    let mut why: Option<String> = None;
    // Any well-known name leads to the same table; try each of its pointers until one passes.
    let mut tried: Vec<usize> = sites.values().flatten().copied().collect();
    tried.sort_unstable();
    for site in tried {
        // One record per setting: {type, name*, value*, default*, comment*, flags, implied_by*}.
        if site >= 8 && value_record(&img, site - 8, 16, 24).is_some() {
            const STRIDE: usize = 56;
            let (lo, count) = walk_names(&img, site, STRIDE, 8);
            if count >= MIN_TABLE {
                let mut settings = BTreeMap::new();
                for i in 0..count {
                    let rec = lo + i * STRIDE;
                    let named = u64_at(bytes, rec + 8).and_then(|va| img.name_at(va));
                    let parsed = value_record(&img, rec, 16, 24).and_then(|r| setting_from(&img, r));
                    if let (Some(name), Some(setting)) = (named, parsed) {
                        settings.insert(name.to_string(), setting);
                    }
                }
                match verify(&settings) {
                    Ok(()) if settings.len() * 100 >= count * 98 => {
                        return Ok(EngineMap {
                            layout: TableLayout::Inline,
                            image_base: img.base,
                            settings,
                        })
                    }
                    Ok(()) => why = why.or(Some("too many unreadable records".to_string())),
                    Err(e) => why = why.or(Some(e)),
                }
            }
        }
        // Names apart: {name*, comment*, int value_index, int own_index}, and the values in
        // {type, value*, default*, flags, implied_by*}.
        let (lo, count) = walk_names(&img, site, 24, 0);
        if count < MIN_TABLE {
            continue;
        }
        let Some((values, value_count)) = find_value_table(&img) else {
            why = why.or(Some("names found, value table not found".to_string()));
            continue;
        };
        let mut settings = BTreeMap::new();
        for i in 0..count {
            let rec = lo + i * 24;
            let (Some(index), Some(own)) = (u32_at(bytes, rec + 16), u32_at(bytes, rec + 20)) else {
                continue;
            };
            // An alias carries the index of the setting it stands for; skip it.
            if own as usize != i || index as usize >= value_count {
                continue;
            }
            let named = u64_at(bytes, rec).and_then(|va| img.name_at(va));
            let parsed = value_record(&img, values + index as usize * 40, 8, 16)
                .and_then(|r| setting_from(&img, r));
            if let (Some(name), Some(setting)) = (named, parsed) {
                settings.insert(name.to_string(), setting);
            }
        }
        match verify(&settings) {
            Ok(()) => {
                return Ok(EngineMap {
                    layout: TableLayout::Split,
                    image_base: img.base,
                    settings,
                })
            }
            Err(e) => why = why.or(Some(e)),
        }
    }
    Err(MapError::UnknownLayout(
        why.unwrap_or_else(|| "no table of named records".to_string()),
    ))
}

/// One change to the file: `new` replaces `old` at `offset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Patch {
    pub name: String,
    pub ty: SettingType,
    pub offset: u64,
    pub value_rva: u32,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
    pub old_text: String,
    pub new_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    Unknown(String),
    ReadOnly(String),
    /// The value in the file is not the engine's default: something else already changed it.
    AlreadyChanged(String),
    Unsupported(String),
    BadValue(String, String),
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown(n) => write!(f, "this engine has no setting named {n}"),
            Self::ReadOnly(n) => write!(f, "{n} is compiled in and cannot be changed"),
            Self::AlreadyChanged(n) => write!(f, "{n} is already changed in this file"),
            Self::Unsupported(n) => write!(f, "{n} has a type that cannot be patched"),
            Self::BadValue(n, v) => write!(f, "{v} is not a valid value for {n}"),
        }
    }
}

fn encode(ty: SettingType, text: &str) -> Option<Vec<u8>> {
    Some(match ty {
        SettingType::Bool => match text {
            "true" => vec![1],
            "false" => vec![0],
            _ => return None,
        },
        SettingType::Int => text.parse::<i32>().ok()?.to_le_bytes().to_vec(),
        SettingType::Uint => text.parse::<u32>().ok()?.to_le_bytes().to_vec(),
        SettingType::Uint64 | SettingType::SizeT => text.parse::<u64>().ok()?.to_le_bytes().to_vec(),
        SettingType::Float => {
            let v = text.parse::<f64>().ok()?;
            if !v.is_finite() {
                return None;
            }
            v.to_bits().to_le_bytes().to_vec()
        }
        SettingType::MaybeBool | SettingType::String => return None,
    })
}

/// Turns `(name, value)` requests into file changes, or says why one of them cannot be made.
/// Nothing is planned unless every request can be.
pub fn plan_patch(bytes: &[u8], map: &EngineMap, wants: &[(String, String)]) -> Result<Vec<Patch>, PlanError> {
    let mut plan = Vec::with_capacity(wants.len());
    for (name, text) in wants {
        let s = map
            .settings
            .get(name)
            .ok_or_else(|| PlanError::Unknown(name.clone()))?;
        if s.read_only {
            return Err(PlanError::ReadOnly(name.clone()));
        }
        let (Some(width), Some(offset)) = (s.ty.width(), s.value_offset) else {
            return Err(PlanError::Unsupported(name.clone()));
        };
        let (Some(in_file), Some(default)) = (&s.in_file, &s.default) else {
            return Err(PlanError::Unsupported(name.clone()));
        };
        if in_file != default {
            return Err(PlanError::AlreadyChanged(name.clone()));
        }
        let new = encode(s.ty, text).ok_or_else(|| PlanError::BadValue(name.clone(), text.clone()))?;
        let old = bytes
            .get(offset..offset + width)
            .ok_or_else(|| PlanError::Unsupported(name.clone()))?
            .to_vec();
        plan.push(Patch {
            name: name.clone(),
            ty: s.ty,
            offset: offset as u64,
            value_rva: s.value_rva,
            old,
            new,
            old_text: in_file.clone(),
            new_text: text.clone(),
        });
    }
    Ok(plan)
}

/// What was changed in a file, kept so it can be put back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchRecord {
    pub file_len: u64,
    pub patches: Vec<Patch>,
}

fn read_at(file: &mut std::fs::File, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn invalid(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.into())
}

/// Writes a plan into the file. The record of old bytes is written first, so a change cut short
/// can still be undone. Refuses if the file is not in the state the plan was made for, or if a
/// record already exists (undo first).
pub fn apply_patch(file: &Path, record: &Path, plan: &[Patch]) -> std::io::Result<()> {
    if record.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "this file already has a patch record; undo it first",
        ));
    }
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(file)?;
    for p in plan {
        if read_at(&mut f, p.offset, p.old.len())? != p.old {
            return Err(invalid(format!("{} changed since it was planned", p.name)));
        }
    }
    let rec = PatchRecord {
        file_len: f.metadata()?.len(),
        patches: plan.to_vec(),
    };
    std::fs::write(record, serde_json::to_vec_pretty(&rec).map_err(|e| invalid(e.to_string()))?)?;
    for p in plan {
        f.seek(SeekFrom::Start(p.offset))?;
        f.write_all(&p.new)?;
    }
    f.sync_all()?;
    for p in plan {
        if read_at(&mut f, p.offset, p.new.len())? != p.new {
            return Err(invalid(format!("{} did not read back", p.name)));
        }
    }
    Ok(())
}

/// Puts back what [`apply_patch`] changed and removes the record. Returns how many settings were
/// restored. If the file was replaced since (an app update), nothing is written to it.
pub fn undo_patch(file: &Path, record: &Path) -> std::io::Result<usize> {
    let rec: PatchRecord =
        serde_json::from_slice(&std::fs::read(record)?).map_err(|e| invalid(e.to_string()))?;
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(file)?;
    let mut restored = 0;
    if f.metadata()?.len() == rec.file_len {
        let mut todo = Vec::new();
        for p in &rec.patches {
            let now = read_at(&mut f, p.offset, p.new.len())?;
            if now == p.new {
                todo.push(p);
            } else if now != p.old {
                // Neither our bytes nor the original: not the file we patched.
                todo.clear();
                break;
            }
        }
        for p in todo {
            f.seek(SeekFrom::Start(p.offset))?;
            f.write_all(&p.old)?;
            restored += 1;
        }
        f.sync_all()?;
    }
    drop(f);
    std::fs::remove_file(record)?;
    Ok(restored)
}

/// Reads settings back out of a running process: the proof that a reopened app really runs with
/// the patched values. `module` is the engine file's name, such as `chrome.dll`. Returns the raw
/// little-endian value of each `(name, value_rva, width)`, or `None` if the process cannot be
/// read or has not loaded the module.
pub fn live_values(pid: u32, module: &str, wanted: &[(String, u32, usize)]) -> Option<Vec<(String, Vec<u8>)>> {
    use windows_sys::Win32::Foundation::{CloseHandle, HMODULE};
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::ProcessStatus::{
        K32EnumProcessModulesEx, K32GetModuleBaseNameW, LIST_MODULES_ALL,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if h.is_null() {
            return None;
        }
        let result = (|| {
            let mut mods: Vec<HMODULE> = vec![std::ptr::null_mut(); 2048];
            let mut need = 0u32;
            let cb = (mods.len() * std::mem::size_of::<HMODULE>()) as u32;
            if K32EnumProcessModulesEx(h, mods.as_mut_ptr(), cb, &mut need, LIST_MODULES_ALL) == 0 {
                return None;
            }
            let count = (need as usize / std::mem::size_of::<HMODULE>()).min(mods.len());
            let mut base = None;
            for &m in &mods[..count] {
                let mut name = [0u16; 260];
                let len = K32GetModuleBaseNameW(h, m, name.as_mut_ptr(), name.len() as u32) as usize;
                if String::from_utf16_lossy(&name[..len]).eq_ignore_ascii_case(module) {
                    base = Some(m as usize);
                    break;
                }
            }
            let base = base?;
            let mut out = Vec::with_capacity(wanted.len());
            for (name, rva, width) in wanted {
                let mut buf = vec![0u8; *width];
                let mut got = 0usize;
                let ok = ReadProcessMemory(
                    h,
                    (base + *rva as usize) as *const _,
                    buf.as_mut_ptr() as *mut _,
                    *width,
                    &mut got,
                );
                if ok == 0 || got != *width {
                    return None;
                }
                out.push((name.clone(), buf));
            }
            Some(out)
        })();
        CloseHandle(h);
        result
    }
}
