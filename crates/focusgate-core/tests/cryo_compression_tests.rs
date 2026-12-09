use focusgate_core::cryo::{
    compress_chunk, compress_chunk_xpress, decompress_chunk, decompress_chunk_xpress,
    recover_from_target, ChunkEncoding, CryoEffort, CryoLedgerInfo, CryoScope, CryoStore,
    CRYO_IMAGE_VERSION,
};
use std::ffi::c_void;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_RESERVE,
    PAGE_NOACCESS, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_SUSPEND_RESUME,
};

const PAGE_SZ: usize = 4096;
const CHUNK_SZ: usize = 256 * 1024;
const FOUR_GIB: usize = 4 << 30;
const ONE_GIB: usize = 1 << 30;
const MIB: usize = 1 << 20;

const ROLE_ENV: &str = "FOCUSGATE_CRYO_COMP_TEST_ROLE";
const MARK: &str = "FGTCOMP ";

fn fnv(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn make_utf8_json(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut id = 0usize;
    while out.len() < len {
        let s = format!(
            "{{\"id\":{id},\"user\":\"member_{}\",\"body\":\"focusgate v2 zstd payload item {id} with realistic text\"}}\n",
            id % 127
        );
        out.extend_from_slice(s.as_bytes());
        id += 1;
    }
    out.truncate(len);
    out
}

fn make_utf16_text(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut id = 0usize;
    while out.len() < len {
        let s = format!(
            "DOM text node #{id}: https://example.org/docs/section/{}?q=focusgate_cryo_utf16_payload_\u{00e9}\n",
            id % 97
        );
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        id += 1;
    }
    out.truncate(len);
    out
}

fn make_v8_ptr32(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut rng = 0x55AA_33CC_7711_99EEu64;
    for (i, slot) in out.chunks_exact_mut(4).enumerate() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        // Realistic V8 FixedArray of sequential 32-bit tagged compressed pointers (4-byte stride,
        // consecutive elements stay close in the cage so byte 1 and byte 2 vary slowly).
        let base = 0x0024_0001u32.wrapping_add(((i as u32) / 3) * 16);
        let val = base | (((rng as u32) & 0x3F) << 2);
        slot.copy_from_slice(&val.to_le_bytes());
    }
    out
}

fn make_ptr64_table(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut rng = 0xCAFE_BABE_1337_0001u64;
    for slot in out.chunks_exact_mut(8) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let val = 0x0000_0234_5600_0000u64 + ((rng & 0x001F_FFFF) << 4);
        slot.copy_from_slice(&val.to_le_bytes());
    }
    out
}

fn make_random(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = seed | 1;
    for chunk in out.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

#[test]
fn all_encodings_roundtrip_and_select_expected_codecs() {
    assert_eq!(CRYO_IMAGE_VERSION, 3);

    // 1. AllZero
    let zeros = vec![0u8; CHUNK_SZ];
    let (enc, mask, stored) = compress_chunk(&zeros);
    assert_eq!(enc, ChunkEncoding::AllZero);
    assert_eq!(mask, 0);
    assert!(stored.is_empty());
    let mut out = vec![0xCCu8; CHUNK_SZ];
    assert!(decompress_chunk(enc, mask, &stored, &mut out));
    assert_eq!(out, zeros);

    // 2. Raw (fast incompressible skip)
    let rnd = make_random(CHUNK_SZ, 0x9E37_79B9_7F4A_7C15);
    let (enc, mask, stored) = compress_chunk(&rnd);
    assert_eq!(enc, ChunkEncoding::Raw);
    assert_eq!(mask, u64::MAX);
    assert_eq!(stored.len(), CHUNK_SZ);
    let mut out = vec![0u8; CHUNK_SZ];
    assert!(decompress_chunk(enc, mask, &stored, &mut out));
    assert_eq!(out, rnd);

    // 3. Zstd (UTF-8 JSON)
    let utf8 = make_utf8_json(CHUNK_SZ);
    let (enc, mask, stored) = compress_chunk(&utf8);
    assert_eq!(enc, ChunkEncoding::Zstd);
    assert_eq!(mask, u64::MAX);
    let (_, xpress_stored) = compress_chunk_xpress(&utf8);
    assert!(
        stored.len() < xpress_stored.len(),
        "zstd ({}) should beat xpress ({}) on UTF-8 JSON",
        stored.len(),
        xpress_stored.len()
    );
    let mut out = vec![0u8; CHUNK_SZ];
    assert!(decompress_chunk(enc, mask, &stored, &mut out));
    assert_eq!(out, utf8);

    // 4. ZstdShuffle2 (UTF-16LE text)
    let utf16 = make_utf16_text(CHUNK_SZ);
    let (enc, mask, stored) = compress_chunk(&utf16);
    assert_eq!(enc, ChunkEncoding::ZstdShuffle2);
    assert_eq!(mask, u64::MAX);
    let mut out = vec![0u8; CHUNK_SZ];
    assert!(decompress_chunk(enc, mask, &stored, &mut out));
    assert_eq!(out, utf16);

    // 5. ZstdShuffle4 (V8 32-bit compressed pointers)
    let v8 = make_v8_ptr32(CHUNK_SZ);
    let (enc, mask, stored) = compress_chunk(&v8);
    assert_eq!(enc, ChunkEncoding::ZstdShuffle4);
    assert_eq!(mask, u64::MAX);
    let (_, xpress_v8) = compress_chunk_xpress(&v8);
    assert!(
        stored.len() < xpress_v8.len(),
        "ZstdShuffle4 ({}) should beat xpress ({}) on V8 ptr32",
        stored.len(),
        xpress_v8.len()
    );
    let mut out = vec![0u8; CHUNK_SZ];
    assert!(decompress_chunk(enc, mask, &stored, &mut out));
    assert_eq!(out, v8);

    // 6. ZstdShuffle8 (64-bit x64 pointer table)
    let ptr64 = make_ptr64_table(CHUNK_SZ);
    let (enc, mask, stored) = compress_chunk(&ptr64);
    assert_eq!(enc, ChunkEncoding::ZstdShuffle8);
    assert_eq!(mask, u64::MAX);
    let (_, xpress_p64) = compress_chunk_xpress(&ptr64);
    assert!(
        stored.len() < xpress_p64.len(),
        "ZstdShuffle8 ({}) should beat xpress ({}) on ptr64",
        stored.len(),
        xpress_p64.len()
    );
    let mut out = vec![0u8; CHUNK_SZ];
    assert!(decompress_chunk(enc, mask, &stored, &mut out));
    assert_eq!(out, ptr64);

    // 7. XpressHuff compatibility through both decompress_chunk_xpress and decompress_chunk
    let (x_enc, x_stored) = compress_chunk_xpress(&utf8);
    assert_eq!(x_enc, ChunkEncoding::XpressHuff);
    let mut out1 = vec![0u8; CHUNK_SZ];
    let mut out2 = vec![0u8; CHUNK_SZ];
    assert!(decompress_chunk_xpress(x_enc, &x_stored, &mut out1));
    assert!(decompress_chunk(x_enc, u64::MAX, &x_stored, &mut out2));
    assert_eq!(out1, utf8);
    assert_eq!(out2, utf8);
}

#[test]
fn zero_page_mask_strips_zero_pages_and_roundtrips_all_patterns() {
    let patterns = [
        1u64,
        1u64 << 63,
        (1u64 << 0) | (1u64 << 31) | (1u64 << 63),
        0x0000_000F_0000_00F0u64,
        0x5555_5555_5555_5555u64,
        0xAAAA_AAAA_AAAA_AAAAu64,
    ];
    for expected_mask in patterns {
        let mut raw = vec![0u8; CHUNK_SZ];
        let payload_src = make_ptr64_table(CHUNK_SZ);
        for p in 0..64 {
            if (expected_mask & (1u64 << p)) != 0 {
                let off = p * PAGE_SZ;
                raw[off..off + PAGE_SZ].copy_from_slice(&payload_src[off..off + PAGE_SZ]);
            }
        }
        let (enc, mask, stored) = compress_chunk(&raw);
        assert_eq!(mask, expected_mask);
        assert_ne!(enc, ChunkEncoding::AllZero);
        let mut out = vec![0xEEu8; CHUNK_SZ];
        assert!(decompress_chunk(enc, mask, &stored, &mut out));
        assert_eq!(out, raw);
    }

    // Sparse chunk with incompressible non-zero pages still strips zero pages into Raw!
    let mut sparse_rnd = vec![0u8; CHUNK_SZ];
    let rnd_page = make_random(PAGE_SZ, 0x1234_5678);
    sparse_rnd[3 * PAGE_SZ..4 * PAGE_SZ].copy_from_slice(&rnd_page);
    sparse_rnd[60 * PAGE_SZ..61 * PAGE_SZ].copy_from_slice(&rnd_page);
    let (enc, mask, stored) = compress_chunk(&sparse_rnd);
    assert_eq!(mask, (1u64 << 3) | (1u64 << 60));
    assert!(stored.len() <= 2 * PAGE_SZ);
    let mut out = vec![0xAAu8; CHUNK_SZ];
    assert!(decompress_chunk(enc, mask, &stored, &mut out));
    assert_eq!(out, sparse_rnd);
}

#[test]
fn edge_sizes_roundtrip_bit_exact() {
    let mut sizes: Vec<usize> = (0..=64).collect();
    sizes.extend([
        127, 128, 255, 256, 511, 512, 1024, 2047, 2048, 4095, 4096, 4097, 8191, 8192, 12288,
        16384, 32768, 65536, 131072, CHUNK_SZ,
    ]);
    for &sz in &sizes {
        // Structured
        let utf16 = make_utf16_text(sz);
        let (enc, mask, stored) = compress_chunk(&utf16);
        let mut out = vec![0x77u8; sz];
        assert!(decompress_chunk(enc, mask, &stored, &mut out), "utf16 sz={sz}");
        assert_eq!(out, utf16, "utf16 mismatch sz={sz}");

        // Random
        let rnd = make_random(sz, 0xABCD_0001 ^ (sz as u64));
        let (enc, mask, stored) = compress_chunk(&rnd);
        let mut out = vec![0x77u8; sz];
        assert!(decompress_chunk(enc, mask, &stored, &mut out), "rnd sz={sz}");
        assert_eq!(out, rnd, "rnd mismatch sz={sz}");

        // All zero
        let zeros = vec![0u8; sz];
        let (enc, mask, stored) = compress_chunk(&zeros);
        assert_eq!(enc, ChunkEncoding::AllZero);
        assert_eq!(mask, 0);
        assert!(stored.is_empty());
        let mut out = vec![0x77u8; sz];
        assert!(decompress_chunk(enc, mask, &stored, &mut out), "zero sz={sz}");
        assert_eq!(out, zeros);
    }
}

#[test]
fn corrupt_inputs_are_rejected_cleanly_for_every_encoding() {
    let cases: [(&str, Vec<u8>, ChunkEncoding); 4] = [
        ("zstd", make_utf8_json(CHUNK_SZ), ChunkEncoding::Zstd),
        ("s2", make_utf16_text(CHUNK_SZ), ChunkEncoding::ZstdShuffle2),
        ("s4", make_v8_ptr32(CHUNK_SZ), ChunkEncoding::ZstdShuffle4),
        ("s8", make_ptr64_table(CHUNK_SZ), ChunkEncoding::ZstdShuffle8),
    ];
    for (label, raw, expected_enc) in cases {
        let (enc, mask, stored) = compress_chunk(&raw);
        assert_eq!(enc, expected_enc, "{label}");
        let mut out = vec![0u8; CHUNK_SZ];

        // Empty stored payload rejected
        assert!(!decompress_chunk(enc, mask, &[], &mut out), "{label} empty");

        // Truncated payload rejected
        assert!(
            !decompress_chunk(enc, mask, &stored[..stored.len() / 2], &mut out),
            "{label} truncated"
        );

        // Trailing garbage rejected
        let mut with_garbage = stored.clone();
        with_garbage.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44]);
        assert!(
            !decompress_chunk(enc, mask, &with_garbage, &mut out),
            "{label} trailing garbage"
        );

        // Corrupt frame header rejected
        let mut bad_hdr = stored.clone();
        bad_hdr[0] ^= 0xFF;
        bad_hdr[1] ^= 0xFF;
        assert!(!decompress_chunk(enc, mask, &bad_hdr, &mut out), "{label} bad hdr");

        // Wrong dest size (too small) rejected
        let mut small = vec![0u8; CHUNK_SZ - PAGE_SZ];
        assert!(!decompress_chunk(enc, u64::MAX >> 1, &stored, &mut small), "{label} small dest");

        // Zero mask with non-AllZero encoding rejected
        assert!(!decompress_chunk(enc, 0, &stored, &mut out), "{label} zero mask");
    }

    // AllZero with non-zero mask or non-empty stored rejected
    let mut out = vec![0u8; PAGE_SZ];
    assert!(!decompress_chunk(ChunkEncoding::AllZero, 1, &[], &mut out));
    assert!(!decompress_chunk(ChunkEncoding::AllZero, 0, &[0], &mut out));

    // Raw with wrong length or out-of-range mask rejected
    let raw_page = vec![42u8; PAGE_SZ];
    assert!(!decompress_chunk(ChunkEncoding::Raw, 1, &raw_page[..PAGE_SZ - 1], &mut out));
    assert!(!decompress_chunk(ChunkEncoding::Raw, 0b10, &raw_page, &mut out));

    // XpressHuff corrupt rejected
    let mut out_x = vec![0u8; PAGE_SZ];
    assert!(!decompress_chunk(ChunkEncoding::XpressHuff, 1, &[], &mut out_x));
    assert!(!decompress_chunk(ChunkEncoding::XpressHuff, 1, &[0xFF; 16], &mut out_x));
}

// =========================================================================
// End-to-end child process tests (all encodings, sparse & checkerboard WPM,
// external recovery, and old v1 header refusal)
// =========================================================================

const REG_UTF8: (usize, usize) = (0, 2 * MIB);
const REG_UTF16: (usize, usize) = (4 * MIB, MIB);
const REG_V8: (usize, usize) = (8 * MIB, MIB);
const REG_PTR64: (usize, usize) = (12 * MIB, MIB);
const REG_SPARSE: (usize, usize) = (16 * MIB, MIB);
const REG_CHECKER: (usize, usize) = (20 * MIB, MIB);
const REG_ZERO: (usize, usize) = (24 * MIB, MIB);
const REG_NOISE: (usize, usize) = (28 * MIB, MIB);

fn all_regions() -> [(usize, usize); 8] {
    [
        REG_UTF8,
        REG_UTF16,
        REG_V8,
        REG_PTR64,
        REG_SPARSE,
        REG_CHECKER,
        REG_ZERO,
        REG_NOISE,
    ]
}

unsafe fn cage_checksum(cage: *const u8) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for (off, len) in all_regions() {
        let s = std::slice::from_raw_parts(cage.add(off), len);
        let r = fnv(s);
        for b in r.to_le_bytes() {
            h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    h
}

fn run_mixed_target_role() {
    unsafe {
        let mut cage = std::ptr::null_mut::<u8>();
        for slot in 0..4096usize {
            let want = 0x0000_0120_0000_0000usize + slot * FOUR_GIB;
            let p = VirtualAlloc(want as *const c_void, ONE_GIB, MEM_RESERVE, PAGE_NOACCESS);
            if p as usize == want {
                cage = p as *mut u8;
                break;
            }
        }
        assert!(!cage.is_null(), "reserve 4GiB-aligned cage");
        for (off, len) in all_regions() {
            let p = VirtualAlloc(cage.add(off) as *const c_void, len, MEM_COMMIT, PAGE_READWRITE);
            assert!(!p.is_null());
        }
        let slice = |r: (usize, usize)| std::slice::from_raw_parts_mut(cage.add(r.0), r.1);

        slice(REG_UTF8).copy_from_slice(&make_utf8_json(REG_UTF8.1));
        slice(REG_UTF16).copy_from_slice(&make_utf16_text(REG_UTF16.1));
        slice(REG_V8).copy_from_slice(&make_v8_ptr32(REG_V8.1));
        slice(REG_PTR64).copy_from_slice(&make_ptr64_table(REG_PTR64.1));

        // Sparse: 4 small contiguous runs per 256KiB chunk (<= MAX_DIRECT_WPM_RUNS -> direct WPM skips zero pages)
        {
            let dst = slice(REG_SPARSE);
            let src = make_ptr64_table(REG_SPARSE.1);
            for (p, page) in dst.chunks_exact_mut(PAGE_SZ).enumerate() {
                if matches!(p % 64, 0 | 1 | 20 | 40 | 41 | 63) {
                    page.copy_from_slice(&src[p * PAGE_SZ..(p + 1) * PAGE_SZ]);
                } else {
                    std::ptr::write_volatile(page.as_mut_ptr(), 0);
                }
            }
        }

        // Checkerboard: alternating zero / non-zero pages (32 runs per 256KiB chunk -> scatter fallback path)
        {
            let dst = slice(REG_CHECKER);
            let src = make_utf8_json(REG_CHECKER.1);
            for (p, page) in dst.chunks_exact_mut(PAGE_SZ).enumerate() {
                if p % 2 == 1 {
                    page.copy_from_slice(&src[p * PAGE_SZ..(p + 1) * PAGE_SZ]);
                } else {
                    std::ptr::write_volatile(page.as_mut_ptr(), 0);
                }
            }
        }

        // All-zero pages touched resident
        for page in slice(REG_ZERO).chunks_exact_mut(PAGE_SZ) {
            std::ptr::write_volatile(page.as_mut_ptr(), 0);
        }

        // Random incompressible
        slice(REG_NOISE).copy_from_slice(&make_random(REG_NOISE.1, 0x9E37_79B9_7F4A_7C15));

        println!("{MARK}READY {} {}", cage as usize, cage_checksum(cage));
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            if line.trim() == "VERIFY" {
                println!("{MARK}SUM {}", cage_checksum(cage));
            } else {
                break;
            }
        }
    }
}

#[repr(C)]
struct FakeOldHeader {
    magic: u64,
    version: u32,
    target_pid: u32,
    nonce: [u64; 2],
    total_len: u64,
    run_count: u32,
    chunk_count: u32,
    blob_offset: u64,
    blob_len: u64,
}

fn run_old_header_role(version: u32) {
    unsafe {
        let p = VirtualAlloc(std::ptr::null(), PAGE_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
            as *mut u8;
        assert!(!p.is_null());
        let nonce = [0x1111_2222_3333_4445u64 ^ version as u64, 0x5555_6666_7777_8889u64];
        let hdr = FakeOldHeader {
            magic: 0x4F59_5243_4554_4746,
            version,
            target_pid: std::process::id(),
            nonce,
            total_len: std::mem::size_of::<FakeOldHeader>() as u64,
            run_count: 0,
            chunk_count: 0,
            blob_offset: std::mem::size_of::<FakeOldHeader>() as u64,
            blob_len: 0,
        };
        std::ptr::write_unaligned(p as *mut FakeOldHeader, hdr);
        println!("{MARK}READY {} {} {}", p as usize, nonce[0], nonce[1]);
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            if line.trim() == "CHECK" {
                let got = std::ptr::read_unaligned(p as *const FakeOldHeader);
                println!("{MARK}ALIVE {}", got.version);
            } else {
                break;
            }
        }
    }
}

const SMALL_RUN_COUNT: usize = 24;
const SMALL_RUN_LEN: usize = 128 * 1024;
const SMALL_RUN_STRIDE: usize = 256 * 1024;
const SMALL_NOISE_IDXS: [usize; 2] = [5, 17];

fn run_small_runs_role() {
    unsafe {
        let mut cage = std::ptr::null_mut::<u8>();
        for slot in 0..4096usize {
            let want = 0x0000_0140_0000_0000usize + slot * FOUR_GIB;
            let p = VirtualAlloc(want as *const c_void, ONE_GIB, MEM_RESERVE, PAGE_NOACCESS);
            if p as usize == want {
                cage = p as *mut u8;
                break;
            }
        }
        assert!(!cage.is_null(), "reserve 4GiB-aligned cage");
        for i in 0..SMALL_RUN_COUNT {
            let off = i * SMALL_RUN_STRIDE;
            let p = VirtualAlloc(
                cage.add(off) as *const c_void,
                SMALL_RUN_LEN,
                MEM_COMMIT,
                PAGE_READWRITE,
            );
            assert!(!p.is_null());
            let dst = std::slice::from_raw_parts_mut(cage.add(off), SMALL_RUN_LEN);
            if SMALL_NOISE_IDXS.contains(&i) {
                dst.copy_from_slice(&make_random(SMALL_RUN_LEN, 0xBEEF_0001 ^ i as u64));
            } else if i == 11 {
                for page in dst.chunks_exact_mut(PAGE_SZ) {
                    std::ptr::write_volatile(page.as_mut_ptr(), 0);
                }
            } else {
                match i % 4 {
                    0 => dst.copy_from_slice(&make_utf8_json(SMALL_RUN_LEN)),
                    1 => dst.copy_from_slice(&make_utf16_text(SMALL_RUN_LEN)),
                    2 => dst.copy_from_slice(&make_v8_ptr32(SMALL_RUN_LEN)),
                    _ => {
                        let src = make_ptr64_table(SMALL_RUN_LEN);
                        for (p, page) in dst.chunks_exact_mut(PAGE_SZ).enumerate() {
                            if p % 3 == 0 {
                                page.copy_from_slice(&src[p * PAGE_SZ..(p + 1) * PAGE_SZ]);
                            } else {
                                std::ptr::write_volatile(page.as_mut_ptr(), 0);
                            }
                        }
                    }
                }
                dst[..8].copy_from_slice(&(0xCAFE_0000_0000_0000u64 | i as u64).to_le_bytes());
            }
        }
        let sum_all = || -> u64 {
            let mut h = 0xcbf2_9ce4_8422_2325u64;
            for i in 0..SMALL_RUN_COUNT {
                let s = std::slice::from_raw_parts(cage.add(i * SMALL_RUN_STRIDE), SMALL_RUN_LEN);
                for b in fnv(s).to_le_bytes() {
                    h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
                }
            }
            h
        };
        println!("{MARK}READY {} {}", cage as usize, sum_all());
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            if line.trim() == "VERIFY" {
                println!("{MARK}SUM {}", sum_all());
            } else {
                break;
            }
        }
    }
}

fn make_effort_corpus(len: usize) -> Vec<u8> {
    // Semi-structured corpus with moderate local entropy + long-range reuse across
    // hundreds of KiB so Tight (zstd L6) beats Fast (zstd L2).
    let mut out = Vec::with_capacity(len);
    let mut rng = 0xD1B5_4A32_D192_ED03u64;
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let words = [
        "function", "prototype", "document", "element", "window", "render", "channel",
        "message", "payload", "session", "account", "browser", "storage", "handler",
        "context", "Promise", "request", "headers", "network", "metrics", "profile",
        "layout", "viewport", "canvas", "texture", "buffer", "shader", "worker",
        "script", "module", "import", "export", "return", "object", "string", "number",
    ];
    let mut phrases: Vec<String> = Vec::with_capacity(512);
    for p in 0..512 {
        let a = words[(next() as usize) % words.len()];
        let b = words[(next() as usize) % words.len()];
        let c = words[(next() as usize) % words.len()];
        let tag = next() & 0xFFFF;
        phrases.push(format!("{a}.{b}[{p}]({c}_{tag:04x})"));
    }
    while out.len() < len {
        let i0 = (next() as usize) % phrases.len();
        let i1 = (next() as usize) % phrases.len();
        let v = next() & 0x0FFF_FFFF;
        let line = format!(
            "{{\"k\":\"{}\",\"r\":\"{}\",\"v\":{},\"f\":{}}}\n",
            phrases[i0],
            phrases[i1],
            v,
            v & 0xFF
        );
        out.extend_from_slice(line.as_bytes());
    }
    out.truncate(len);
    out
}

const EFFORT_LEN: usize = 6 * MIB;

fn run_effort_role() {
    unsafe {
        let mut cage = std::ptr::null_mut::<u8>();
        for slot in 0..4096usize {
            let want = 0x0000_0160_0000_0000usize + slot * FOUR_GIB;
            let p = VirtualAlloc(want as *const c_void, ONE_GIB, MEM_RESERVE, PAGE_NOACCESS);
            if p as usize == want {
                cage = p as *mut u8;
                break;
            }
        }
        assert!(!cage.is_null(), "reserve 4GiB-aligned cage");
        let p = VirtualAlloc(cage as *const c_void, EFFORT_LEN, MEM_COMMIT, PAGE_READWRITE);
        assert!(!p.is_null());
        let data = make_effort_corpus(EFFORT_LEN);
        std::slice::from_raw_parts_mut(cage, EFFORT_LEN).copy_from_slice(&data);
        let orig = fnv(&data);
        println!("{MARK}READY {} {}", cage as usize, orig);
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            if line.trim() == "VERIFY" {
                let got = fnv(std::slice::from_raw_parts(cage, EFFORT_LEN));
                println!("{MARK}SUM {got}");
            } else {
                break;
            }
        }
    }
}

#[test]
fn child_comp_role_entry() {
    match std::env::var(ROLE_ENV).as_deref() {
        Ok("mixed") => run_mixed_target_role(),
        Ok("v1hdr") => run_old_header_role(1),
        Ok("v2hdr") => run_old_header_role(2),
        Ok("small_runs") => run_small_runs_role(),
        Ok("effort") => run_effort_role(),
        _ => {}
    }
}

struct ChildProc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl ChildProc {
    fn spawn(role: &str) -> Self {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["child_comp_role_entry", "--exact", "--nocapture", "--test-threads=1"])
            .env(ROLE_ENV, role)
            .creation_flags(0x0800_0000)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().expect("spawn child");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdin, stdout }
    }

    fn read_marked(&mut self) -> Vec<String> {
        loop {
            let mut line = String::new();
            let n = self.stdout.read_line(&mut line).unwrap();
            assert!(n > 0, "child exited early");
            if let Some(at) = line.find(MARK) {
                return line[at + MARK.len()..]
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
            }
        }
    }
}

impl Drop for ChildProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type NtSuspendResumeFn = unsafe extern "system" fn(HANDLE) -> i32;

fn nt_suspend_resume(pid: u32, suspend: bool) {
    unsafe {
        let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let sym: &[u8] = if suspend {
            b"NtSuspendProcess\0"
        } else {
            b"NtResumeProcess\0"
        };
        let f: NtSuspendResumeFn = std::mem::transmute(
            GetProcAddress(GetModuleHandleW(ntdll.as_ptr()), sym.as_ptr()).unwrap(),
        );
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        assert!(!h.is_null());
        assert_eq!(f(h), 0);
        CloseHandle(h);
    }
}

fn is_committed(pid: u32, addr: usize) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
        assert!(!h.is_null());
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let len = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        let got = VirtualQueryEx(h, addr as *const c_void, &mut mbi, len);
        CloseHandle(h);
        got == len && mbi.State == MEM_COMMIT
    }
}

#[test]
fn end_to_end_v2_all_archetypes_live_and_external_recovery_bit_exact() {
    for external_recover in [false, true] {
        let mut child = ChildProc::spawn("mixed");
        let words = child.read_marked();
        assert_eq!(words[0], "READY");
        let cage: usize = words[1].parse().unwrap();
        let orig_sum: u64 = words[2].parse().unwrap();
        let pid = child.child.id();

        nt_suspend_resume(pid, true);
        let mut store = CryoStore::default();
        let mut armed: Option<CryoLedgerInfo> = None;
        let decommitted =
            store.compress_suspended_pid(pid, CryoScope::GcCagesOnly, CryoEffort::Fast, &mut |info| {
                armed = Some(info);
            });
        // Every compressible region (8 MiB total) should be decommitted; 1 MiB random stays committed.
        assert_eq!(decommitted, 8 * MIB as u64, "decommitted={decommitted}");
        let (dec_b, stored_b) = store.stats(pid).unwrap();
        assert_eq!(dec_b, 8 * MIB as u64);
        assert!(stored_b < (2 * MIB) as u64, "expected tight v2 store, got {stored_b}");

        for (off, _) in [REG_UTF8, REG_UTF16, REG_V8, REG_PTR64, REG_SPARSE, REG_CHECKER, REG_ZERO] {
            assert!(!is_committed(pid, cage + off), "expected decommitted at +{off:#x}");
        }
        assert!(is_committed(pid, cage + REG_NOISE.0), "incompressible run must stay committed");

        if external_recover {
            let info = armed.unwrap();
            assert!(recover_from_target(pid, &info));
        } else {
            assert!(store.restore_pid(pid));
        }
        for (off, _) in all_regions() {
            assert!(is_committed(pid, cage + off), "expected committed after restore at +{off:#x}");
        }

        nt_suspend_resume(pid, false);
        writeln!(child.stdin, "VERIFY").unwrap();
        child.stdin.flush().unwrap();
        let reply = child.read_marked();
        assert_eq!(reply[0], "SUM");
        let got_sum: u64 = reply[1].parse().unwrap();
        assert_eq!(got_sum, orig_sum, "external_recover={external_recover}: checksum mismatch");

        if external_recover {
            // Drop store without touching already-recovered live child
            drop(store);
        }
    }
}

#[test]
fn recover_from_target_refuses_old_v1_and_v2_headers_cleanly() {
    for (role, expected_ver) in [("v1hdr", "1"), ("v2hdr", "2")] {
        let mut child = ChildProc::spawn(role);
        let words = child.read_marked();
        assert_eq!(words[0], "READY");
        let view_base: u64 = words[1].parse().unwrap();
        let n0: u64 = words[2].parse().unwrap();
        let n1: u64 = words[3].parse().unwrap();
        let pid = child.child.id();

        let info = CryoLedgerInfo {
            view_base,
            nonce: [n0, n1],
        };
        // read_remote_header rejects old format versions cleanly without unmapping the foreign page.
        assert!(recover_from_target(pid, &info));

        writeln!(child.stdin, "CHECK").unwrap();
        child.stdin.flush().unwrap();
        let reply = child.read_marked();
        assert_eq!(reply[0], "ALIVE");
        assert_eq!(reply[1], expected_ver);
    }
}

#[test]
fn end_to_end_v3_small_runs_superframe_and_incompressible_isolation() {
    for external_recover in [false, true] {
        let mut child = ChildProc::spawn("small_runs");
        let words = child.read_marked();
        assert_eq!(words[0], "READY");
        let cage: usize = words[1].parse().unwrap();
        let orig_sum: u64 = words[2].parse().unwrap();
        let pid = child.child.id();

        nt_suspend_resume(pid, true);
        let mut store = CryoStore::default();
        let mut armed: Option<CryoLedgerInfo> = None;
        let decommitted =
            store.compress_suspended_pid(pid, CryoScope::GcCagesOnly, CryoEffort::Fast, &mut |info| {
                armed = Some(info);
            });
        let expected_decomm = ((SMALL_RUN_COUNT - SMALL_NOISE_IDXS.len()) * SMALL_RUN_LEN) as u64;
        assert_eq!(decommitted, expected_decomm, "decommitted={decommitted}");
        for i in 0..SMALL_RUN_COUNT {
            let va = cage + i * SMALL_RUN_STRIDE;
            if SMALL_NOISE_IDXS.contains(&i) {
                assert!(is_committed(pid, va), "random small run {i} must stay committed");
            } else {
                assert!(!is_committed(pid, va), "compressible small run {i} must be decommitted");
            }
        }

        if external_recover {
            assert!(recover_from_target(pid, &armed.unwrap()));
        } else {
            assert!(store.restore_pid(pid));
        }
        for i in 0..SMALL_RUN_COUNT {
            assert!(is_committed(pid, cage + i * SMALL_RUN_STRIDE));
        }

        nt_suspend_resume(pid, false);
        writeln!(child.stdin, "VERIFY").unwrap();
        child.stdin.flush().unwrap();
        let reply = child.read_marked();
        assert_eq!(reply[0], "SUM");
        assert_eq!(reply[1].parse::<u64>().unwrap(), orig_sum);
        if external_recover {
            drop(store);
        }
    }
}

#[test]
fn end_to_end_v3_fast_and_tight_efforts_restore_bit_exact_and_tight_is_smaller() {
    let mut stored_by_effort = [0u64; 2];
    for (idx, effort) in [CryoEffort::Fast, CryoEffort::Tight].into_iter().enumerate() {
        for external_recover in [false, true] {
            let mut child = ChildProc::spawn("effort");
            let words = child.read_marked();
            assert_eq!(words[0], "READY");
            let cage: usize = words[1].parse().unwrap();
            let orig_sum: u64 = words[2].parse().unwrap();
            let pid = child.child.id();

            nt_suspend_resume(pid, true);
            let mut store = CryoStore::default();
            let mut armed: Option<CryoLedgerInfo> = None;
            let decommitted =
                store.compress_suspended_pid(pid, CryoScope::GcCagesOnly, effort, &mut |info| {
                    armed = Some(info);
                });
            assert_eq!(decommitted, EFFORT_LEN as u64);
            let (_, stored) = store.stats(pid).unwrap();
            stored_by_effort[idx] = stored;
            assert!(!is_committed(pid, cage));

            if external_recover {
                assert!(recover_from_target(pid, &armed.unwrap()));
            } else {
                assert!(store.restore_pid(pid));
            }
            assert!(is_committed(pid, cage));

            nt_suspend_resume(pid, false);
            writeln!(child.stdin, "VERIFY").unwrap();
            child.stdin.flush().unwrap();
            let reply = child.read_marked();
            assert_eq!(reply[0], "SUM");
            assert_eq!(reply[1].parse::<u64>().unwrap(), orig_sum);
            if external_recover {
                drop(store);
            }
        }
    }
    assert!(
        stored_by_effort[1] < stored_by_effort[0],
        "Tight ({}) should store less than Fast ({})",
        stored_by_effort[1],
        stored_by_effort[0]
    );
}
