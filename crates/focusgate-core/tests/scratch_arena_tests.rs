//! The holding area for compressed chunks lives outside the process heap so that FocusGate's own
//! memory does not creep up as apps freeze and thaw (measured: 127 MB of free-but-kept heap).

use focusgate_core::cryo::ScratchArena;

#[test]
fn chunks_come_back_exactly_as_stored() {
    let mut arena = ScratchArena::new(64 * 1024 * 1024).expect("reserve");
    let a: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let b: Vec<u8> = (0..5_000_000u32).map(|i| (i * 7 % 253) as u8).collect();
    let at_a = arena.push(&a).unwrap();
    let at_b = arena.push(&b).unwrap();
    let at_empty = arena.push(&[]).unwrap();
    assert_eq!(arena.slice(at_a, a.len()), &a[..]);
    assert_eq!(arena.slice(at_b, b.len()), &b[..]);
    assert_eq!(arena.slice(at_empty, 0), &[] as &[u8]);
    assert_eq!(arena.used(), a.len() + b.len());
}

#[test]
fn a_rejected_run_gives_its_space_back() {
    let mut arena = ScratchArena::new(16 * 1024 * 1024).expect("reserve");
    let keep = vec![7u8; 100_000];
    let at_keep = arena.push(&keep).unwrap();
    let mark = arena.used();
    arena.push(&vec![9u8; 2_000_000]).unwrap();
    arena.rewind(mark);
    assert_eq!(arena.used(), mark);
    let next = vec![3u8; 50_000];
    let at_next = arena.push(&next).unwrap();
    assert_eq!(at_next, mark);
    assert_eq!(arena.slice(at_keep, keep.len()), &keep[..]);
    assert_eq!(arena.slice(at_next, next.len()), &next[..]);
}

#[test]
fn running_out_of_room_is_reported_not_overrun() {
    let mut arena = ScratchArena::new(4 * 1024 * 1024).expect("reserve");
    assert!(arena.push(&vec![1u8; 4 * 1024 * 1024]).is_some());
    assert!(arena.push(&[1u8]).is_none());
}
