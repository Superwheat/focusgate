//! The recovery ledger lists every app FocusGate has frozen, so that a crash can be cleaned up.
//! These tests pin down who is allowed to act on it. On 2026-12-09 a test program's watchdog
//! "recovered" the installed FocusGate's ledger and un-froze the user's real apps behind its
//! back; FocusGate then compressed memory of a browser tab that was running, and the tab crashed.

use focusgate_core::control::{may_touch_ledger, recovery_ledger_path_for, LedgerActor};
use std::path::Path;

const OWNER: u32 = 4000;
const OTHER: u32 = 5000;

#[test]
fn watchdog_only_recovers_the_ledger_of_the_focusgate_it_was_watching() {
    // Its own FocusGate died: this is exactly the watchdog's job.
    assert!(may_touch_ledger(OWNER, false, LedgerActor::WatchdogOf(OWNER)));
    // Some other FocusGate's ledger, whether that one is alive or not: hands off.
    assert!(!may_touch_ledger(OWNER, true, LedgerActor::WatchdogOf(OTHER)));
    assert!(!may_touch_ledger(OWNER, false, LedgerActor::WatchdogOf(OTHER)));
}

#[test]
fn second_instance_cannot_overwrite_or_recover_a_running_instances_ledger() {
    assert!(!may_touch_ledger(OWNER, true, LedgerActor::Writer(OTHER)));
    assert!(!may_touch_ledger(OWNER, true, LedgerActor::Startup(OTHER)));
    // The owner itself always can.
    assert!(may_touch_ledger(OWNER, true, LedgerActor::Writer(OWNER)));
    assert!(may_touch_ledger(OWNER, true, LedgerActor::Startup(OWNER)));
}

#[test]
fn leftover_ledger_of_a_dead_instance_is_cleaned_up_by_the_next_start() {
    assert!(may_touch_ledger(OWNER, false, LedgerActor::Startup(OTHER)));
    assert!(may_touch_ledger(OWNER, false, LedgerActor::Writer(OTHER)));
    // Ledgers from before ownership was recorded count as abandoned.
    assert!(may_touch_ledger(0, false, LedgerActor::Startup(OTHER)));
    assert!(may_touch_ledger(0, false, LedgerActor::WatchdogOf(OTHER)));
}

#[test]
fn explicit_thaw_all_is_never_refused() {
    assert!(may_touch_ledger(OWNER, true, LedgerActor::Forced));
    assert!(may_touch_ledger(OWNER, false, LedgerActor::Forced));
}

#[test]
fn test_programs_never_share_the_installed_ledger() {
    let real_profile = Path::new(r"C:\Users\someone\AppData\Local");
    let test_exe = Path::new(r"C:\proj\target\debug\deps\live_cryo_tests-1f78d3d82e8961bd.exe");
    let installed_exe = Path::new(r"C:\Program Files\FocusGate\focusgate-ui.exe");

    let installed = recovery_ledger_path_for(real_profile, Some(installed_exe));
    assert_eq!(installed, real_profile.join("focusgate").join("recovery.json"));

    let from_test = recovery_ledger_path_for(real_profile, Some(test_exe));
    assert_ne!(from_test, installed);
    assert!(from_test.ends_with(Path::new("live_cryo_tests-1f78d3d82e8961bd").join("recovery.json")));

    // Upper-case folder names and a trailing separator still count as the real profile folder.
    let shouting = Path::new(r"C:\USERS\SOMEONE\APPDATA\LOCAL\");
    assert_ne!(
        recovery_ledger_path_for(shouting, Some(test_exe)),
        shouting.join("focusgate").join("recovery.json")
    );
}

#[test]
fn test_that_chose_its_own_folder_keeps_it() {
    // Tests that isolate themselves point LOCALAPPDATA at a temp folder and read the ledger there.
    let chosen = Path::new(r"C:\Users\someone\AppData\Local\Temp\focusgate-cryo-test-123");
    let test_exe = Path::new(r"C:\proj\target\debug\deps\cryo_recovery-0123456789abcdef.exe");
    assert_eq!(
        recovery_ledger_path_for(chosen, Some(test_exe)),
        chosen.join("focusgate").join("recovery.json")
    );
}
