<div align="center">

# FocusGate

**Stop unfocused Windows apps and idle browser tabs from eating your RAM, CPU, and GPU.**

[![Windows 10/11](https://img.shields.io/badge/Windows-10%20%2F%2011%20(x64)-06B6D4?style=flat-square&logo=windows)](https://github.com/Superwheat/focusgate)
[![Rust](https://img.shields.io/badge/Built%20with-Rust-10B981?style=flat-square&logo=rust)](https://github.com/Superwheat/focusgate)
[![No Admin](https://img.shields.io/badge/Admin-Not%20Required-8B5CF6?style=flat-square)](https://github.com/Superwheat/focusgate)
[![License: MIT](https://img.shields.io/badge/License-MIT-94A3B8?style=flat-square)](LICENSE)

<br/>

<img src="docs/assets/focusgate-ui.png?v=2" alt="FocusGate live desktop app" width="100%" />

</div>

---

## Real Numbers

Measured live on Windows 11 — no synthetic benchmarks.

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="FocusGate real-world RAM, GPU, CPU, and Disk benchmarks" width="100%" />
</p>

## Stays Connected Without RAM Spikes

Normally, pausing live-connected apps like Discord, Slack, or Spotify drops their session and forces a full loading screen on return — while waking them up dumps hundreds of MB back into RAM.

FocusGate keeps visual/media threads asleep and clamps physical RAM under a **24 MB ceiling** during a brief **250 ms** keep-alive pulse — so apps stay connected while holding **~99% less memory**.

<p align="center">
  <img src="docs/assets/smart-heartbeat.png" alt="FocusGate 50ms RAM trace during keep-alive pulses" width="100%" />
</p>

---

## What It Never Breaks

| Workload | Behavior |
| :--- | :--- |
| **Music, YouTube & Voice Calls** | Detects live audio (Spotify, YouTube, Discord voice) and keeps playback smooth while still slimming background bloat. |
| **Downloads, Builds & Coding Agents** | Automatically leaves compilers, IDEs, AI coding tools, renders, and active disk writes (`>= 1 MB/s`) untouched. |
| **Instant Wake** | Hovering over or clicking any paused window wakes it immediately — no frozen frames, no "Not Responding" popups. |
| **System-Tray Bloat** | Reclaims hundreds of MB from idle tray utilities without slowing down global hotkeys. |
| **Crash-Safe** | Tracks every modified app on disk and restores everything cleanly on exit, `Wake All`, or restart. |

---

## Quick Start

**Option 1 — Download (No setup, no admin needed):**
1. Download the latest **`FocusGate-*-win64.zip`** from [Releases](https://github.com/Superwheat/focusgate/releases/latest).
2. Extract and run **`focusgate-ui.exe`**.

**Option 2 — Build from source** (requires [Rust](https://rustup.rs/) on Windows 10/11 x64):

```powershell
git clone https://github.com/Superwheat/focusgate.git
cd focusgate
cargo build --release --workspace
.\target\release\focusgate-ui.exe
```

Pick a preset (**Balanced**, **Aggressive**, or **Gentle**) and toggle **Start with Windows** right inside **Settings**. Everything auto-saves.

<details>
<summary><b>CLI &amp; Local Control API (Optional)</b></summary>

FocusGate also ships a standalone CLI (`focusgate.exe`) and a loopback-only HTTP+JSON API (`http://127.0.0.1:47621`) when the UI is running:

```powershell
# Live status & per-process metrics
.\target\release\focusgate.exe api status
.\target\release\focusgate.exe api processes

# Switch modes: observe | throttle | full
.\target\release\focusgate.exe api mode full

# Toggle GPU Saver or wake everything immediately
.\target\release\focusgate.exe api gfx on
.\target\release\focusgate.exe api thaw

# Emergency standalone restore (even if the UI is closed)
.\target\release\focusgate.exe thaw-all
```

</details>

---

## License

[MIT](LICENSE)
