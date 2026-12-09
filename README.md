<div align="center">

# FocusGate

**Apps you are not looking at stop using your RAM, CPU and GPU.**

<br/>

<img src="docs/assets/focusgate-ui.png?v=4" alt="The FocusGate window" width="100%" />

</div>

---

## What it does

- **Slows background apps down** a second after you leave them.
- **Pauses idle apps and browser tabs** a few seconds later. They wake the moment you hover or click.
- **Frees memory for real.** Nothing is pushed to the pagefile. What a paused app still needs is kept compressed in RAM.
- **GPU Saver** stops hidden apps from drawing and frees their video memory.
- **Shows what it saved**: RAM, CPU and GPU, for everything in the background and for each app.

## Real numbers

One Windows 11 PC on 9 December 2026, during normal use, with 50 background processes.

| App | At its peak | In the background | Saved |
| :--- | ---: | ---: | ---: |
| Discord | 2.46 GB | 0.68 GB | **1.78 GB** |
| Chrome (24 processes) | 2.59 GB | 1.52 GB | **1.06 GB** |
| ShareX | 810 MB | 193 MB | **617 MB** |
| Spotify | 1.50 GB | 1.07 GB | **430 MB** |
| **Everything in the background** | **13.7 GB** | **9.2 GB** | **4.5 GB (33%)** |

The compressed copies of all paused apps together took 170 MB. FocusGate itself used about 100 MB of memory and about 1% of the processor.

## What it leaves alone

| | |
| :--- | :--- |
| **Music, video and calls** | Anything playing sound keeps playing. |
| **Downloads, builds and renders** | Apps that are busy are not paused. |
| **Chat and music apps** | They stay connected while paused, so there is no loading screen when you come back. |
| **Your work** | Closing FocusGate, or pressing **Wake all**, puts every app back the way it was. So does a crash. |

## Get it

1. Download the latest **`FocusGate-*-win64.zip`** from [Releases](https://github.com/Superwheat/focusgate/releases/latest).
2. Extract the folder and run **`focusgate-ui.exe`**.

Pick **Monitor**, **Light** or **Full** in the top bar. Everything else is in the settings, and saves itself.
