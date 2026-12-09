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
- **Puts your game first.** While a full-screen game is in front, other apps wait behind it for the graphics card.
- **Shows what it saved**: RAM, CPU and GPU, for everything in the background and for each app.

## Real numbers

<p align="center">
  <img src="docs/assets/benchmarks.png?v=4" alt="Memory saved per app, and how fast a paused app is stored and woken" width="100%" />
</p>

FocusGate itself used about 95 MB of memory and less than 1% of the processor.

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
