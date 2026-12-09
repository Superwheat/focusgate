use std::collections::HashMap;
use windows::core::Interface;
use windows::Win32::Media::Audio::Endpoints::IAudioMeterInformation;
use windows::Win32::Media::Audio::{
    eCapture, eRender, AudioSessionStateActive, IAudioSessionControl2, IAudioSessionManager2,
    IMMDevice, IMMDeviceEnumerator, ISimpleAudioVolume, MMDeviceEnumerator, DEVICE_STATE_ACTIVE,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CLSCTX_ALL, COINIT_MULTITHREADED,
};

#[derive(Debug, Clone, Copy, Default)]
pub struct AudioActivity {
    /// Peak render (speaker/headphone) level 0.0..=1.0.
    pub render_peak: f32,
    /// True if process has an active render session emitting audio above peak threshold (or within holdoff).
    pub is_rendering_audio: bool,
    /// True if process currently has an open, unmuted, running WASAPI render stream
    /// (`AudioSessionStateActive`), even if a virtual mixer/APO (e.g. SteelSeries Sonar) reports peak == 0.
    pub has_active_unmuted_stream: bool,
    /// True if process has an active microphone/capture session (e.g. Discord voice call, OBS, Zoom).
    pub is_capturing_audio: bool,
}

impl AudioActivity {
    pub fn is_active(&self) -> bool {
        self.is_rendering_audio || self.is_capturing_audio
    }

    /// For browsers/media/voice apps (Chrome, Discord, Spotify, etc.), an unmuted
    /// `AudioSessionStateActive` stream reliably indicates active playback even behind virtual
    /// mixers (SteelSeries Sonar / VoiceMeeter) that zero out `GetPeakValue()`.
    pub fn is_active_for_media_app(&self) -> bool {
        self.is_active() || self.has_active_unmuted_stream
    }
}

#[derive(Debug, Clone, Default)]
pub struct AudioSnapshot {
    pub by_pid: HashMap<u32, AudioActivity>,
}

/// Polls Windows WASAPI audio render & capture sessions with real-time peak metering
/// and silence holdoff so momentary pauses in music or speech never trigger a freeze.
pub struct AudioMonitor {
    com_initialized: bool,
    // pid -> (last_active_ms, peak, unmuted_stream, capturing)
    last_active_ms: HashMap<u32, (u64, f32, bool, bool)>,
    /// Active playback and recording devices as `(device, is_capture)`. Listing them is almost
    /// half the cost of a poll and the list only changes when a device is plugged in or removed,
    /// so it is refreshed every `ENDPOINT_RESCAN_MS`. Sessions are still read fresh every poll.
    endpoints: Vec<(IMMDevice, bool)>,
    endpoints_listed_ms: Option<u64>,
}

/// How long the list of audio devices is reused before it is read again.
const ENDPOINT_RESCAN_MS: u64 = 2_000;

impl AudioMonitor {
    pub fn new() -> Self {
        let com_initialized =
            unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).is_ok() };
        Self {
            com_initialized,
            last_active_ms: HashMap::new(),
            endpoints: Vec::new(),
            endpoints_listed_ms: None,
        }
    }

    pub fn poll(&mut self, now_ms: u64, peak_threshold: f32, holdoff_ms: u64) -> AudioSnapshot {
        let mut snap = AudioSnapshot::default();
        if !self.com_initialized {
            // COM may already have been initialized on this thread in another apartment; still try.
        }

        // (peak, has_active_unmuted_render_stream, capturing)
        let mut live_sessions: HashMap<u32, (f32, bool, bool)> = HashMap::new();

        let relist = self
            .endpoints_listed_ms
            .map_or(true, |t| now_ms.saturating_sub(t) >= ENDPOINT_RESCAN_MS || now_ms < t);
        unsafe {
            if relist {
                if let Ok(enumerator) = CoCreateInstance::<_, IMMDeviceEnumerator>(
                    &MMDeviceEnumerator,
                    None,
                    CLSCTX_ALL,
                ) {
                    self.endpoints.clear();
                    // All active render (playback) endpoints, then all capture (microphone) ones.
                    list_endpoints(&enumerator, eRender, false, &mut self.endpoints);
                    list_endpoints(&enumerator, eCapture, true, &mut self.endpoints);
                    self.endpoints_listed_ms = Some(now_ms);
                }
            }
            for (device, is_capture) in &self.endpoints {
                scan_device(device, &mut live_sessions, *is_capture);
            }
        }

        for (pid, (peak, unmuted_render_stream, capturing)) in live_sessions {
            let rendering_now = unmuted_render_stream && peak >= peak_threshold;
            if rendering_now || unmuted_render_stream || capturing {
                self.last_active_ms
                    .insert(pid, (now_ms, peak, unmuted_render_stream, capturing));
            }
            let entry = snap.by_pid.entry(pid).or_default();
            entry.render_peak = entry.render_peak.max(peak);
            entry.is_rendering_audio |= rendering_now;
            entry.has_active_unmuted_stream |= unmuted_render_stream;
            entry.is_capturing_audio |= capturing;
        }

        // Apply silence holdoff so brief pauses between sentences/tracks don't flap.
        self.last_active_ms
            .retain(|&pid, &mut (last_ms, last_peak, was_stream, was_capturing)| {
                if now_ms.saturating_sub(last_ms) <= holdoff_ms {
                    let entry = snap.by_pid.entry(pid).or_default();
                    if !entry.is_rendering_audio && last_peak >= peak_threshold {
                        entry.is_rendering_audio = true;
                    }
                    if was_stream {
                        entry.has_active_unmuted_stream = true;
                    }
                    if was_capturing {
                        entry.is_capturing_audio = true;
                    }
                    true
                } else {
                    false
                }
            });

        snap
    }
}

impl Default for AudioMonitor {
    fn default() -> Self {
        Self::new()
    }
}

unsafe fn list_endpoints(
    enumerator: &IMMDeviceEnumerator,
    flow: windows::Win32::Media::Audio::EDataFlow,
    is_capture: bool,
    out: &mut Vec<(IMMDevice, bool)>,
) {
    let Ok(collection) = enumerator.EnumAudioEndpoints(flow, DEVICE_STATE_ACTIVE) else {
        return;
    };
    let Ok(count) = collection.GetCount() else {
        return;
    };
    for idx in 0..count {
        if let Ok(device) = collection.Item(idx) {
            out.push((device, is_capture));
        }
    }
}

/// Reads the sessions of one device. The session manager is activated fresh every time so a
/// session that just started is always in the list; a device that has gone away simply fails
/// to activate and is skipped until the next relist drops it.
unsafe fn scan_device(
    device: &IMMDevice,
    out: &mut HashMap<u32, (f32, bool, bool)>,
    is_capture: bool,
) {
    let Ok(manager) = device.Activate::<IAudioSessionManager2>(CLSCTX_ALL, None) else {
        return;
    };
    let Ok(sessions) = manager.GetSessionEnumerator() else {
        return;
    };
    let Ok(sess_count) = sessions.GetCount() else {
        return;
    };

    for s_idx in 0..sess_count {
        let Ok(ctrl) = sessions.GetSession(s_idx) else {
            continue;
        };
        let Ok(state) = ctrl.GetState() else {
            continue;
        };
        if state != AudioSessionStateActive {
            continue;
        }
        let Ok(ctrl2) = ctrl.cast::<IAudioSessionControl2>() else {
            continue;
        };
        let Ok(pid) = ctrl2.GetProcessId() else {
            continue;
        };
        if pid == 0 {
            continue;
        }

        let muted = ctrl
            .cast::<ISimpleAudioVolume>()
            .ok()
            .and_then(|v| v.GetMute().ok())
            .map(|b| b.as_bool())
            .unwrap_or(false);

        let peak = ctrl
            .cast::<IAudioMeterInformation>()
            .ok()
            .and_then(|m| m.GetPeakValue().ok())
            .unwrap_or(0.0);

        let entry = out.entry(pid).or_insert((0.0, false, false));
        if is_capture {
            entry.2 = true;
        } else {
            if !muted {
                entry.1 = true;
            }
            if peak > entry.0 {
                entry.0 = peak;
            }
        }
    }
}
