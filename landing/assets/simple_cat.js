/**
 * Simple Cat (simple_cat.js)
 * 16-Bit Retro Arcade Companion, Plain-English Decoder & Cyber Background Engine
 * Created for Orbit Security (Founder: Carson Haynes @_arsoncode)
 */

(function () {
    // =========================================================================
    // 1. IN-DEPTH LAYMAN DICTIONARY & ACRONYM DECODER
    // =========================================================================
    const _CAT_DATA = (typeof window !== 'undefined' && window.OrbitSimpleCatData) || {};
    const DICTIONARY = _CAT_DATA.DICTIONARY || {};
    const DICTIONARY_CATEGORIES = _CAT_DATA.DICTIONARY_CATEGORIES || [
        { id: 'all', label: 'All Topics' },
        { id: 'email', label: 'Email & Spoofing' },
        { id: 'dns', label: 'DNS & Takeovers' },
        { id: 'web', label: 'Web & Threat Intel' },
        { id: 'agency', label: 'Agency & CI/CD' }
    ];
    const DICTIONARY_ALIASES = _CAT_DATA.DICTIONARY_ALIASES || {};

    // =========================================================================
    // 2. RETRO 8-BIT WEB AUDIO SYNTHESIZER
    // =========================================================================
    let audioCtx = null;
    let soundEnabled = true;

    // Load saved audio preference (supports both orbit_audio_enabled and legacy orbit_sound_enabled)
    try {
        const saved = localStorage.getItem("orbit_audio_enabled") ?? localStorage.getItem("orbit_sound_enabled");
        if (saved !== null) {
            soundEnabled = (saved === "true");
        }
    } catch (e) {}

    function getAudioContext() {
        if (!audioCtx) {
            const AudioContext = window.AudioContext || window.webkitAudioContext;
            if (AudioContext) {
                try {
                    audioCtx = new AudioContext();
                } catch (e) {
                    audioCtx = null;
                }
            }
        }
        if (audioCtx && audioCtx.state === 'suspended' && soundEnabled) {
            audioCtx.resume().catch(() => {});
        }
        return audioCtx;
    }

    function suspendAudio() {
        if (audioCtx && audioCtx.state === 'running') {
            audioCtx.suspend().catch(() => {});
        }
    }

    function resumeAudio() {
        if (audioCtx && audioCtx.state === 'suspended' && soundEnabled) {
            audioCtx.resume().catch(() => {});
        }
    }

    function updateSoundToggleButtons() {
        const fullLabels = soundEnabled ? `<span>🔊</span> <span class="audio-label-text">AUDIO: ON</span>` : `<span>🔇</span> <span class="audio-label-text">AUDIO: OFF</span>`;
        const miniLabels = soundEnabled ? `<span>🔊</span> <span>SFX</span>` : `<span>🔇</span> <span>SFX</span>`;
        const touchLabels = soundEnabled ? `<span>🔊 Audio: ON</span>` : `<span>🔇 Audio: OFF</span>`;

        const audioToggleBtn = document.getElementById('audio-toggle-btn');
        if (audioToggleBtn) {
            audioToggleBtn.innerHTML = fullLabels;
            audioToggleBtn.setAttribute('aria-pressed', soundEnabled ? 'true' : 'false');
            audioToggleBtn.title = soundEnabled ? "Mute 8-Bit Audio SFX (Hotkey: M)" : "Enable 8-Bit Audio SFX (Hotkey: M)";
        }

        const soundToggleBtn = document.getElementById('sound-toggle-btn');
        if (soundToggleBtn) {
            soundToggleBtn.innerHTML = `
                <span class="flex items-center gap-2">
                    <span>${soundEnabled ? '🔊' : '🔇'}</span>
                    <span>Audio SFX (${soundEnabled ? 'Mute' : 'Unmute'})</span>
                </span>
                <span class="text-[9px] font-arcade ${soundEnabled ? 'bg-slate-800 text-emerald-400' : 'bg-slate-800 text-slate-400'} px-2 py-0.5 rounded border border-slate-700">${soundEnabled ? 'ON (M)' : 'OFF (M)'}</span>
            `;
            soundToggleBtn.setAttribute('aria-pressed', soundEnabled ? 'true' : 'false');
        }

        const dockAudio = document.getElementById('dock-audio-btn');
        if (dockAudio) dockAudio.innerHTML = miniLabels;
        const touchAudio = document.getElementById('touch-audio-btn');
        if (touchAudio) touchAudio.innerHTML = touchLabels;
    }

    function toggleSound() {
        soundEnabled = !soundEnabled;
        try {
            localStorage.setItem("orbit_audio_enabled", soundEnabled.toString());
            localStorage.setItem("orbit_sound_enabled", soundEnabled.toString());
        } catch (e) {}

        updateSoundToggleButtons();
        if (soundEnabled) {
            unlockAudio();
            playBlip();
            resumeAudio();
        } else {
            suspendAudio();
        }
        return soundEnabled;
    }

    function playTone(freq, type, duration, delay = 0) {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.type = type;
            osc.frequency.setValueAtTime(freq, ctx.currentTime + delay);
            gain.gain.setValueAtTime(0.08, ctx.currentTime + delay);
            gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + delay + duration);
            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start(ctx.currentTime + delay);
            osc.stop(ctx.currentTime + delay + duration);
        } catch (e) {
            // Audio blocked or not supported
        }
    }

    function playBlip() {
        playTone(587.33, 'square', 0.08); // D5
    }

    function playChirp() {
        playTone(659.25, 'square', 0.06); // E5
        playTone(880.00, 'square', 0.09, 0.05); // A5
    }

    function playPowerUp() {
        playTone(440.00, 'triangle', 0.08, 0.00); // A4
        playTone(554.37, 'triangle', 0.08, 0.07); // C#5
        playTone(659.25, 'triangle', 0.08, 0.14); // E5
        playTone(880.00, 'triangle', 0.18, 0.21); // A5
    }

    function playMeow() {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            const now = ctx.currentTime;
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.type = 'sine';
            osc.frequency.setValueAtTime(440, now);
            osc.frequency.exponentialRampToValueAtTime(880, now + 0.12);
            osc.frequency.exponentialRampToValueAtTime(620, now + 0.32);

            gain.gain.setValueAtTime(0.001, now);
            gain.gain.linearRampToValueAtTime(0.12, now + 0.08);
            gain.gain.exponentialRampToValueAtTime(0.001, now + 0.32);

            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start(now);
            osc.stop(now + 0.33);
        } catch (e) {}
    }

    function playPurr() {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            const now = ctx.currentTime;
            const carrier = ctx.createOscillator();
            const modulator = ctx.createOscillator();
            const modGain = ctx.createGain();
            const masterGain = ctx.createGain();

            modulator.frequency.value = 24;
            modGain.gain.value = 25;

            carrier.frequency.value = 75;
            carrier.type = 'triangle';

            modulator.connect(modGain);
            modGain.connect(carrier.frequency);

            masterGain.gain.setValueAtTime(0.001, now);
            masterGain.gain.linearRampToValueAtTime(0.08, now + 0.1);
            masterGain.gain.linearRampToValueAtTime(0.08, now + 0.5);
            masterGain.gain.exponentialRampToValueAtTime(0.0001, now + 0.7);

            carrier.connect(masterGain);
            masterGain.connect(ctx.destination);

            modulator.start(now);
            carrier.start(now);
            modulator.stop(now + 0.71);
            carrier.stop(now + 0.71);
        } catch (e) {}
    }

    function playLaser() {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            const now = ctx.currentTime;
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.type = 'sawtooth';
            osc.frequency.setValueAtTime(1200, now);
            osc.frequency.exponentialRampToValueAtTime(140, now + 0.12);

            gain.gain.setValueAtTime(0.09, now);
            gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.12);

            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start(now);
            osc.stop(now + 0.13);
        } catch (e) {}
    }

    function playDeflect() {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            const now = ctx.currentTime;
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.type = 'triangle';
            osc.frequency.setValueAtTime(880, now);
            osc.frequency.exponentialRampToValueAtTime(1760, now + 0.04);
            osc.frequency.exponentialRampToValueAtTime(440, now + 0.09);

            gain.gain.setValueAtTime(0.09, now);
            gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.09);

            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start(now);
            osc.stop(now + 0.10);
        } catch (e) {}
    }

    function playAlarm() {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            const now = ctx.currentTime;
            // 2-tone critical alarm pulse
            for (let i = 0; i < 3; i++) {
                const t = now + (i * 0.09);
                const osc = ctx.createOscillator();
                const gain = ctx.createGain();
                osc.type = 'square';
                osc.frequency.setValueAtTime(i % 2 === 0 ? 880 : 440, t);
                gain.gain.setValueAtTime(0.06, t);
                gain.gain.exponentialRampToValueAtTime(0.0001, t + 0.08);
                osc.connect(gain);
                gain.connect(ctx.destination);
                osc.start(t);
                osc.stop(t + 0.085);
            }
        } catch (e) {}
    }

    function playVictory() {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            // Fanfare chords: C5 (523.25), E5 (659.25), G5 (783.99), C6 (1046.50)
            const notes = [
                { f: 523.25, d: 0.10, t: 0.00 },
                { f: 659.25, d: 0.10, t: 0.11 },
                { f: 783.99, d: 0.12, t: 0.22 },
                { f: 1046.50, d: 0.35, t: 0.35 }
            ];
            notes.forEach(n => {
                playTone(n.f, 'triangle', n.d, n.t);
            });
        } catch (e) {}
    }

    function playGameOver() {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            // Descending defeat notes: F4 (349.23), D4 (293.66), B3 (246.94), G#3 (207.65)
            const notes = [
                { f: 349.23, d: 0.14, t: 0.00 },
                { f: 293.66, d: 0.14, t: 0.15 },
                { f: 246.94, d: 0.16, t: 0.30 },
                { f: 207.65, d: 0.35, t: 0.47 }
            ];
            notes.forEach(n => {
                playTone(n.f, 'sawtooth', n.d, n.t);
            });
        } catch (e) {}
    }

    function playBoing() {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            const now = ctx.currentTime;
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.type = 'sine';
            osc.frequency.setValueAtTime(240, now);
            osc.frequency.exponentialRampToValueAtTime(560, now + 0.08);
            osc.frequency.exponentialRampToValueAtTime(320, now + 0.18);

            gain.gain.setValueAtTime(0.08, now);
            gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.18);

            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start(now);
            osc.stop(now + 0.19);
        } catch (e) {}
    }

    function playCoin() {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            playTone(987.77, 'square', 0.08, 0.00); // B5
            playTone(1318.51, 'square', 0.22, 0.08); // E6
        } catch (e) {}
    }

    let lastHoverTickTime = 0;
    function playHoverTick() {
        if (!soundEnabled) return;
        const now = performance.now();
        if (now - lastHoverTickTime < 60) return; // 60ms throttle
        lastHoverTickTime = now;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            const t = ctx.currentTime;
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.type = 'sine';
            osc.frequency.setValueAtTime(2400, t);
            gain.gain.setValueAtTime(0.015, t);
            gain.gain.exponentialRampToValueAtTime(0.0001, t + 0.012);
            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start(t);
            osc.stop(t + 0.015);
        } catch (e) {}
    }

    function playThruster() {
        if (!soundEnabled) return;
        try {
            const ctx = getAudioContext();
            if (!ctx) return;
            const now = ctx.currentTime;
            const bufferSize = Math.floor(ctx.sampleRate * 0.15);
            const buffer = ctx.createBuffer(1, bufferSize, ctx.sampleRate);
            const data = buffer.getChannelData(0);
            for (let i = 0; i < bufferSize; i++) {
                data[i] = Math.random() * 2 - 1;
            }
            const noise = ctx.createBufferSource();
            noise.buffer = buffer;
            const filter = ctx.createBiquadFilter();
            filter.type = 'bandpass';
            filter.frequency.setValueAtTime(340, now);
            filter.frequency.linearRampToValueAtTime(180, now + 0.15);
            filter.Q.value = 3.0;

            const gain = ctx.createGain();
            gain.gain.setValueAtTime(0.035, now);
            gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.15);

            noise.connect(filter);
            filter.connect(gain);
            gain.connect(ctx.destination);
            noise.start(now);
        } catch (e) {}
    }

    // =========================================================================
    // 3. PIXEL CAT & ASTRONAUT CAT SVG GENERATORS
    // =========================================================================
    function getPixelCatSVG(size = 40) {
        return `
        <svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" style="image-rendering: pixelated; filter: drop-shadow(0 0 8px rgba(16,185,129,0.5));">
            <!-- Ears -->
            <path d="M4 3H7V6H4V3ZM17 3H20V6H17V3Z" fill="#10b981"/>
            <path d="M5 4H6V5H5V4ZM18 4H19V5H18V4Z" fill="#ec4899"/>
            <!-- Head -->
            <rect x="4" y="6" width="16" height="11" fill="#0f172a"/>
            <rect x="5" y="6" width="14" height="11" fill="#1e293b"/>
            <!-- Cyber Visor / Shades -->
            <rect x="5" y="9" width="14" height="3" fill="#06b6d4"/>
            <rect x="7" y="10" width="10" height="1" fill="#67e8f9"/>
            <!-- Cute Nose & Mouth -->
            <rect x="11" y="13" width="2" height="1" fill="#f43f5e"/>
            <rect x="10" y="14" width="1" height="1" fill="#cbd5e1"/>
            <rect x="13" y="14" width="1" height="1" fill="#cbd5e1"/>
            <rect x="11" y="15" width="2" height="1" fill="#cbd5e1"/>
            <!-- Whiskers -->
            <rect x="2" y="12" width="2" height="1" fill="#94a3b8"/>
            <rect x="20" y="12" width="2" height="1" fill="#94a3b8"/>
            <rect x="1" y="14" width="3" height="1" fill="#94a3b8"/>
            <rect x="20" y="14" width="3" height="1" fill="#94a3b8"/>
            <!-- Collar / Scarf -->
            <rect x="6" y="17" width="12" height="2" fill="#10b981"/>
            <rect x="11" y="18" width="2" height="2" fill="#fbbf24"/>
        </svg>`;
    }

    function getAstroCatSVG(size = 56) {
        return `
        <svg width="${size}" height="${size}" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg" class="astro-cat-svg" style="filter: drop-shadow(0 0 12px rgba(16,185,129,0.5));">
            <!-- Jetpack Thruster Flames -->
            <g class="thruster-flames">
                <path class="flame-left" d="M19 50 Q21 62 23 50" fill="url(#flameGrad)" />
                <path class="flame-right" d="M41 50 Q43 62 45 50" fill="url(#flameGrad)" />
            </g>

            <!-- Jetpack Backpack -->
            <rect x="15" y="32" width="10" height="20" rx="3" fill="#0f172a" stroke="#10b981" stroke-width="1.5" />
            <rect x="39" y="32" width="10" height="20" rx="3" fill="#0f172a" stroke="#10b981" stroke-width="1.5" />
            <rect x="23" y="36" width="18" height="12" rx="2" fill="#1e293b" stroke="#334155" stroke-width="1" />
            <!-- Thruster Nozzles -->
            <polygon points="17,50 25,50 24,54 18,54" fill="#64748b" />
            <polygon points="39,50 47,50 46,54 40,54" fill="#64748b" />

            <!-- Space Suit Body -->
            <ellipse cx="32" cy="42" rx="13" ry="12" fill="#1e293b" stroke="#10b981" stroke-width="2" />
            <!-- Chest Mission Patch -->
            <rect x="28" y="37" width="8" height="5" rx="1" fill="#064e3b" stroke="#34d399" stroke-width="0.8" />
            <circle cx="32" cy="39.5" r="1.5" fill="#38bdf8" />
            <!-- Suit Paws -->
            <circle cx="21" cy="45" r="3.5" fill="#334155" stroke="#10b981" stroke-width="1.5" />
            <circle cx="43" cy="45" r="3.5" fill="#334155" stroke="#10b981" stroke-width="1.5" />

            <!-- Helmet Base Collar -->
            <ellipse cx="32" cy="31" rx="16" ry="5" fill="#0f172a" stroke="#10b981" stroke-width="2" />

            <!-- Helmet Ear Pods -->
            <path d="M17 18 L22 7 L27 15 Z" fill="#0f172a" stroke="#10b981" stroke-width="1.5" />
            <path d="M19 16 L22 10 L25 15 Z" fill="#ec4899" opacity="0.8" />
            <path d="M47 18 L42 7 L37 15 Z" fill="#0f172a" stroke="#10b981" stroke-width="1.5" />
            <path d="M45 16 L42 10 L39 15 Z" fill="#ec4899" opacity="0.8" />

            <!-- Glass Bubble Helmet -->
            <circle cx="32" cy="22" r="17" fill="url(#helmetGlass)" stroke="#38bdf8" stroke-width="2" />

            <!-- Cat Head Inside Helmet -->
            <ellipse cx="32" cy="23" rx="12" ry="10" fill="#090d16" />

            <!-- Cute Eyes & Mood Overlays -->
            <g class="cat-eyes cat-eyes-normal">
                <ellipse cx="27" cy="22" rx="2.5" ry="3.5" fill="#10b981" />
                <circle cx="28" cy="21" r="1" fill="#ffffff" />
                <ellipse cx="37" cy="22" rx="2.5" ry="3.5" fill="#10b981" />
                <circle cx="38" cy="21" r="1" fill="#ffffff" />
            </g>
            <g class="cat-eyes-happy" aria-hidden="true">
                <path d="M24 23 Q27 18.5 30 23" stroke="#34d399" stroke-width="2.2" stroke-linecap="round" fill="none" />
                <path d="M34 23 Q37 18.5 40 23" stroke="#34d399" stroke-width="2.2" stroke-linecap="round" fill="none" />
            </g>
            <g class="cat-eyes-radar" aria-hidden="true">
                <rect x="23" y="20" width="18" height="4" rx="2" fill="#083344" stroke="#06b6d4" stroke-width="1" />
                <rect class="cat-radar-sweep" x="24" y="21" width="6" height="2" rx="1" fill="#38bdf8" />
            </g>
            <g class="cat-eyes-alert" aria-hidden="true">
                <polygon points="24,20 30,22.5 24,24" fill="#f59e0b" />
                <polygon points="40,20 34,22.5 40,24" fill="#f59e0b" />
            </g>

            <!-- Nose and Mouth -->
            <polygon points="31,25 33,25 32,26.5" fill="#f43f5e" />
            <path d="M30 27 Q32 28.5 34 27" stroke="#cbd5e1" stroke-width="0.8" fill="none" />

            <!-- Whiskers -->
            <line x1="22" y1="24" x2="17" y2="23" stroke="#94a3b8" stroke-width="0.8" opacity="0.8" />
            <line x1="22" y1="26" x2="17" y2="27" stroke="#94a3b8" stroke-width="0.8" opacity="0.8" />
            <line x1="42" y1="24" x2="47" y2="23" stroke="#94a3b8" stroke-width="0.8" opacity="0.8" />
            <line x1="42" y1="26" x2="47" y2="27" stroke="#94a3b8" stroke-width="0.8" opacity="0.8" />

            <!-- Glass Specular Highlight Curve -->
            <path d="M20 13 A15 15 0 0 1 41 12" stroke="#ffffff" stroke-width="2" stroke-linecap="round" opacity="0.65" />
            <circle cx="21" cy="15" r="1" fill="#ffffff" opacity="0.8" />

            <!-- Gradients -->
            <defs>
                <radialGradient id="helmetGlass" cx="30%" cy="30%" r="70%">
                    <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.35"/>
                    <stop offset="60%" stop-color="#0f172a" stop-opacity="0.6"/>
                    <stop offset="100%" stop-color="#020617" stop-opacity="0.9"/>
                </radialGradient>
                <linearGradient id="flameGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="#38bdf8"/>
                    <stop offset="50%" stop-color="#f59e0b"/>
                    <stop offset="100%" stop-color="#ef4444" stop-opacity="0"/>
                </linearGradient>
            </defs>
        </svg>`;
    }

    function getSpaceStationSVG(width = 76, height = 56) {
        return `
        <svg width="${width}" height="${height}" viewBox="0 0 96 72" fill="none" xmlns="http://www.w3.org/2000/svg" class="space-station-svg" style="filter: drop-shadow(0 0 12px rgba(16,185,129,0.45)); image-rendering: pixelated;">
            <defs>
                <radialGradient id="stationGlass" cx="35%" cy="30%" r="70%">
                    <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.5"/>
                    <stop offset="55%" stop-color="#0f172a" stop-opacity="0.8"/>
                    <stop offset="100%" stop-color="#020617" stop-opacity="0.95"/>
                </radialGradient>
                <linearGradient id="solarWingGrad" x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stop-color="#0284c7"/>
                    <stop offset="50%" stop-color="#0369a1"/>
                    <stop offset="100%" stop-color="#075985"/>
                </linearGradient>
                <linearGradient id="stationHullGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="#1e293b"/>
                    <stop offset="100%" stop-color="#090d16"/>
                </linearGradient>
            </defs>

            <!-- Left Solar Wing Array -->
            <g class="solar-wing-left">
                <rect x="2" y="24" width="22" height="24" rx="2" fill="url(#solarWingGrad)" stroke="#38bdf8" stroke-width="1.2" />
                <line x1="2" y1="32" x2="24" y2="32" stroke="#67e8f9" stroke-width="0.8" opacity="0.7" />
                <line x1="2" y1="40" x2="24" y2="40" stroke="#67e8f9" stroke-width="0.8" opacity="0.7" />
                <line x1="9" y1="24" x2="9" y2="48" stroke="#67e8f9" stroke-width="0.8" opacity="0.7" />
                <line x1="17" y1="24" x2="17" y2="48" stroke="#67e8f9" stroke-width="0.8" opacity="0.7" />
                <line x1="2" y1="36" x2="24" y2="36" stroke="#fbbf24" stroke-width="1" />
                <rect x="24" y="33" width="6" height="6" fill="#475569" stroke="#10b981" stroke-width="1" />
                <circle cx="3" cy="24" r="1.5" fill="#ef4444" />
            </g>

            <!-- Right Solar Wing Array -->
            <g class="solar-wing-right">
                <rect x="72" y="24" width="22" height="24" rx="2" fill="url(#solarWingGrad)" stroke="#38bdf8" stroke-width="1.2" />
                <line x1="72" y1="32" x2="94" y2="32" stroke="#67e8f9" stroke-width="0.8" opacity="0.7" />
                <line x1="72" y1="40" x2="94" y2="40" stroke="#67e8f9" stroke-width="0.8" opacity="0.7" />
                <line x1="79" y1="24" x2="79" y2="48" stroke="#67e8f9" stroke-width="0.8" opacity="0.7" />
                <line x1="87" y1="24" x2="87" y2="48" stroke="#67e8f9" stroke-width="0.8" opacity="0.7" />
                <line x1="72" y1="36" x2="94" y2="36" stroke="#fbbf24" stroke-width="1" />
                <rect x="66" y="33" width="6" height="6" fill="#475569" stroke="#10b981" stroke-width="1" />
                <circle cx="93" cy="24" r="1.5" fill="#10b981" />
            </g>

            <!-- Lower Ion Stabilizer Nozzles -->
            <path d="M40 60 L42 66 L46 66 L44 60 Z" fill="#334155" stroke="#10b981" stroke-width="0.8" />
            <path d="M52 60 L50 66 L54 66 L56 60 Z" fill="#334155" stroke="#10b981" stroke-width="0.8" />
            <ellipse cx="44" cy="67" rx="2.5" ry="1.2" fill="#38bdf8" class="ion-glow-left" />
            <ellipse cx="52" cy="67" rx="2.5" ry="1.2" fill="#38bdf8" class="ion-glow-right" />

            <!-- Outer Armored Station Ring -->
            <rect x="28" y="20" width="40" height="42" rx="14" fill="url(#stationHullGrad)" stroke="#10b981" stroke-width="2" />
            <rect x="31" y="23" width="34" height="36" rx="11" fill="#090d16" stroke="#064e3b" stroke-width="1" />

            <!-- Comms Antenna Mast & Pulsing Beacon -->
            <line x1="48" y1="20" x2="48" y2="6" stroke="#94a3b8" stroke-width="2" />
            <circle cx="48" cy="6" r="3" fill="#10b981" stroke="#34d399" stroke-width="1" class="station-beacon" />
            <circle cx="48" cy="6" r="1.2" fill="#ffffff" />
            <line x1="44" y1="12" x2="52" y2="12" stroke="#64748b" stroke-width="1.5" />

            <!-- Cockpit Observation Dome Canopy (Transparent Glass) -->
            <circle cx="48" cy="38" r="15" fill="url(#stationGlass)" stroke="#38bdf8" stroke-width="1.8" />

            <!-- Astro-Cat Inside Station Cockpit! -->
            <g class="station-cat-pilot" transform="translate(36, 26)">
                <!-- Cat Ears -->
                <polygon points="4,9 8,2 11,8" fill="#10b981" />
                <polygon points="5,8 8,4 10,7" fill="#ec4899" />
                <polygon points="20,9 16,2 13,8" fill="#10b981" />
                <polygon points="19,8 16,4 14,7" fill="#ec4899" />
                <!-- Cat Head -->
                <ellipse cx="12" cy="13" rx="8" ry="7" fill="#0f172a" stroke="#1e293b" stroke-width="0.8" />
                <!-- Cyber Visor / Shades -->
                <rect x="6" y="10" width="12" height="3" rx="1" fill="#06b6d4" />
                <rect x="8" y="11" width="8" height="1" fill="#ffffff" />
                <!-- Cute Nose & Mouth -->
                <circle cx="12" cy="15" r="0.8" fill="#f43f5e" />
                <path d="M10.5 16.5 Q12 17.5 13.5 16.5" stroke="#cbd5e1" stroke-width="0.7" fill="none" />
                <!-- Pilot Flight Console -->
                <rect x="4" y="20" width="16" height="5" rx="2" fill="#1e293b" stroke="#334155" stroke-width="0.8" />
                <circle cx="8" cy="22.5" r="1" fill="#10b981" />
                <circle cx="12" cy="22.5" r="1" fill="#38bdf8" />
                <circle cx="16" cy="22.5" r="1" fill="#f59e0b" />
            </g>

            <!-- Glass Canopy Specular Reflection Highlight -->
            <path d="M38 29 A13 13 0 0 1 56 28" stroke="#ffffff" stroke-width="1.8" stroke-linecap="round" opacity="0.7" />
            <circle cx="39" cy="31" r="1" fill="#ffffff" opacity="0.85" />

            <!-- Status LED Strip at Station Bottom -->
            <rect x="37" y="55" width="22" height="4" rx="2" fill="#020617" stroke="#334155" stroke-width="0.8" />
            <circle cx="41" cy="57" r="1" fill="#10b981" class="animate-pulse" />
            <circle cx="45" cy="57" r="1" fill="#06b6d4" />
            <circle cx="49" cy="57" r="1" fill="#38bdf8" />
            <circle cx="53" cy="57" r="1" fill="#10b981" />
        </svg>`;
    }

    // =========================================================================
    // 4. MULTI-TAB IN-DEPTH DIALOGUE MODAL & INLINE LANDING DECODER
    // =========================================================================
    let currentActiveTab = 'story';
    let currentTermKey = 'dmarc';
    let lastFocusedElement = null;
    let latestScanContext = null;
    let activeModalScanContext = null;
    let inlineState = {
        termKey: 'dmarc',
        tab: 'story',
        category: 'all',
        query: ''
    };

    const _copyTimers = new WeakMap();
    let _lastCopyAnnouncement = '';

    function escapeCatHtml(str) {
        return String(str ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function resolveTermKey(rawKey) {
        if (!rawKey || typeof rawKey !== 'string') return 'dmarc';
        const norm = rawKey.toLowerCase().trim();
        if (DICTIONARY[norm]) return norm;
        const aliased = DICTIONARY_ALIASES[norm];
        if (aliased && DICTIONARY[aliased]) return aliased;
        return 'dmarc';
    }

    function formatForDomain(text, domain) {
        const cleanDomain = (domain && String(domain).trim()) || 'yourdomain.com';
        return String(text || '').replace(/\{\{domain\}\}/g, cleanDomain);
    }

    function filterDictionaryKeys(query = '', category = 'all') {
        const q = String(query || '').toLowerCase().trim();
        const cat = String(category || 'all').toLowerCase();
        const keys = Object.keys(DICTIONARY);
        return keys.filter((key) => {
            const entry = DICTIONARY[key];
            if (!entry) return false;
            if (cat !== 'all' && entry.category !== cat) return false;
            if (!q) return true;
            if (DICTIONARY_ALIASES[q] === key) return true;
            const breakdownText = Array.isArray(entry.acronymBreakdown)
                ? entry.acronymBreakdown.map(b => `${b.term} ${b.meaning}`).join(' ')
                : '';
            const kwText = Array.isArray(entry.keywords) ? entry.keywords.join(' ') : '';
            const haystack = [
                key,
                entry.shortLabel || '',
                entry.title || '',
                entry.tag || '',
                entry.acronym || '',
                kwText,
                entry.analogy || '',
                entry.walletRisk || '',
                entry.howToFix || '',
                entry.clientPitch || '',
                breakdownText
            ].join(' ').toLowerCase();
            return haystack.includes(q);
        });
    }

    function buildScanStatusNote(termKey, ctx) {
        if (!ctx || !ctx.domain) return null;
        const domain = ctx.domain;
        const grade = ctx.grade ? `Grade ${ctx.grade}` : 'Live Scan';
        const scorePart = typeof ctx.score === 'number' ? ` (${ctx.score}/100)` : '';
        const findings = Array.isArray(ctx.findings) ? ctx.findings : [];
        const findMatch = (rx) => findings.find(f => rx.test(`${f.category || ''} ${f.title || ''} ${f.desc || ''}`));

        if (termKey === 'dmarc') {
            if (ctx.dmarcStatus === 'pass') {
                return { tone: 'emerald', headline: `Live Scan for ${domain}: DMARC Enforced`, detail: `${grade}${scorePart} — Your email bouncer is active (${ctx.dmarcPolicy || ctx.dmarcResult?.raw || 'policy enforced'}).` };
            }
            if (ctx.dmarcStatus === 'warn') {
                return { tone: 'amber', headline: `Live Scan for ${domain}: DMARC Monitoring Only`, detail: `${grade}${scorePart} — DMARC exists but does not reject forged mail yet. Upgrade p=none to p=quarantine or p=reject.` };
            }
            return { tone: 'red', headline: `Live Scan for ${domain}: DMARC Missing`, detail: `${grade}${scorePart} — No enforced DMARC policy was detected. Use the pre-filled record below for ${domain}.` };
        }
        if (termKey === 'spf' || termKey === 'spf_permerror') {
            const lookups = ctx.spfTree && typeof ctx.spfTree.lookupCount === 'number' ? ctx.spfTree.lookupCount : null;
            if (lookups !== null && lookups > 10) {
                return { tone: 'red', headline: `Live Scan for ${domain}: SPF PermError (${lookups}/10 lookups)`, detail: `${grade}${scorePart} — Exceeds the RFC 7208 10-lookup ceiling. Prune retired marketing includes immediately.` };
            }
            if (ctx.spfStatus === 'pass') {
                return { tone: 'emerald', headline: `Live Scan for ${domain}: SPF Verified${lookups !== null ? ` (${lookups}/10 lookups)` : ''}`, detail: `${grade}${scorePart} — Authorized mail senders are published cleanly.` };
            }
            return { tone: 'red', headline: `Live Scan for ${domain}: SPF Attention Needed`, detail: `${grade}${scorePart} — Missing or permissive SPF increases spam placement. Copy the fix snippet for ${domain}.` };
        }
        if (termKey === 'cname' || termKey === 'subdomain' || termKey === 'drift') {
            if (ctx.cnameStatus === 'critical') {
                return { tone: 'red', headline: `Live Scan for ${domain}: Dangling CNAME Flagged`, detail: ctx.takeoverWarning || `${grade}${scorePart} — Orphaned SaaS pointer detected.` };
            }
            if (ctx.cnameStatus === 'warn') {
                return { tone: 'amber', headline: `Live Scan for ${domain}: Multi-Tenant SaaS Route`, detail: ctx.takeoverWarning || `${grade}${scorePart} — Verify every active SaaS subdomain remains claimed.` };
            }
            return { tone: 'emerald', headline: `Live Scan for ${domain}: Zero Dangling Pointers`, detail: ctx.takeoverWarning || `${grade}${scorePart} — 16 perimeter SaaS routes checked cleanly via DoH.` };
        }
        if (termKey === 'mx' || termKey === 'null_mx') {
            if (ctx.isNullMx) {
                return { tone: 'cyan', headline: `Live Scan for ${domain}: RFC 7505 Null-MX Verified`, detail: `${grade}${scorePart} — Explicitly refuses inbound mail delivery to prevent fallback abuse.` };
            }
            if (ctx.mxStatus === 'pass') {
                const count = Array.isArray(ctx.mxExchanges) ? ctx.mxExchanges.length : 1;
                return { tone: 'emerald', headline: `Live Scan for ${domain}: ${count} Active MX Gateway${count === 1 ? '' : 's'}`, detail: `${grade}${scorePart} — Inbound mail routing verified.` };
            }
            return { tone: 'amber', headline: `Live Scan for ${domain}: MX Fallback Warning`, detail: `${grade}${scorePart} — No explicit MX or Null-MX record found.` };
        }
        const matched = findMatch(new RegExp(termKey.replace('_', '|'), 'i'));
        return {
            tone: ctx.grade === 'F' ? 'red' : (ctx.grade === 'A+' || ctx.grade === 'A' ? 'emerald' : 'cyan'),
            headline: `Live Scan Context: ${domain} — ${grade}${scorePart}`,
            detail: matched && matched.desc ? matched.desc : `Copy buttons and DNS fix snippets below are automatically customized for ${domain}.`
        };
    }

    function renderScanBannerHtml(note) {
        if (!note) return '';
        const palettes = {
            emerald: 'bg-emerald-500/10 border-emerald-500/40 text-emerald-200',
            amber: 'bg-amber-500/10 border-amber-500/40 text-amber-200',
            red: 'bg-rose-500/10 border-rose-500/40 text-rose-200',
            cyan: 'bg-cyan-500/10 border-cyan-500/40 text-cyan-200'
        };
        const cls = palettes[note.tone] || palettes.cyan;
        return `
            <div class="p-2.5 rounded-xl border ${cls} text-xs font-mono leading-relaxed">
                <div class="font-bold">${escapeCatHtml(note.headline)}</div>
                <div class="text-[11px] opacity-90 mt-0.5 font-sans">${escapeCatHtml(note.detail)}</div>
            </div>
        `;
    }

    function legacyCopyText(text) {
        const previousFocus = document.activeElement;
        const field = document.createElement('textarea');
        field.value = text;
        field.setAttribute('readonly', '');
        field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0;pointer-events:none;';
        document.body.appendChild(field);
        field.select();
        let ok = false;
        try {
            ok = document.execCommand('copy');
        } catch (e) {
            ok = false;
        } finally {
            field.remove();
            if (previousFocus && typeof previousFocus.focus === 'function') {
                try { previousFocus.focus({ preventScroll: true }); } catch (e) {}
            }
        }
        return ok;
    }

    function reportCopyStatus(button, statusEl, ok, successMsg = 'Copied') {
        if (!button) return;
        const prevTimer = _copyTimers.get(button);
        if (prevTimer) clearTimeout(prevTimer);
        button.removeAttribute('data-copied');
        button.removeAttribute('data-failed');
        let message = ok ? successMsg : 'Copy failed';
        if (message === _lastCopyAnnouncement) message += '\u00A0';
        _lastCopyAnnouncement = message;
        if (statusEl) statusEl.textContent = '';
        void button.offsetWidth;
        button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
        if (statusEl) {
            requestAnimationFrame(() => { statusEl.textContent = message; });
        }
        const timer = setTimeout(() => {
            button.removeAttribute('data-copied');
            button.removeAttribute('data-failed');
            if (statusEl) statusEl.textContent = '';
        }, 2200);
        _copyTimers.set(button, timer);
    }

    async function copyTextWithFeedback(button, statusEl, text, successMsg = 'Copied') {
        if (!text) return;
        let ok = false;
        try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                await navigator.clipboard.writeText(text);
                ok = true;
            } else {
                ok = legacyCopyText(text);
            }
        } catch (e) {
            ok = legacyCopyText(text);
        }
        if (ok) playCoin();
        reportCopyStatus(button, statusEl, ok, successMsg);
    }

    function getDeepLinkUrl(termKey) {
        const key = resolveTermKey(termKey);
        try {
            const url = new URL(window.location.href);
            url.searchParams.delete('decode');
            url.hash = `decode=${encodeURIComponent(key)}`;
            return url.toString();
        } catch (e) {
            return `#decode=${encodeURIComponent(key)}`;
        }
    }

    function getClientCopyPayload(termKey, ctx) {
        const key = resolveTermKey(termKey);
        const data = DICTIONARY[key] || DICTIONARY['dmarc'];
        const domain = ctx && ctx.domain ? ctx.domain : 'yourdomain.com';
        const pitch = formatForDomain(data.clientPitch || data.analogy, domain);
        const fix = formatForDomain(data.fixTemplate || data.howToFix, domain);
        return `${data.title}\n\n${pitch}\n\nRecommended Fix:\n${fix}`;
    }

    function getChipHoverAccent(accent) {
        if (accent === 'cyan') return 'hover:text-cyan-400 hover:border-cyan-500/50';
        if (accent === 'purple') return 'hover:text-purple-400 hover:border-purple-500/50';
        if (accent === 'amber') return 'hover:text-amber-400 hover:border-amber-500/50';
        return 'hover:text-emerald-400 hover:border-emerald-500/50';
    }

    function buildSelectOptionsHtml() {
        return Object.keys(DICTIONARY).map((key) => {
            const entry = DICTIONARY[key];
            return `<option value="${escapeCatHtml(key)}">${escapeCatHtml(entry.title)}</option>`;
        }).join('');
    }

    function buildModalChipsHtml(keys = Object.keys(DICTIONARY), activeKey = currentTermKey) {
        if (!keys.length) {
            return `<span id="cat-search-empty" class="text-[11px] font-mono text-amber-300 px-2 py-2">No matching security topics found. Try "spoofing", "spam", "shopify", or "10 lookups".</span>`;
        }
        return keys.map((key) => {
            const entry = DICTIONARY[key];
            const isActive = key === activeKey;
            const hoverCls = getChipHoverAccent(entry.accent);
            const cls = isActive
                ? 'chip-item min-h-[48px] px-3.5 py-2 rounded-md bg-emerald-500 border border-emerald-400 text-slate-950 font-bold cursor-pointer flex-shrink-0 flex items-center justify-center gap-1'
                : `chip-item min-h-[48px] px-3.5 py-2 rounded-md bg-slate-950 border border-slate-800 text-slate-300 ${hoverCls} cursor-pointer flex-shrink-0 flex items-center justify-center gap-1`;
            return `<button type="button" data-sc-action="explain" class="${cls}" data-chip="${escapeCatHtml(key)}" aria-pressed="${isActive ? 'true' : 'false'}">${escapeCatHtml(entry.shortLabel || key.toUpperCase())}</button>`;
        }).join('');
    }

    function bindTablistKeyboard(tablistEl, onSelectTab) {
        if (!tablistEl || tablistEl._scTabKeyBound) return;
        tablistEl._scTabKeyBound = true;
        tablistEl.addEventListener('keydown', (e) => {
            const tabs = Array.from(tablistEl.querySelectorAll('[role="tab"]'));
            if (!tabs.length) return;
            const idx = tabs.indexOf(document.activeElement);
            if (idx === -1) return;
            let nextIdx = idx;
            if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
            else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
            else if (e.key === 'Home') nextIdx = 0;
            else if (e.key === 'End') nextIdx = tabs.length - 1;
            else return;

            e.preventDefault();
            const targetTab = tabs[nextIdx];
            targetTab.focus();
            try { targetTab.scrollIntoView({ block: 'nearest', inline: 'nearest' }); } catch (err) {}
            const tabKey = targetTab.dataset.scTab || targetTab.dataset.inlineTab;
            if (tabKey && typeof onSelectTab === 'function') onSelectTab(tabKey);
        });
    }

    function buildModalHtml() {
        const termCount = Object.keys(DICTIONARY).length;
        return `
        <div id="simple-cat-modal" 
             class="hidden"
             role="dialog" 
             aria-modal="true" 
             aria-labelledby="cat-dialog-title" 
             aria-describedby="cat-dialog-analogy"
             tabindex="-1"
             style="display: none; position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; z-index: 999999; align-items: center; justify-content: center; background-color: rgba(2, 6, 23, 0.90); backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px); padding: 1rem; box-sizing: border-box;">
            
            <div class="relative bg-slate-900 border-2 border-emerald-500 max-w-2xl w-full p-5 sm:p-6 shadow-[0_0_50px_rgba(16,185,129,0.35)] rounded-2xl max-h-[92vh] flex flex-col focus:outline-none" 
                 style="box-shadow: 6px 6px 0px #064e3b; margin: auto;"
                 tabindex="0">
                
                <!-- Close Button matching flipbook modal arcade button (38x38px) -->
                <button type="button" id="cat-close-btn" 
                        class="absolute top-3.5 right-3.5 sm:top-4 sm:right-4 text-slate-400 hover:text-white font-arcade text-xs min-w-[38px] min-h-[38px] px-2.5 py-1.5 flex items-center justify-center border border-slate-700 hover:border-emerald-400 rounded bg-slate-900 transition-colors cursor-pointer shadow-sm z-10" 
                        title="Close (Esc)" 
                        aria-label="Close Simple Cat Decoder dialog">✕</button>

                <!-- Header with pixel cat avatar and quick term switcher -->
                <div class="flex flex-col gap-3 pb-3.5 border-b border-slate-800">
                    <div class="flex items-center gap-3 pr-12 sm:pr-0">
                        <div id="cat-avatar-box" class="p-2 bg-slate-950 border border-emerald-500/40 rounded-xl flex-shrink-0">
                            ${getPixelCatSVG(44)}
                        </div>
                        <div class="min-w-0 sm:pr-12">
                            <div class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 font-mono text-[9px] font-bold uppercase tracking-wider mb-1">
                                <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                                <span id="cat-badge-tag">SIMPLE CAT // LEVEL 99 DECODER</span>
                            </div>
                            <h3 id="cat-dialog-title" class="text-lg sm:text-xl font-extrabold text-white font-mono tracking-tight leading-snug">Security Term</h3>
                        </div>
                    </div>

                    <!-- Glossary Search & Term Dropdown Cluster -->
                    <div class="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 w-full">
                        <label for="cat-glossary-search" class="sr-only">Search security terms or symptoms</label>
                        <input type="search" 
                               id="cat-glossary-search" 
                               placeholder="🔍 Search ${termCount} terms or symptoms (spam, shopify, 10 lookups)..." 
                               class="bg-slate-950 border border-emerald-500/40 text-emerald-300 font-mono text-xs rounded-lg px-3 py-2 focus:outline-none focus:border-emerald-400 w-full flex-1 placeholder-slate-500" 
                               role="searchbox" 
                               aria-label="Search security terms or symptoms" />
                        <label for="cat-term-select" class="sr-only">Select security topic</label>
                        <select id="cat-term-select" 
                                class="bg-slate-950 border border-emerald-500/40 text-emerald-300 font-mono text-xs rounded-lg px-2.5 py-2 focus:outline-none focus:border-emerald-400 cursor-pointer hidden sm:block sm:w-56 flex-shrink-0"
                                aria-label="Select security topic">
                            ${buildSelectOptionsHtml()}
                        </select>
                    </div>
                </div>

                <!-- Quick-Jump Term Chips Row (dynamically generated from DICTIONARY) -->
                <div id="cat-quick-chips" class="flex items-center gap-1.5 py-2.5 overflow-x-auto border-b border-slate-800 text-[10px] font-mono no-scrollbar scroll-indicate-x scroll-fade-r scroll-cyber-x" style="-webkit-overflow-scrolling: touch;">
                    ${buildModalChipsHtml(Object.keys(DICTIONARY), currentTermKey)}
                </div>

                <!-- Optional Live Scan Context Banner -->
                <div id="cat-scan-context-banner" class="hidden pt-2.5"></div>

                <!-- Navigation Tabs with ARIA Tablist Semantics -->
                <div id="cat-modal-tablist"
                     class="flex items-center gap-1.5 pt-3 pb-2 border-b border-slate-800 overflow-x-auto text-xs font-mono no-scrollbar scroll-indicate-x scroll-fade-r scroll-cyber-x" 
                     role="tablist" 
                     aria-label="Security Term Breakdown Tabs"
                     style="-webkit-overflow-scrolling: touch;">
                    <button type="button" 
                            id="cat-tab-story" 
                            role="tab" 
                            aria-selected="true" 
                            tabindex="0"
                            data-sc-action="switch-tab"
                            data-sc-tab="story"
                            class="min-h-[48px] px-4 py-2 rounded-t-lg border-b-2 font-bold transition-all cursor-pointer border-emerald-400 text-emerald-300 bg-emerald-500/10 flex items-center justify-center whitespace-nowrap flex-shrink-0">
                        🐱 1. Layman Story
                    </button>
                    <button type="button" 
                            id="cat-tab-acronym" 
                            role="tab" 
                            aria-selected="false" 
                            tabindex="-1"
                            data-sc-action="switch-tab"
                            data-sc-tab="acronym"
                            class="min-h-[48px] px-4 py-2 rounded-t-lg border-b-2 font-bold transition-all cursor-pointer border-transparent text-slate-400 hover:text-white flex items-center justify-center whitespace-nowrap flex-shrink-0">
                        🔤 2. Letters Decoded
                    </button>
                    <button type="button" 
                            id="cat-tab-risk" 
                            role="tab" 
                            aria-selected="false" 
                            tabindex="-1"
                            data-sc-action="switch-tab"
                            data-sc-tab="risk"
                            class="min-h-[48px] px-4 py-2 rounded-t-lg border-b-2 font-bold transition-all cursor-pointer border-transparent text-slate-400 hover:text-white flex items-center justify-center whitespace-nowrap flex-shrink-0">
                        💥 3. Wallet Risk
                    </button>
                    <button type="button" 
                            id="cat-tab-fix" 
                            role="tab" 
                            aria-selected="false" 
                            tabindex="-1"
                            data-sc-action="switch-tab"
                            data-sc-tab="fix"
                            class="min-h-[48px] px-4 py-2 rounded-t-lg border-b-2 font-bold transition-all cursor-pointer border-transparent text-slate-400 hover:text-white flex items-center justify-center whitespace-nowrap flex-shrink-0">
                        🛠️ 4. The 2-Min Fix
                    </button>
                </div>

                <!-- Scrollable Tab Content Container -->
                <div class="py-4 overflow-y-auto flex-1 text-sm text-slate-300 leading-relaxed font-sans pr-1 scroll-cyber-x" style="-webkit-overflow-scrolling: touch;">
                    
                    <!-- Tab 1: Layman Story -->
                    <div id="pane-story" role="tabpanel" aria-labelledby="cat-tab-story" tabindex="0">
                        <div class="space-y-3">
                            <div class="p-3.5 bg-slate-950/80 rounded-xl border border-emerald-500/20">
                                <div class="text-xs font-mono text-emerald-400 uppercase tracking-widest mb-1.5 font-bold">
                                    📖 The 5-Year-Old Explanation:
                                </div>
                                <p id="cat-dialog-analogy" class="text-slate-200 leading-relaxed"></p>
                            </div>
                            <div class="p-3 bg-slate-950/60 rounded-xl border border-cyan-500/20">
                                <div class="text-[11px] font-mono text-cyan-400 uppercase tracking-wider mb-1 font-bold">
                                    💬 Ready-to-Send Client Blurb:
                                </div>
                                <p id="cat-dialog-client-pitch" class="text-xs text-slate-300 leading-relaxed"></p>
                            </div>
                        </div>
                    </div>

                    <!-- Tab 2: Letters Decoded -->
                    <div id="pane-acronym" role="tabpanel" aria-labelledby="cat-tab-acronym" hidden>
                        <div class="p-3 bg-slate-950/80 rounded-xl border border-cyan-500/20">
                            <div class="text-xs font-mono text-cyan-400 uppercase tracking-widest mb-1 font-bold">
                                🔤 What the Crazy Acronym Stands For:
                            </div>
                            <div id="cat-dialog-full-acronym" class="text-base font-bold text-white font-mono mb-2"></div>
                            <div id="cat-dialog-acronym-list" class="space-y-2 mt-3 font-mono text-xs"></div>
                        </div>
                    </div>

                    <!-- Tab 3: Wallet Risk -->
                    <div id="pane-risk" role="tabpanel" aria-labelledby="cat-tab-risk" hidden>
                        <div class="p-3.5 bg-slate-950/80 rounded-xl border border-red-500/30">
                            <div class="text-xs font-mono text-red-400 uppercase tracking-widest mb-1.5 font-bold flex items-center gap-1.5">
                                <span>⚠️ Real-World Danger & Financial Loss:</span>
                            </div>
                            <p id="cat-dialog-risk" class="text-slate-200 leading-relaxed"></p>
                        </div>
                    </div>

                    <!-- Tab 4: Fix -->
                    <div id="pane-fix" role="tabpanel" aria-labelledby="cat-tab-fix" hidden>
                        <div class="space-y-3">
                            <div class="p-3.5 bg-slate-950/80 rounded-xl border border-emerald-500/30">
                                <div class="text-xs font-mono text-emerald-400 uppercase tracking-widest mb-1.5 font-bold flex items-center gap-1.5">
                                    <span>⚡ How It Gets Fixed in 2 Minutes:</span>
                                </div>
                                <p id="cat-dialog-fix" class="text-slate-200 leading-relaxed"></p>
                            </div>
                            <div class="p-3 bg-slate-950 rounded-xl border border-slate-800">
                                <div class="flex items-center justify-between gap-2 mb-1.5">
                                    <span class="text-[11px] font-mono text-cyan-400 uppercase tracking-wider font-bold">DNS / Config Snippet</span>
                                    <span class="inline-flex items-center gap-2">
                                        <button type="button" id="cat-copy-fix-btn" class="min-h-[32px] px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 hover:border-cyan-400 text-[11px] font-mono text-cyan-300 cursor-pointer transition-colors">Copy Fix</button>
                                        <span id="cat-copy-fix-status" role="status" class="text-[11px] font-mono text-emerald-400 min-w-[44px]"></span>
                                    </span>
                                </div>
                                <pre class="text-xs font-mono text-emerald-300 overflow-x-auto whitespace-pre-wrap break-all"><code id="cat-dialog-fix-code"></code></pre>
                            </div>
                        </div>
                    </div>

                </div>

                <!-- Footer Controls -->
                <div class="pt-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-400">
                    <div class="flex flex-wrap items-center gap-2">
                        <button type="button" id="cat-copy-client-btn"
                                class="min-h-[44px] px-3.5 py-2 bg-slate-950 hover:bg-slate-800 border border-emerald-500/50 hover:border-emerald-400 text-emerald-300 font-bold rounded-lg text-xs transition-all cursor-pointer flex items-center justify-center gap-1.5">
                            📋 Copy for Client
                        </button>
                        <button type="button" id="cat-copy-link-btn"
                                class="min-h-[44px] px-3 py-2 bg-slate-950 hover:bg-slate-800 border border-slate-700 hover:border-cyan-400 text-slate-300 hover:text-cyan-300 font-bold rounded-lg text-xs transition-all cursor-pointer flex items-center justify-center gap-1">
                            🔗 Link
                        </button>
                        <span id="cat-copy-status" role="status" class="text-[11px] font-mono text-emerald-400"></span>
                    </div>
                    <button type="button" id="cat-got-it-btn" 
                            class="min-h-[48px] px-6 py-3 bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold rounded-lg text-xs transition-all shadow-[0_0_15px_rgba(16,185,129,0.3)] cursor-pointer pixel-btn flex items-center justify-center"
                            aria-label="Confirm and close dialog">
                        Got it! (Close)
                    </button>
                </div>

            </div>
        </div>
        `;
    }

    function renderActiveTab() {
        const tabs = ['story', 'acronym', 'risk', 'fix'];
        tabs.forEach(tab => {
            const btn = document.getElementById(`cat-tab-${tab}`);
            const pane = document.getElementById(`pane-${tab}`);
            if (!btn || !pane) return;

            if (tab === currentActiveTab) {
                btn.className = "min-h-[48px] px-4 py-2 rounded-t-lg border-b-2 font-bold transition-all cursor-pointer border-emerald-400 text-emerald-300 bg-emerald-500/10 flex items-center justify-center whitespace-nowrap flex-shrink-0";
                btn.setAttribute("aria-selected", "true");
                btn.tabIndex = 0;
                pane.hidden = false;
                pane.style.display = 'block';
                pane.tabIndex = 0;
                try { btn.scrollIntoView({ block: 'nearest', inline: 'nearest' }); } catch (err) {}
            } else {
                btn.className = "min-h-[48px] px-4 py-2 rounded-t-lg border-b-2 font-bold transition-all cursor-pointer border-transparent text-slate-400 hover:text-white flex items-center justify-center whitespace-nowrap flex-shrink-0";
                btn.setAttribute("aria-selected", "false");
                btn.tabIndex = -1;
                pane.hidden = true;
                pane.style.display = 'none';
                pane.removeAttribute('tabindex');
            }
        });
    }

    function populateModalContent(termKey, scanCtxOverride) {
        const resolvedKey = resolveTermKey(termKey);
        currentTermKey = resolvedKey;
        if (scanCtxOverride !== undefined) {
            activeModalScanContext = scanCtxOverride;
        }
        const ctx = activeModalScanContext || latestScanContext;
        const domain = ctx && ctx.domain ? ctx.domain : 'yourdomain.com';
        const data = DICTIONARY[resolvedKey] || DICTIONARY['dmarc'];

        const badgeEl = document.getElementById("cat-badge-tag");
        if (badgeEl) badgeEl.innerText = `SIMPLE CAT // ${data.tag}`;
        const titleEl = document.getElementById("cat-dialog-title");
        if (titleEl) titleEl.innerText = data.title;
        const analogyEl = document.getElementById("cat-dialog-analogy");
        if (analogyEl) analogyEl.innerText = formatForDomain(data.analogy, domain);
        const pitchEl = document.getElementById("cat-dialog-client-pitch");
        if (pitchEl) pitchEl.innerText = formatForDomain(data.clientPitch || data.analogy, domain);
        const acronymEl = document.getElementById("cat-dialog-full-acronym");
        if (acronymEl) acronymEl.innerText = data.acronym;
        const riskEl = document.getElementById("cat-dialog-risk");
        if (riskEl) riskEl.innerText = formatForDomain(data.walletRisk, domain);
        const fixEl = document.getElementById("cat-dialog-fix");
        if (fixEl) fixEl.innerText = formatForDomain(data.howToFix, domain);
        const fixCodeEl = document.getElementById("cat-dialog-fix-code");
        if (fixCodeEl) fixCodeEl.innerText = formatForDomain(data.fixTemplate || data.howToFix, domain);

        // Scan-aware banner
        const bannerEl = document.getElementById("cat-scan-context-banner");
        if (bannerEl) {
            const note = buildScanStatusNote(resolvedKey, ctx);
            if (note) {
                bannerEl.innerHTML = renderScanBannerHtml(note);
                bannerEl.classList.remove('hidden');
            } else {
                bannerEl.innerHTML = '';
                bannerEl.classList.add('hidden');
            }
        }

        // Render acronym breakdown list safely
        const listEl = document.getElementById("cat-dialog-acronym-list");
        if (listEl) {
            listEl.innerHTML = (data.acronymBreakdown || []).map(item => `
                <div class="p-2 rounded bg-slate-900 border border-slate-800">
                    <span class="text-emerald-400 font-bold">${escapeCatHtml(item.term)}:</span>
                    <span class="text-slate-300 ml-1 font-sans">${escapeCatHtml(item.meaning)}</span>
                </div>
            `).join("");
        }

        const selector = document.getElementById("cat-term-select");
        if (selector && selector.value !== currentTermKey) {
            selector.value = currentTermKey;
        }

        // Highlight active chip and scroll it into view
        const chipsContainer = document.getElementById("cat-quick-chips");
        if (chipsContainer) {
            chipsContainer.querySelectorAll("button[data-chip]").forEach(b => {
                const isActive = b.dataset.chip === currentTermKey;
                const entry = DICTIONARY[b.dataset.chip] || {};
                b.setAttribute('aria-pressed', isActive ? 'true' : 'false');
                if (isActive) {
                    b.className = "chip-item min-h-[48px] px-3.5 py-2 rounded-md bg-emerald-500 border border-emerald-400 text-slate-950 font-bold cursor-pointer flex-shrink-0 flex items-center justify-center gap-1";
                    try { b.scrollIntoView({ block: 'nearest', inline: 'nearest' }); } catch (err) {}
                } else {
                    b.className = `chip-item min-h-[48px] px-3.5 py-2 rounded-md bg-slate-950 border border-slate-800 text-slate-300 ${getChipHoverAccent(entry.accent)} cursor-pointer flex-shrink-0 flex items-center justify-center gap-1`;
                }
            });
            updateScrollMask(chipsContainer);
        }

        renderActiveTab();
    }

    function showSimpleCatDialog(termKey = 'dmarc', scanCtxOverride) {
        playChirp();
        lastFocusedElement = document.activeElement;
        activeModalScanContext = scanCtxOverride || latestScanContext;

        let modal = document.getElementById("simple-cat-modal");
        if (!modal) {
            document.body.insertAdjacentHTML('beforeend', buildModalHtml());
            modal = document.getElementById("simple-cat-modal");

            document.getElementById("cat-close-btn").addEventListener("click", hideSimpleCatDialog);
            document.getElementById("cat-got-it-btn").addEventListener("click", hideSimpleCatDialog);

            const termSelect = document.getElementById("cat-term-select");
            if (termSelect) {
                termSelect.addEventListener("change", (e) => {
                    playBlip();
                    populateModalContent(e.target.value);
                });
            }

            const tablistEl = document.getElementById("cat-modal-tablist");
            bindTablistKeyboard(tablistEl, (tabKey) => switchTab(tabKey));

            const copyClientBtn = document.getElementById("cat-copy-client-btn");
            const copyStatusEl = document.getElementById("cat-copy-status");
            if (copyClientBtn) {
                copyClientBtn.addEventListener("click", () => {
                    copyTextWithFeedback(copyClientBtn, copyStatusEl, getClientCopyPayload(currentTermKey, activeModalScanContext || latestScanContext), 'Client blurb copied');
                });
            }

            const copyLinkBtn = document.getElementById("cat-copy-link-btn");
            if (copyLinkBtn) {
                copyLinkBtn.addEventListener("click", () => {
                    copyTextWithFeedback(copyLinkBtn, copyStatusEl, getDeepLinkUrl(currentTermKey), 'Share link copied');
                });
            }

            const copyFixBtn = document.getElementById("cat-copy-fix-btn");
            const copyFixStatusEl = document.getElementById("cat-copy-fix-status");
            if (copyFixBtn) {
                copyFixBtn.addEventListener("click", () => {
                    const codeEl = document.getElementById("cat-dialog-fix-code");
                    copyTextWithFeedback(copyFixBtn, copyFixStatusEl, codeEl ? codeEl.innerText.trim() : '', 'Fix copied');
                });
            }

            // Live Glossary Search Handler (filters chips across full text + plain-English symptoms)
            const searchInput = document.getElementById("cat-glossary-search");
            if (searchInput) {
                searchInput.addEventListener("input", (e) => {
                    const q = e.target.value;
                    const matches = filterDictionaryKeys(q, 'all');
                    const chipsEl = document.getElementById("cat-quick-chips");
                    if (chipsEl) {
                        const targetActive = matches.includes(currentTermKey) ? currentTermKey : (matches[0] || currentTermKey);
                        chipsEl.innerHTML = buildModalChipsHtml(matches, targetActive);
                        updateScrollMask(chipsEl);
                    }
                    if (matches.length > 0 && !matches.includes(currentTermKey)) {
                        populateModalContent(matches[0]);
                    }
                });

                searchInput.addEventListener("keydown", (e) => {
                    if (e.key === "Enter") {
                        const matches = filterDictionaryKeys(e.target.value, 'all');
                        if (matches.length > 0) {
                            populateModalContent(matches[0]);
                        }
                        playChirp();
                        e.target.blur();
                    }
                });
            }

            modal.addEventListener("click", (e) => {
                if (e.target === modal) {
                    hideSimpleCatDialog();
                }
            });

            // Focus Trap Listener
            modal.addEventListener("keydown", (e) => {
                if (e.key === "Escape") {
                    e.preventDefault();
                    hideSimpleCatDialog();
                    return;
                }

                if (e.key === "Tab") {
                    const focusables = modal.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
                    if (!focusables || focusables.length === 0) return;
                    const firstEl = focusables[0];
                    const lastEl = focusables[focusables.length - 1];

                    if (e.shiftKey) {
                        if (document.activeElement === firstEl) {
                            e.preventDefault();
                            lastEl.focus();
                        }
                    } else {
                        if (document.activeElement === lastEl) {
                            e.preventDefault();
                            firstEl.focus();
                        }
                    }
                }
            });
        } else {
            const searchInput = document.getElementById("cat-glossary-search");
            if (searchInput && searchInput.value) {
                searchInput.value = '';
                const chipsEl = document.getElementById("cat-quick-chips");
                if (chipsEl) {
                    chipsEl.innerHTML = buildModalChipsHtml(Object.keys(DICTIONARY), resolveTermKey(termKey));
                }
            }
        }

        populateModalContent(termKey, activeModalScanContext);
        modal.style.display = 'flex';
        modal.classList.add('cat-modal-open');
        modal.classList.remove('hidden');
        document.body.classList.add('modal-open');

        // Refresh horizontal scroll indicator masks for chips & tablist
        setTimeout(() => {
            updateScrollMask(document.getElementById('cat-quick-chips'));
            const tablist = modal ? modal.querySelector('[role="tablist"]') : null;
            if (tablist) updateScrollMask(tablist);
        }, 50);

        // Initial focus management
        const searchInput = document.getElementById("cat-glossary-search");
        if (searchInput && window.innerWidth >= 640) {
            setTimeout(() => searchInput.focus(), 60);
        } else {
            const closeBtn = document.getElementById("cat-close-btn");
            if (closeBtn) closeBtn.focus();
        }
    }

    function hideSimpleCatDialog() {
        playBlip();
        const modal = document.getElementById("simple-cat-modal");
        if (modal) {
            modal.style.display = 'none';
            modal.classList.remove('cat-modal-open');
            modal.classList.add('hidden');
            document.body.classList.remove('modal-open');
        }
        if (lastFocusedElement && typeof lastFocusedElement.focus === 'function') {
            lastFocusedElement.focus();
        }
    }

    function switchTab(tabName) {
        playBlip();
        currentActiveTab = tabName;
        renderActiveTab();
    }

    // -------------------------------------------------------------------------
    // 4b. INLINE LANDING DECODER STAGE (#simple-cat-inline-decoder)
    // -------------------------------------------------------------------------
    function renderInlineTabs() {
        const root = document.getElementById('simple-cat-inline-decoder');
        if (!root) return;
        const tabs = ['story', 'acronym', 'risk', 'fix'];
        tabs.forEach((tab) => {
            const btn = document.getElementById(`inline-cat-tab-${tab}`);
            const pane = document.getElementById(`inline-cat-pane-${tab}`);
            if (!btn || !pane) return;
            const active = tab === inlineState.tab;
            btn.setAttribute('aria-selected', active ? 'true' : 'false');
            btn.tabIndex = active ? 0 : -1;
            if (active) {
                btn.className = 'min-h-[44px] px-3 py-2 rounded-t-lg border-b-2 font-bold transition-all cursor-pointer border-emerald-400 text-emerald-300 bg-emerald-500/10 flex items-center justify-center whitespace-nowrap flex-shrink-0 text-[11px] font-mono';
                pane.hidden = false;
                pane.tabIndex = 0;
                const scroller = btn.parentElement;
                if (scroller && scroller.scrollWidth > scroller.clientWidth) {
                    const left = btn.offsetLeft - scroller.offsetLeft;
                    const right = left + btn.offsetWidth;
                    if (left < scroller.scrollLeft) scroller.scrollLeft = left;
                    else if (right > scroller.scrollLeft + scroller.clientWidth) scroller.scrollLeft = right - scroller.clientWidth;
                }
            } else {
                btn.className = 'min-h-[44px] px-3 py-2 rounded-t-lg border-b-2 font-bold transition-all cursor-pointer border-transparent text-slate-400 hover:text-white flex items-center justify-center whitespace-nowrap flex-shrink-0 text-[11px] font-mono';
                pane.hidden = true;
                pane.removeAttribute('tabindex');
            }
        });
    }

    function renderInlineChips() {
        const chipsEl = document.getElementById('inline-cat-chips');
        const countEl = document.getElementById('inline-cat-count');
        const emptyEl = document.getElementById('inline-cat-empty');
        if (!chipsEl) return;

        const matches = filterDictionaryKeys(inlineState.query, inlineState.category);
        const total = Object.keys(DICTIONARY).length;
        if (countEl) {
            countEl.textContent = matches.length === total
                ? `${total} TOPICS INDEXED`
                : `${matches.length} OF ${total} MATCHING`;
        }

        if (!matches.length) {
            chipsEl.innerHTML = '';
            if (emptyEl) emptyEl.classList.remove('hidden');
            return;
        }
        if (emptyEl) emptyEl.classList.add('hidden');

        if (!matches.includes(inlineState.termKey)) {
            inlineState.termKey = matches[0];
        }

        chipsEl.innerHTML = matches.map((key) => {
            const entry = DICTIONARY[key];
            const active = key === inlineState.termKey;
            const hoverCls = getChipHoverAccent(entry.accent);
            const cls = active
                ? 'min-h-[44px] px-3 py-2 rounded-xl bg-emerald-500 text-slate-950 font-bold border border-emerald-400 text-xs font-mono transition-all cursor-pointer flex items-center gap-1.5 shadow-[0_0_16px_rgba(16,185,129,0.28)]'
                : `min-h-[44px] px-3 py-2 rounded-xl bg-slate-950/90 text-slate-300 border border-slate-800 ${hoverCls} text-xs font-mono transition-all cursor-pointer flex items-center gap-1.5`;
            return `<button type="button" data-inline-topic="${escapeCatHtml(key)}" aria-pressed="${active ? 'true' : 'false'}" class="${cls}"><span aria-hidden="true">${escapeCatHtml(entry.icon || '🐱')}</span><span>${escapeCatHtml(entry.shortLabel || key.toUpperCase())}</span></button>`;
        }).join('');
    }

    function renderInlineStage(termKey = inlineState.termKey) {
        const root = document.getElementById('simple-cat-inline-decoder');
        if (!root) return;
        const resolvedKey = resolveTermKey(termKey);
        inlineState.termKey = resolvedKey;
        const data = DICTIONARY[resolvedKey] || DICTIONARY['dmarc'];
        const ctx = latestScanContext;
        const domain = ctx && ctx.domain ? ctx.domain : 'yourdomain.com';

        const tagEl = document.getElementById('inline-cat-tag');
        if (tagEl) tagEl.textContent = `SIMPLE CAT // ${data.tag}`;
        const titleEl = document.getElementById('inline-cat-title');
        if (titleEl) titleEl.textContent = data.title;
        const acronymSubEl = document.getElementById('inline-cat-acronym-sub');
        if (acronymSubEl) acronymSubEl.textContent = data.acronym;
        const analogyEl = document.getElementById('inline-cat-analogy');
        if (analogyEl) analogyEl.textContent = formatForDomain(data.analogy, domain);
        const fullAcronymEl = document.getElementById('inline-cat-full-acronym');
        if (fullAcronymEl) fullAcronymEl.textContent = data.acronym;
        const listEl = document.getElementById('inline-cat-acronym-list');
        if (listEl) {
            listEl.innerHTML = (data.acronymBreakdown || []).map(item => `
                <div class="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800">
                    <span class="text-emerald-400 font-bold">${escapeCatHtml(item.term)}:</span>
                    <span class="text-slate-300 ml-1 font-sans">${escapeCatHtml(item.meaning)}</span>
                </div>
            `).join('');
        }
        const riskEl = document.getElementById('inline-cat-risk');
        if (riskEl) riskEl.textContent = formatForDomain(data.walletRisk, domain);
        const fixEl = document.getElementById('inline-cat-fix');
        if (fixEl) fixEl.textContent = formatForDomain(data.howToFix, domain);
        const fixCodeEl = document.getElementById('inline-cat-fix-code');
        if (fixCodeEl) fixCodeEl.textContent = formatForDomain(data.fixTemplate || data.howToFix, domain);
        const pitchEl = document.getElementById('inline-cat-client-pitch');
        if (pitchEl) pitchEl.textContent = formatForDomain(data.clientPitch || data.analogy, domain);

        const bannerEl = document.getElementById('inline-cat-scan-banner');
        if (bannerEl) {
            const note = buildScanStatusNote(resolvedKey, ctx);
            if (note) {
                bannerEl.innerHTML = renderScanBannerHtml(note);
                bannerEl.classList.remove('hidden');
            } else {
                bannerEl.innerHTML = '';
                bannerEl.classList.add('hidden');
            }
        }

        const chipsEl = document.getElementById('inline-cat-chips');
        if (chipsEl) {
            chipsEl.querySelectorAll('button[data-inline-topic]').forEach((b) => {
                const key = b.dataset.inlineTopic;
                const entry = DICTIONARY[key] || {};
                const active = key === resolvedKey;
                b.setAttribute('aria-pressed', active ? 'true' : 'false');
                b.className = active
                    ? 'min-h-[44px] px-3 py-2 rounded-xl bg-emerald-500 text-slate-950 font-bold border border-emerald-400 text-xs font-mono transition-all cursor-pointer flex items-center gap-1.5 shadow-[0_0_16px_rgba(16,185,129,0.28)]'
                    : `min-h-[44px] px-3 py-2 rounded-xl bg-slate-950/90 text-slate-300 border border-slate-800 ${getChipHoverAccent(entry.accent)} text-xs font-mono transition-all cursor-pointer flex items-center gap-1.5`;
            });
        }

        renderInlineTabs();
    }

    function initInlineDecoder() {
        const root = document.getElementById('simple-cat-inline-decoder');
        if (!root || root.dataset.inlineBound === 'true') return;
        root.dataset.inlineBound = 'true';

        // Populate category buttons from DICTIONARY_CATEGORIES
        const catRow = document.getElementById('inline-cat-categories');
        if (catRow) {
            catRow.innerHTML = DICTIONARY_CATEGORIES.map((cat) => {
                const active = cat.id === inlineState.category;
                const cls = active
                    ? 'min-h-[40px] px-3 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-400 text-emerald-300 font-bold text-xs font-mono cursor-pointer transition-all whitespace-nowrap flex-shrink-0'
                    : 'min-h-[40px] px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-400 hover:text-white hover:border-slate-600 text-xs font-mono cursor-pointer transition-all whitespace-nowrap flex-shrink-0';
                return `<button type="button" data-inline-category="${escapeCatHtml(cat.id)}" aria-pressed="${active ? 'true' : 'false'}" class="${cls}">${escapeCatHtml(cat.label)}</button>`;
            }).join('');

            catRow.addEventListener('click', (e) => {
                const btn = e.target.closest('button[data-inline-category]');
                if (!btn) return;
                playBlip();
                inlineState.category = btn.dataset.inlineCategory || 'all';
                catRow.querySelectorAll('button[data-inline-category]').forEach((b) => {
                    const active = b.dataset.inlineCategory === inlineState.category;
                    b.setAttribute('aria-pressed', active ? 'true' : 'false');
                    b.className = active
                        ? 'min-h-[40px] px-3 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-400 text-emerald-300 font-bold text-xs font-mono cursor-pointer transition-all whitespace-nowrap flex-shrink-0'
                        : 'min-h-[40px] px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-400 hover:text-white hover:border-slate-600 text-xs font-mono cursor-pointer transition-all whitespace-nowrap flex-shrink-0';
                });
                renderInlineChips();
                renderInlineStage(inlineState.termKey);
            });
        }

        // Bind symptom + full-text search
        const searchEl = document.getElementById('inline-cat-search');
        if (searchEl) {
            searchEl.addEventListener('input', (e) => {
                inlineState.query = e.target.value || '';
                renderInlineChips();
                renderInlineStage(inlineState.termKey);
            });
        }

        const resetBtn = document.getElementById('inline-cat-reset-search');
        if (resetBtn) {
            resetBtn.addEventListener('click', () => {
                playBlip();
                inlineState.query = '';
                inlineState.category = 'all';
                if (searchEl) searchEl.value = '';
                if (catRow) {
                    catRow.querySelectorAll('button[data-inline-category]').forEach((b) => {
                        const active = b.dataset.inlineCategory === 'all';
                        b.setAttribute('aria-pressed', active ? 'true' : 'false');
                        b.className = active
                            ? 'min-h-[40px] px-3 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-400 text-emerald-300 font-bold text-xs font-mono cursor-pointer transition-all whitespace-nowrap flex-shrink-0'
                            : 'min-h-[40px] px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-400 hover:text-white hover:border-slate-600 text-xs font-mono cursor-pointer transition-all whitespace-nowrap flex-shrink-0';
                    });
                }
                renderInlineChips();
                renderInlineStage(inlineState.termKey);
            });
        }

        // Bind chip selection
        const chipsEl = document.getElementById('inline-cat-chips');
        if (chipsEl) {
            chipsEl.addEventListener('click', (e) => {
                const btn = e.target.closest('button[data-inline-topic]');
                if (!btn) return;
                playChirp();
                renderInlineStage(btn.dataset.inlineTopic);
            });
        }

        // Bind inline tab clicks & keyboard arrows
        const tablistEl = document.getElementById('inline-cat-tablist');
        if (tablistEl) {
            tablistEl.addEventListener('click', (e) => {
                const btn = e.target.closest('button[data-inline-tab]');
                if (!btn) return;
                playBlip();
                inlineState.tab = btn.dataset.inlineTab;
                renderInlineTabs();
            });
            bindTablistKeyboard(tablistEl, (tabKey) => {
                playBlip();
                inlineState.tab = tabKey;
                renderInlineTabs();
            });
        }

        // Bind Copy for Client, Copy Fix, Copy Link, Expand Modal
        const copyClientBtn = document.getElementById('inline-cat-copy-client-btn');
        const copyStatusEl = document.getElementById('inline-cat-copy-status');
        if (copyClientBtn) {
            copyClientBtn.addEventListener('click', () => {
                copyTextWithFeedback(copyClientBtn, copyStatusEl, getClientCopyPayload(inlineState.termKey, latestScanContext), 'Client blurb copied');
            });
        }

        const copyFixBtn = document.getElementById('inline-cat-copy-fix-btn');
        if (copyFixBtn) {
            copyFixBtn.addEventListener('click', () => {
                const codeEl = document.getElementById('inline-cat-fix-code');
                copyTextWithFeedback(copyFixBtn, copyStatusEl, codeEl ? codeEl.innerText.trim() : '', 'Fix copied');
            });
        }

        const copyLinkBtn = document.getElementById('inline-cat-copy-link-btn');
        if (copyLinkBtn) {
            copyLinkBtn.addEventListener('click', () => {
                copyTextWithFeedback(copyLinkBtn, copyStatusEl, getDeepLinkUrl(inlineState.termKey), 'Share link copied');
            });
        }

        const expandBtn = document.getElementById('inline-cat-expand-btn');
        if (expandBtn) {
            expandBtn.addEventListener('click', () => {
                currentActiveTab = inlineState.tab;
                showSimpleCatDialog(inlineState.termKey, latestScanContext);
            });
        }

        // Hydrate pixel cat avatar inside inline stage
        const inlineAvatar = document.getElementById('inline-cat-avatar');
        if (inlineAvatar) inlineAvatar.innerHTML = getPixelCatSVG(40);

        renderInlineChips();
        renderInlineStage(inlineState.termKey);
    }

    function setScanContext(audit) {
        if (!audit || typeof audit !== 'object' || !audit.domain) return;
        latestScanContext = audit;
        renderInlineStage(inlineState.termKey);
        const modal = document.getElementById('simple-cat-modal');
        if (modal && modal.classList.contains('cat-modal-open')) {
            populateModalContent(currentTermKey, audit);
        }
    }

    function checkDecodeDeepLink() {
        let raw = null;
        try {
            const hash = window.location.hash || '';
            const hashMatch = hash.match(/^#decode=([A-Za-z0-9_-]+)$/i);
            if (hashMatch) raw = decodeURIComponent(hashMatch[1]);
            if (!raw && typeof URLSearchParams !== 'undefined') {
                const params = new URLSearchParams(window.location.search);
                if (params.get('decode')) raw = params.get('decode');
            }
        } catch (e) {}
        if (!raw) return false;
        const resolved = resolveTermKey(raw);
        if (document.getElementById('simple-cat-inline-decoder')) {
            renderInlineStage(resolved);
        }
        setTimeout(() => showSimpleCatDialog(resolved, latestScanContext), 220);
        return true;
    }

    // =========================================================================
    // 5. 16-BIT CYBER ARCADE BACKGROUND CANVAS & STARFIELD ENGINE
    // =========================================================================
    let _startBgAnimation = () => {};
    let _stopBgAnimation = () => {};
    function startBgAnimation() {
        _startBgAnimation();
    }
    function stopBgAnimation() {
        _stopBgAnimation();
    }

    function initArcadeBackground() {
        if (document.getElementById("retro-arcade-canvas")) return;

        // Create canvas
        const canvas = document.createElement("canvas");
        canvas.id = "retro-arcade-canvas";
        canvas.className = "fixed inset-0 pointer-events-none";
        canvas.style.cssText = "position: fixed; top: 0; left: 0; width: 100%; height: 100%; z-index: 0; pointer-events: none;";
        document.body.prepend(canvas);

        // Create scanlines overlay
        const scanlines = document.createElement("div");
        scanlines.id = "retro-scanlines";
        scanlines.className = "fixed inset-0 pointer-events-none";
        scanlines.style.cssText = "position: fixed; top: 0; left: 0; width: 100%; height: 100%; z-index: 40; pointer-events: none; opacity: 0.15; background: linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.45) 50%); background-size: 100% 4px;";
        if (typeof localStorage !== "undefined" && localStorage.getItem("orbit_crt_lines_enabled") === "false") {
            scanlines.style.display = "none";
            document.body.classList.add("crt-lines-disabled");
        }
        document.body.prepend(scanlines);

        const ctx = canvas.getContext("2d");
        let width = canvas.width = window.innerWidth;
        let height = canvas.height = window.innerHeight;

        let bgGlowCanvas = null;
        function updateBgGlow() {
            bgGlowCanvas = document.createElement('canvas');
            bgGlowCanvas.width = width;
            bgGlowCanvas.height = height;
            const bCtx = bgGlowCanvas.getContext('2d');
            bCtx.fillStyle = '#060a16';
            bCtx.fillRect(0, 0, width, height);

            const grad1 = bCtx.createRadialGradient(width * 0.2, height * 0.25, 0, width * 0.2, height * 0.25, width * 0.5);
            grad1.addColorStop(0, 'rgba(16, 185, 129, 0.16)');
            grad1.addColorStop(1, 'transparent');
            bCtx.fillStyle = grad1;
            bCtx.fillRect(0, 0, width, height);

            const grad2 = bCtx.createRadialGradient(width * 0.8, height * 0.4, 0, width * 0.8, height * 0.4, width * 0.55);
            grad2.addColorStop(0, 'rgba(6, 182, 212, 0.16)');
            grad2.addColorStop(1, 'transparent');
            bCtx.fillStyle = grad2;
            bCtx.fillRect(0, 0, width, height);

            const grad3 = bCtx.createRadialGradient(width * 0.5, height * 0.8, 0, width * 0.5, height * 0.8, width * 0.65);
            grad3.addColorStop(0, 'rgba(168, 85, 247, 0.14)');
            grad3.addColorStop(1, 'transparent');
            bCtx.fillStyle = grad3;
            bCtx.fillRect(0, 0, width, height);
        }

        window.addEventListener("resize", () => {
            width = canvas.width = window.innerWidth;
            height = canvas.height = window.innerHeight;
            initStars();
            updateBgGlow();
        });

        // Pixel Stars
        const starColors = ['#10b981', '#06b6d4', '#ec4899', '#fbbf24', '#ffffff'];
        let stars = [];

        function initStars() {
            stars = [];
            const starCount = Math.floor((width * height) / 8000);
            for (let i = 0; i < starCount; i++) {
                stars.push({
                    x: Math.random() * width,
                    y: Math.random() * height,
                    size: Math.random() < 0.15 ? 4 : (Math.random() < 0.45 ? 3 : 2),
                    isCross: Math.random() < 0.25,
                    color: starColors[Math.floor(Math.random() * starColors.length)],
                    speed: 0.2 + Math.random() * 0.6,
                    opacity: 0.4 + Math.random() * 0.6,
                    twinkleSpeed: 0.02 + Math.random() * 0.04
                });
            }
        }
        initStars();
        updateBgGlow();

        // Floating Cyber Data Glyphs
        let glyphs = [];
        const glyphChars = ['▲', '◆', '■', '01', 'CR:99', '1P', 'SEC', '★'];
        for (let g = 0; g < 16; g++) {
            glyphs.push({
                x: Math.random() * width,
                y: Math.random() * height,
                char: glyphChars[g % glyphChars.length],
                color: starColors[g % starColors.length],
                speed: 0.3 + Math.random() * 0.5,
                opacity: 0.25 + Math.random() * 0.4
            });
        }

        // Cyber Horizon Grid State
        let gridOffset = 0;
        let bgAnimId = null;
        let bgLoopActive = false;

        function startBgAnimation() {
            if (bgLoopActive || document.hidden) return;
            bgLoopActive = true;
            bgAnimId = requestAnimationFrame(drawArcadeFrame);
        }

        function stopBgAnimation() {
            bgLoopActive = false;
            if (bgAnimId !== null) {
                cancelAnimationFrame(bgAnimId);
                bgAnimId = null;
            }
        }

        function drawArcadeFrame() {
            if (document.hidden || !bgLoopActive) {
                stopBgAnimation();
                return;
            }

            // 1. Draw cached ambient space background (Zero per-frame gradient allocation!)
            if (bgGlowCanvas) {
                ctx.drawImage(bgGlowCanvas, 0, 0);
            } else {
                ctx.fillStyle = '#060a16';
                ctx.fillRect(0, 0, width, height);
            }

            // 2. Render Twinkling 16-Bit Pixel Stars (Optimized: Zero per-star shadowBlur)
            ctx.shadowBlur = 0;
            stars.forEach(star => {
                star.y += star.speed;
                if (star.y > height) {
                    star.y = 0;
                    star.x = Math.random() * width;
                }

                star.opacity += Math.sin(Date.now() * star.twinkleSpeed) * 0.015;
                const currentOpacity = Math.max(0.25, Math.min(1.0, star.opacity));

                ctx.fillStyle = star.color;
                ctx.globalAlpha = currentOpacity;

                const sx = Math.floor(star.x);
                const sy = Math.floor(star.y);

                if (star.isCross && star.size >= 3) {
                    ctx.fillRect(sx, sy, star.size, star.size);
                    ctx.fillRect(sx - 1, sy + 1, 1, 1);
                    ctx.fillRect(sx + star.size, sy + 1, 1, 1);
                    ctx.fillRect(sx + 1, sy - 1, 1, 1);
                    ctx.fillRect(sx + 1, sy + star.size, 1, 1);
                } else {
                    ctx.fillRect(sx, sy, star.size, star.size);
                }
            });

            // 3. Render Floating Cyber Data Glyphs
            ctx.font = '10px "Press Start 2P", monospace';
            glyphs.forEach(gl => {
                gl.y -= gl.speed;
                if (gl.y < -20) {
                    gl.y = height + 20;
                    gl.x = Math.random() * width;
                }
                ctx.fillStyle = gl.color;
                ctx.globalAlpha = gl.opacity;
                ctx.fillText(gl.char, Math.floor(gl.x), Math.floor(gl.y));
            });

            // 4. Render 3D Perspective Retro Cyber Grid Horizon (Stabilized - Zero Optical Illusion)
            ctx.globalAlpha = 1.0;
            const horizonY = height * 0.78;
            const vanishingX = Math.floor((document.documentElement.clientWidth || width) * 0.5);

            // Horizon Glow Beam with gentle ambient pulse
            const beamAlpha = 0.5 + Math.sin(Date.now() * 0.0015) * 0.2;
            ctx.strokeStyle = `rgba(16, 185, 129, ${beamAlpha})`;
            ctx.shadowBlur = 10;
            ctx.shadowColor = '#10b981';
            ctx.lineWidth = 2;
            ctx.beginPath();
            ctx.moveTo(0, horizonY);
            ctx.lineTo(width, horizonY);
            ctx.stroke();

            // Perspective Vanishing Lines (Soft Cyan laser rays)
            ctx.strokeStyle = 'rgba(6, 182, 212, 0.20)';
            ctx.shadowBlur = 3;
            ctx.shadowColor = '#06b6d4';
            ctx.lineWidth = 1;
            const lineCount = 14;
            for (let i = -lineCount; i <= lineCount; i++) {
                const targetX = vanishingX + (i * (width / (lineCount * 0.9)));
                ctx.beginPath();
                ctx.moveTo(vanishingX, horizonY);
                ctx.lineTo(targetX, height);
                ctx.stroke();
            }

            // Moving Horizontal Depth Laser Lines (Forward Synthwave Motion)
            gridOffset = (gridOffset + 0.0035) % 1.0;
            const depthLines = 9;
            for (let d = 0; d <= depthLines; d++) {
                const progress = (d + gridOffset) / depthLines;
                if (progress <= 0.02 || progress > 1.0) continue;
                const lineY = horizonY + Math.pow(progress, 2.2) * (height - horizonY);
                if (lineY <= height) {
                    const lineAlpha = 0.06 + Math.pow(progress, 1.4) * 0.35;
                    ctx.strokeStyle = `rgba(16, 185, 129, ${lineAlpha})`;
                    ctx.shadowColor = '#10b981';
                    ctx.shadowBlur = 3 + progress * 6;
                    ctx.lineWidth = 1 + progress * 1.5;
                    ctx.beginPath();
                    ctx.moveTo(0, lineY);
                    ctx.lineTo(width, lineY);
                    ctx.stroke();
                }
            }

            // Reset shadows for next frame
            ctx.shadowBlur = 0;
            if (bgLoopActive && !document.hidden) {
                bgAnimId = requestAnimationFrame(drawArcadeFrame);
            }
        }

        // Expose background animation hooks for master idle governor
        _startBgAnimation = startBgAnimation;
        _stopBgAnimation = stopBgAnimation;

        startBgAnimation();
    }

    // =========================================================================
    // =========================================================================
    // 6. ASTRO-CAT ZERO-G COPILOT & INTERACTIVE PLAYGROUND
    // =========================================================================
    const QUIPS = [
        "Purr-fect! 0 dangling CNAMEs on my radar! 🐾",
        "DMARC p=reject is my personal blast shield! 🛡️",
        "Zero-G maneuver complete! Toss me again! 🚀",
        "Forgotten Black Friday subdomains are attacker catnip! ⚠️",
        "Click 🎯 LASER below to test my orbital thrusters!",
        "Click 👾 PATROL to zap rogue DNS threats!",
        "Co-branded PDF audits run 100% in browser RAM—zero server storage! 💼",
        "HSTS forces armored HTTPS trucks for all visitors! 🚚",
        "DNS over HTTPS keeps your lookups 100% secret! 🔒"
    ];

    const PAGE_QUIPS = _CAT_DATA.PAGE_QUIPS || {};
    const SECTION_QUIPS = _CAT_DATA.SECTION_QUIPS || {};

    function detectOrbitPageKey() {
        const path = (window.location && window.location.pathname ? window.location.pathname : '').toLowerCase();
        if (path.includes('features')) return 'features';
        if (path.includes('showcase')) return 'showcase';
        if (path.includes('faq')) return 'faq';
        if (path.includes('labs')) return 'labs';
        if (path.includes('fleet')) return 'fleet';
        if (path.includes('audit')) return 'audit';
        if (path.includes('benchmark')) return 'benchmark';
        if (path.includes('portals')) return 'portals';
        if (path.includes('about')) return 'about';
        if (path.includes('signup')) return 'signup';
        if (path.includes('ghostdns')) return 'ghostdns';
        if (path.includes('stealthbridge')) return 'stealthbridge';
        return 'index';
    }

    function getContextualQuip() {
        const viewportMid = window.innerHeight * 0.45;
        const sectionIds = Object.keys(SECTION_QUIPS);
        for (let i = 0; i < sectionIds.length; i++) {
            const el = document.getElementById(sectionIds[i]);
            if (!el) continue;
            const rect = el.getBoundingClientRect();
            if (rect.top <= viewportMid && rect.bottom >= viewportMid) {
                if (Math.random() < 0.7) {
                    return SECTION_QUIPS[sectionIds[i]];
                }
                break;
            }
        }
        const pagePool = PAGE_QUIPS[detectOrbitPageKey()] || [];
        const combined = pagePool.length > 0 ? pagePool.concat(QUIPS.slice(0, 4)) : QUIPS;
        return combined[Math.floor(Math.random() * combined.length)];
    }

    const copilot = {
        state: 'docked', // 'docked' | 'floating' | 'laser' | 'patrol' | 'tour' | 'treats'
        mood: 'normal', // 'normal' | 'happy' | 'radar' | 'alert' | 'sleeping'
        moodTimer: null,
        idleSleepTimer: null,
        x: window.innerWidth - 180,
        y: window.innerHeight - 140,
        vx: 0,
        vy: 0,
        rot: 0,
        bobAngle: 0,
        tourTargetX: window.innerWidth - 220,
        tourTargetY: 190,
        tourTargetEl: null,
        tourSteps: null,
        isDragging: false,
        dragStartX: 0,
        dragStartY: 0,
        lastX: 0,
        lastY: 0,
        dragVx: 0,
        dragVy: 0,
        mouseX: window.innerWidth / 2,
        mouseY: window.innerHeight / 2,
        laserActive: false,
        patrolActive: false,
        patrolThreats: [],
        patrolScore: 0,
        treatsActive: false,
        treatsList: [],
        treatsScore: 0,
        treatsCount: 0,
        speechTimer: null,
        sparks: []
    };

    let copilotEl = null;
    let dockEl = null;
    let laserDotEl = null;
    let fxCanvas = null;
    let fxCtx = null;

    function createAstroCatCopilot() {
        if (document.getElementById("astro-cat-copilot")) return;

        // 1. Effects Canvas for thruster sparks, lasers, and score popups
        fxCanvas = document.createElement("canvas");
        fxCanvas.id = "astro-fx-canvas";
        fxCanvas.style.cssText = "position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; pointer-events: none; z-index: 99980;";
        document.body.appendChild(fxCanvas);
        resizeFxCanvas();
        window.addEventListener("resize", resizeFxCanvas);

        // 2. Laser Target Reticle
        laserDotEl = document.createElement("div");
        laserDotEl.id = "astro-laser-dot";
        laserDotEl.className = "hidden";
        laserDotEl.innerHTML = `
            <div class="laser-ring"></div>
            <div class="laser-core"></div>
            <div class="laser-hint-pill">CLICK / ESC TO STOP</div>
        `;
        document.body.appendChild(laserDotEl);

        // 2b. Floating Video Recorder Pill for X Clips
        const recBannerEl = document.createElement("div");
        recBannerEl.id = "orbit-rec-banner";
        recBannerEl.className = "fixed top-20 left-1/2 -translate-x-1/2 px-3.5 py-2 rounded-full bg-slate-950/95 border border-rose-500/60 text-slate-100 font-mono text-xs flex items-center gap-3 shadow-2xl backdrop-blur-md hidden";
        recBannerEl.style.cssText = "z-index: 999999 !important;";
        recBannerEl.innerHTML = `
            <span class="flex items-center gap-2">
                <span class="w-2 h-2 rounded-full bg-rose-500 animate-pulse"></span>
                <span class="font-semibold text-rose-300 tracking-wide">REC</span>
                <span id="orbit-rec-timer" class="px-1.5 py-0.5 rounded bg-slate-900 text-white font-bold text-[11px] tabular-nums">00:00</span>
            </span>
            <button type="button" id="orbit-rec-finish-btn" class="px-3 py-1 rounded-full bg-rose-500 hover:bg-rose-400 text-slate-950 font-bold text-[11px] transition-colors cursor-pointer">
                Stop &amp; Preview
            </button>
        `;
        document.body.appendChild(recBannerEl);

        // 2c. Guided Tour Tactical Spotlight Overlay
        const spotlightEl = document.createElement("div");
        spotlightEl.id = "astro-tour-spotlight";
        spotlightEl.className = "astro-tour-spotlight hidden";
        spotlightEl.setAttribute("aria-hidden", "true");
        spotlightEl.innerHTML = `
            <span class="spotlight-corner tl"></span>
            <span class="spotlight-corner tr"></span>
            <span class="spotlight-corner bl"></span>
            <span class="spotlight-corner br"></span>
            <span id="astro-spotlight-label" class="spotlight-label">TARGET LOCKED</span>
        `;
        document.body.appendChild(spotlightEl);

        // 3. Independent Fixed Viewport Speech Bubble (Never tilts with cat, never clips off-screen)
        const bubbleEl = document.createElement("div");
        bubbleEl.id = "astro-speech-bubble";
        bubbleEl.className = "astro-bubble hidden";
        bubbleEl.innerHTML = `
            <div id="astro-bubble-tail" class="astro-bubble-tail-down"></div>
            <div id="tour-progress-track" class="tour-progress-track hidden"><div id="tour-progress-bar" class="tour-progress-bar" style="width:0%"></div></div>
            <div class="astro-bubble-header">
                <span class="astro-bubble-title" id="astro-bubble-title">ASTRO-CAT // COMMS</span>
                <button id="astro-bubble-close" class="astro-bubble-close" title="Dismiss">✕</button>
            </div>
            <div id="astro-bubble-text" class="astro-bubble-text">Mission ready! Toss me into zero-G! 🐾</div>
            <div id="astro-reaction-controls" class="hidden mt-2 pt-1.5 border-t border-emerald-500/30 flex items-center justify-between gap-2">
                <button type="button" id="bubble-decode-finding-btn" data-term="dmarc" class="w-full px-2.5 py-1.5 rounded bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/50 text-cyan-200 font-mono text-[10px] font-bold cursor-pointer transition-all">📖 Decode Finding</button>
            </div>
            <div id="astro-tour-controls" class="hidden mt-2 pt-1.5 border-t border-emerald-500/30 flex flex-col gap-1.5">
                <div class="flex items-center justify-between gap-2">
                    <div id="tour-step-pips" class="flex items-center gap-1.5"></div>
                    <div class="flex items-center gap-2">
                        <span id="tour-kbd-hint" class="tour-kbd-hint">← / → · ESC</span>
                        <span id="tour-step-counter" class="text-[9px] font-mono text-slate-400">1/7</span>
                    </div>
                </div>
                <div class="flex items-center justify-between gap-1.5">
                    <button type="button" id="tour-prev-btn" class="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-slate-200 font-mono text-[10px] font-bold cursor-pointer transition-all">← Back</button>
                    <button type="button" id="tour-next-btn" class="flex-1 px-2.5 py-1 rounded bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-mono text-[10px] font-bold cursor-pointer transition-all shadow-sm">Next ➔</button>
                    <button type="button" id="tour-exit-btn" class="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-[10px] cursor-pointer transition-all">✕ Exit</button>
                </div>
                <a id="tour-action-btn" href="#" class="hidden w-full px-2.5 py-1.5 rounded bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/60 text-cyan-200 font-mono text-[10px] font-bold text-center transition-all">Continue in Security Labs →</a>
            </div>
            <div id="astro-clip-controls" class="hidden mt-2.5 pt-2 border-t border-emerald-500/30 flex flex-col gap-1.5">
                <div class="flex items-center gap-1.5">
                    <button type="button" id="bubble-share-btn" class="flex-1 min-h-[34px] px-2 py-1 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-mono font-bold text-[10px] uppercase cursor-pointer flex items-center justify-center gap-1 shadow-sm active:scale-95 transition-all">
                        <span>📱 Share</span>
                    </button>
                    <a id="bubble-dl-btn" href="#" download="" class="flex-1 min-h-[34px] px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-emerald-400 border border-emerald-500/40 font-mono font-bold text-[10px] uppercase cursor-pointer flex items-center justify-center gap-1 active:scale-95 transition-all text-center">
                        <span>⬇️ Save</span>
                    </a>
                </div>
                <a id="bubble-x-btn" href="#" target="_blank" rel="noopener noreferrer" class="w-full min-h-[30px] px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-white border border-slate-700 font-mono font-bold text-[10px] uppercase cursor-pointer flex items-center justify-center gap-1 active:scale-95 transition-all text-center">
                    <span>𝕏 Post on X</span>
                </a>
            </div>
        `;
        document.body.appendChild(bubbleEl);

        // 4. Floating Zero-G Astro-Cat Element
        copilotEl = document.createElement("div");
        copilotEl.id = "astro-cat-copilot";
        copilotEl.className = "astro-cat-wrapper hidden";
        copilotEl.innerHTML = `
            <!-- Cat Figure Body (handles zero-G tilt & backflip) -->
            <div id="astro-cat-body" class="astro-cat-body" title="Click to Pet • Drag to Toss!">
                ${getAstroCatSVG(64)}
            </div>

            <!-- Floating Action HUD Menu (stays upright and readable) -->
            <div id="astro-cat-hud" class="astro-hud">
                <button type="button" id="hud-pet-btn" class="astro-hud-btn" title="Pet Astro-Cat">🐾 Pet</button>
                <button type="button" id="hud-tour-btn" class="astro-hud-btn" title="Guided Tour of Orbit Security">🗺️ Tour</button>
                <button type="button" id="hud-treats-btn" class="astro-hud-btn" title="Feed Cosmic Treats">🐟 Treats</button>
                <button type="button" id="hud-laser-btn" class="astro-hud-btn" title="Laser Chase Mode">🎯 Laser</button>
                <button type="button" id="hud-patrol-btn" class="astro-hud-btn" title="Threat Patrol Mini-Game">👾 Patrol</button>
                <button type="button" id="hud-rec-btn" class="astro-hud-btn" title="Record Clip for X">📹 Clip</button>
                <button type="button" id="hud-decode-btn" class="astro-hud-btn" title="Security Dictionary">📖 Decode</button>
                <button type="button" id="hud-dock-btn" class="astro-hud-btn" title="Park into Corner Space Station">🛰️ Station</button>
            </div>
        `;
        document.body.appendChild(copilotEl);

        // 5. Corner Orbital Space Station Dock
        dockEl = document.createElement("div");
        dockEl.id = "simple-cat-dock";
        dockEl.className = "fixed bottom-4 right-4 sm:bottom-6 sm:right-6 z-45 flex items-center gap-2";
        dockEl.innerHTML = `
            <div id="space-station-pod" class="relative group cursor-pointer flex items-center justify-center p-1 rounded-2xl bg-slate-950/90 border-2 border-emerald-500 shadow-[0_0_25px_rgba(16,185,129,0.35)] hover:border-emerald-400 hover:shadow-[0_0_35px_rgba(16,185,129,0.55)] transition-all backdrop-blur-md" style="box-shadow: 4px 4px 0px #064e3b;" title="Astro-Cat Orbital Space Station">
                <div id="dock-avatar-btn" class="relative flex-shrink-0 cursor-pointer min-w-[56px] min-h-[48px] flex items-center justify-center">
                    ${getSpaceStationSVG(76, 56)}
                    <span id="station-zzz" class="station-zzz hidden" aria-hidden="true">zZz</span>
                </div>
                <span id="station-beacon-led" class="absolute -top-1.5 -right-1 flex h-3 w-3 pointer-events-none">
                    <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                    <span class="relative inline-flex rounded-full h-3 w-3 bg-emerald-500 border border-slate-950"></span>
                </span>
            </div>

            <div id="desktop-station-deck" class="hidden sm:flex flex-col text-left px-3 py-2 bg-slate-950/90 border-2 border-emerald-500 rounded-xl shadow-[0_0_20px_rgba(16,185,129,0.25)] backdrop-blur-md" style="box-shadow: 3px 3px 0px #064e3b;">
                <div class="flex items-center justify-between gap-3">
                    <div class="flex items-center gap-1.5">
                        <span class="text-[9px] font-arcade text-emerald-400 tracking-wider">ORBIT L4 STATION</span>
                        <span id="station-status-pill" class="text-[8px] font-mono px-1 py-0.2 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">DOCK OCCUPIED</span>
                    </div>
                </div>
                <div class="flex items-center gap-2 mt-1 flex-wrap">
                    <button type="button" id="dock-launch-btn" class="text-[10px] font-mono font-bold text-emerald-400 hover:text-emerald-300 hover:underline flex items-center gap-0.5 cursor-pointer" title="Launch Astro-Cat into Zero-G physics flight">
                        <span>🚀 Fly</span>
                    </button>
                    <span class="text-slate-600 text-[10px]">•</span>
                    <button type="button" id="dock-tour-btn" class="text-[10px] font-mono font-bold text-amber-400 hover:text-amber-300 hover:underline flex items-center gap-0.5 cursor-pointer" title="Guided tour of Orbit Security features">
                        <span>🗺️ Tour</span>
                    </button>
                    <span class="text-slate-600 text-[10px]">•</span>
                    <button type="button" id="dock-treats-btn" class="text-[10px] font-mono font-bold text-pink-400 hover:text-pink-300 hover:underline flex items-center gap-0.5 cursor-pointer" title="Tap screen to drop fish treats!">
                        <span>🐟 Treats</span>
                    </button>
                    <span class="text-slate-600 text-[10px]">•</span>
                    <button type="button" id="dock-decode-btn" class="text-[10px] font-mono text-slate-300 hover:text-white hover:underline cursor-pointer" title="Open Security Term Decoder">
                        <span>📖 Jargon</span>
                    </button>
                    <span class="text-slate-600 text-[10px]">•</span>
                    <button type="button" id="dock-rec-btn" class="text-[10px] font-mono font-bold text-cyan-400 hover:text-cyan-300 hover:underline cursor-pointer flex items-center gap-1" title="Record 60fps gameplay clip directly for X (Twitter)">
                        <span>📹 Clip</span>
                    </button>
                    <span class="text-slate-600 text-[10px]">•</span>
                    <button type="button" id="dock-arcade-btn" class="text-[10px] font-mono font-bold text-red-400 hover:text-red-300 hover:underline flex items-center gap-0.5 cursor-pointer" title="Launch Arcade Perimeter Defense Mode">
                        <span>🛡️ Defense</span>
                    </button>
                    <span class="text-slate-600 text-[10px]">•</span>
                    <button type="button" id="dock-audio-btn" class="text-[10px] font-mono font-bold text-slate-400 hover:text-emerald-300 hover:underline flex items-center gap-0.5 cursor-pointer" title="Toggle 8-Bit Audio SFX">
                        <span>🔊 SFX</span>
                    </button>
                    <span class="text-slate-600 text-[10px]">•</span>
                    <button type="button" id="dock-deck-btn" aria-expanded="false" aria-controls="station-touch-drawer" class="text-[10px] font-mono font-bold text-cyan-300 hover:text-cyan-200 hover:underline flex items-center gap-0.5 cursor-pointer" title="Toggle Command Deck (CRT Scanlines & Keyboard Shortcuts)">
                        <span>⚙️ Deck</span>
                    </button>
                    <button type="button" id="dock-laser-stop-btn" class="hidden text-[10px] font-mono font-bold text-rose-400 hover:text-rose-300 hover:underline cursor-pointer animate-pulse ml-0.5">
                        <span>🛑 Stop Laser</span>
                    </button>
                </div>
            </div>
        `;
        document.body.appendChild(dockEl);

        // 6. Expandable Glassmorphic Command Deck Drawer (Desktop + Mobile, pops up above dock)
        const touchDrawerEl = document.createElement("div");
        touchDrawerEl.id = "station-touch-drawer";
        touchDrawerEl.className = "hidden fixed bottom-24 right-4 sm:right-6 rounded-2xl p-4 z-50 flex flex-col gap-3 backdrop-blur-2xl overflow-y-auto";
        touchDrawerEl.style.cssText = "width: min(356px, calc(100vw - 24px)); max-width: 356px; background: linear-gradient(180deg, rgba(15, 23, 42, 0.92) 0%, rgba(6, 10, 22, 0.97) 100%); border: 1.5px solid rgba(16, 185, 129, 0.55); box-shadow: inset 0 1px 1px rgba(255,255,255,0.12), 0 20px 45px -12px rgba(0,0,0,0.85), 0 0 30px rgba(16,185,129,0.28); bottom: max(96px, calc(env(safe-area-inset-bottom, 16px) + 80px)); right: max(12px, env(safe-area-inset-right, 16px)); max-height: calc(100dvh - 120px);";
        touchDrawerEl.innerHTML = `
            <div class="flex items-center justify-between pb-2 border-b border-slate-800/90">
                <div class="flex items-center gap-2">
                    <span class="text-lg">🛰️</span>
                    <div>
                        <div class="text-[10px] font-arcade text-emerald-400 tracking-wider">ORBIT L4 COMMAND DECK</div>
                        <div class="text-[9px] font-mono text-slate-400">ASTRO-CAT &amp; VISUAL CONTROLS</div>
                    </div>
                </div>
                <button type="button" id="touch-drawer-close" class="text-slate-400 hover:text-white font-arcade text-xs min-w-[36px] min-h-[36px] flex items-center justify-center rounded-lg border border-slate-700 bg-slate-900 cursor-pointer">✕</button>
            </div>
            
            <div class="grid grid-cols-2 gap-2 text-xs font-mono">
                <button type="button" id="touch-launch-btn" class="min-h-[46px] px-3 py-2.5 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-300 font-bold flex items-center justify-center gap-1.5 cursor-pointer transition-all active:scale-95">
                    <span>🚀 Fly Free</span>
                </button>
                <button type="button" id="touch-tour-btn" class="min-h-[46px] px-3 py-2.5 rounded-xl bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-300 font-bold flex items-center justify-center gap-1.5 cursor-pointer transition-all active:scale-95">
                    <span>🗺️ Tour Site</span>
                </button>
                <button type="button" id="touch-treats-btn" class="min-h-[46px] px-3 py-2.5 rounded-xl bg-pink-500/15 hover:bg-pink-500/25 border border-pink-500/40 text-pink-300 font-bold flex items-center justify-center gap-1.5 cursor-pointer transition-all active:scale-95">
                    <span>🐟 Treats</span>
                </button>
                <button type="button" id="touch-pet-btn" class="min-h-[46px] px-3 py-2.5 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 font-bold flex items-center justify-center gap-1.5 cursor-pointer transition-all active:scale-95">
                    <span>🐾 Pet Cat</span>
                </button>
                <button type="button" id="touch-patrol-btn" class="min-h-[46px] px-3 py-2.5 rounded-xl bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/40 text-purple-300 font-bold flex items-center justify-center gap-1.5 cursor-pointer transition-all active:scale-95">
                    <span>👾 Patrol</span>
                </button>
                <button type="button" id="touch-decode-btn" class="min-h-[46px] px-3 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-200 font-bold flex items-center justify-center gap-1.5 cursor-pointer transition-all active:scale-95">
                    <span>📖 Jargon</span>
                </button>
                <button type="button" id="touch-arcade-btn" class="min-h-[46px] px-3 py-2.5 rounded-xl bg-red-500/15 hover:bg-red-500/25 border border-red-500/40 text-red-300 font-bold flex items-center justify-center gap-1.5 cursor-pointer transition-all active:scale-95">
                    <span>🛡️ Defense</span>
                </button>
                <button type="button" id="touch-audio-btn" class="min-h-[46px] px-3 py-2.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 font-bold flex items-center justify-center gap-1.5 cursor-pointer transition-all active:scale-95">
                    <span>🔊 Audio: ON</span>
                </button>
                <button type="button" id="touch-rec-btn" class="col-span-2 min-h-[46px] px-3 py-2.5 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/50 text-rose-300 font-bold flex items-center justify-center gap-1.5 cursor-pointer transition-all active:scale-95">
                    <span>📹 Record Clip for X</span>
                </button>
            </div>

            <div id="command-deck-controls" class="pt-2.5 border-t border-slate-800/90 space-y-2.5">
                <div class="flex items-center gap-2.5 p-2 rounded-xl bg-slate-950/75 border border-slate-800/90">
                    <canvas id="crt-arcade-shader-canvas" width="160" height="44" class="rounded-lg border border-emerald-500/40 bg-slate-950 flex-shrink-0"></canvas>
                    <div class="min-w-0 flex-1">
                        <div class="text-[10px] font-bold text-white leading-tight">32-Bit CRT Scanlines</div>
                        <span id="crtShaderStatusBadge" class="inline-block mt-1 px-1.5 py-0.5 rounded bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 font-mono text-[9px] leading-tight">ACTIVE // PHOSPHOR SCANLINES ON</span>
                    </div>
                </div>
                <button type="button" id="crtShaderToggleBtn" aria-pressed="true" class="w-full min-h-[46px] px-3 py-2 rounded-xl bg-slate-900/90 hover:bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 font-mono text-xs font-bold flex items-center justify-center gap-2 cursor-pointer transition-all active:scale-95">
                    Disable CRT Scanlines
                </button>
                <button type="button" id="cmd-shortcuts-btn" class="w-full min-h-[46px] px-3 py-2 rounded-xl bg-slate-900/90 hover:bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 font-mono text-xs font-bold flex items-center justify-between cursor-pointer transition-all active:scale-95">
                    <span class="flex items-center gap-2"><span>⌨️</span><span>Keyboard Shortcuts</span></span>
                    <kbd class="px-1.5 py-0.5 rounded bg-slate-950 border border-emerald-500/40 text-[10px] text-emerald-400">[?]</kbd>
                </button>
            </div>
        `;
        document.body.appendChild(touchDrawerEl);

        bindCopilotEvents();
        startCopilotAnimation();
    }

    function resizeFxCanvas() {
        if (!fxCanvas) return;
        fxCanvas.width = window.innerWidth;
        fxCanvas.height = window.innerHeight;
        fxCtx = fxCanvas.getContext('2d');
    }

    function bindCopilotEvents() {
        // Space Station Pod click
        const stationPod = document.getElementById("space-station-pod");
        if (stationPod) {
            stationPod.addEventListener("click", (e) => {
                e.stopPropagation();
                if (window.innerWidth < 640) {
                    toggleTouchDrawer();
                } else {
                    if (copilot.state === 'docked') {
                        if (e.target.closest('.station-cat-pilot, circle')) {
                            petStationCat();
                        } else {
                            launchAstroCatIntoZeroG();
                        }
                    } else {
                        dockAstroCat();
                    }
                }
            });
        }

        const dockAvatar = document.getElementById("dock-avatar-btn");
        if (dockAvatar) {
            dockAvatar.addEventListener("click", (e) => {
                e.stopPropagation();
                if (window.innerWidth < 640) {
                    toggleTouchDrawer();
                } else {
                    if (copilot.state === 'docked') {
                        petStationCat();
                    } else {
                        dockAstroCat();
                    }
                }
            });
        }

        // Touch Drawer Buttons (Mobile Ergonomics)
        const touchClose = document.getElementById("touch-drawer-close");
        if (touchClose) {
            touchClose.addEventListener("click", (e) => {
                e.stopPropagation();
                closeTouchDrawer();
            });
        }
        const touchLaunch = document.getElementById("touch-launch-btn");
        if (touchLaunch) {
            touchLaunch.addEventListener("click", () => {
                closeTouchDrawer();
                launchAstroCatIntoZeroG();
            });
        }
        const touchTour = document.getElementById("touch-tour-btn");
        if (touchTour) {
            touchTour.addEventListener("click", () => {
                closeTouchDrawer();
                startSiteTour();
            });
        }
        const touchTreats = document.getElementById("touch-treats-btn");
        if (touchTreats) {
            touchTreats.addEventListener("click", () => {
                closeTouchDrawer();
                toggleTreatsGame();
            });
        }
        const touchPet = document.getElementById("touch-pet-btn");
        if (touchPet) {
            touchPet.addEventListener("click", () => {
                closeTouchDrawer();
                if (copilot.state === 'docked') {
                    petStationCat();
                } else {
                    petAstroCat();
                }
            });
        }
        const touchPatrol = document.getElementById("touch-patrol-btn");
        if (touchPatrol) {
            touchPatrol.addEventListener("click", () => {
                closeTouchDrawer();
                if (copilot.state === 'docked') launchAstroCatIntoZeroG();
                startSpacePatrol();
            });
        }
        const touchDecode = document.getElementById("touch-decode-btn");
        if (touchDecode) {
            touchDecode.addEventListener("click", () => {
                closeTouchDrawer();
                showSimpleCatDialog("dmarc");
            });
        }
        const touchArcade = document.getElementById("touch-arcade-btn");
        if (touchArcade) {
            touchArcade.addEventListener("click", () => {
                closeTouchDrawer();
                startArcadeDefenseMode();
            });
        }
        const touchAudio = document.getElementById("touch-audio-btn");
        if (touchAudio) {
            touchAudio.addEventListener("click", () => {
                toggleSound();
            });
        }
        const touchRec = document.getElementById("touch-rec-btn");
        if (touchRec) {
            touchRec.addEventListener("click", () => {
                closeTouchDrawer();
                toggleScreenRecording();
            });
        }

        // Close touch drawer on outside pointerdown
        window.addEventListener("pointerdown", (e) => {
            if (!e.target.closest('#station-touch-drawer') && !e.target.closest('#space-station-pod') && !e.target.closest('#dock-deck-btn')) {
                closeTouchDrawer();
            }
        });

        // Desktop Dock buttons
        const dockDeck = document.getElementById("dock-deck-btn");
        if (dockDeck) {
            dockDeck.addEventListener("click", (e) => {
                e.stopPropagation();
                toggleTouchDrawer();
            });
        }
        const crtToggle = document.getElementById("crtShaderToggleBtn");
        if (crtToggle) {
            crtToggle.addEventListener("click", (e) => {
                e.stopPropagation();
                toggleCommandDeckCrt();
            });
        }
        const cmdShortcuts = document.getElementById("cmd-shortcuts-btn");
        if (cmdShortcuts) {
            cmdShortcuts.addEventListener("click", (e) => {
                e.stopPropagation();
                closeTouchDrawer();
                openCommandDeckShortcuts();
            });
        }
        const dockLaunch = document.getElementById("dock-launch-btn");
        if (dockLaunch) {
            dockLaunch.addEventListener("click", () => {
                launchAstroCatIntoZeroG();
            });
        }
        const dockTour = document.getElementById("dock-tour-btn");
        if (dockTour) {
            dockTour.addEventListener("click", () => {
                startSiteTour();
            });
        }
        const dockTreats = document.getElementById("dock-treats-btn");
        if (dockTreats) {
            dockTreats.addEventListener("click", () => {
                toggleTreatsGame();
            });
        }
        const dockArcade = document.getElementById("dock-arcade-btn");
        if (dockArcade) {
            dockArcade.addEventListener("click", () => {
                startArcadeDefenseMode();
            });
        }
        const dockAudio = document.getElementById("dock-audio-btn");
        if (dockAudio) {
            dockAudio.addEventListener("click", () => {
                toggleSound();
            });
        }
        const dockDecode = document.getElementById("dock-decode-btn");
        if (dockDecode) {
            dockDecode.addEventListener("click", () => {
                showSimpleCatDialog("dmarc");
            });
        }

        // Copilot HUD buttons
        const hudPet = document.getElementById("hud-pet-btn");
        if (hudPet) {
            hudPet.addEventListener("click", (e) => {
                e.stopPropagation();
                petAstroCat();
            });
        }
        const hudTour = document.getElementById("hud-tour-btn");
        if (hudTour) {
            hudTour.addEventListener("click", (e) => {
                e.stopPropagation();
                startSiteTour();
            });
        }
        const hudTreats = document.getElementById("hud-treats-btn");
        if (hudTreats) {
            hudTreats.addEventListener("click", (e) => {
                e.stopPropagation();
                toggleTreatsGame();
            });
        }
        const hudLaser = document.getElementById("hud-laser-btn");
        if (hudLaser) {
            hudLaser.addEventListener("click", (e) => {
                e.stopPropagation();
                toggleLaserChase();
            });
        }
        const hudPatrol = document.getElementById("hud-patrol-btn");
        if (hudPatrol) {
            hudPatrol.addEventListener("click", (e) => {
                e.stopPropagation();
                startSpacePatrol();
            });
        }
        const hudRec = document.getElementById("hud-rec-btn");
        if (hudRec) {
            hudRec.addEventListener("click", (e) => {
                e.stopPropagation();
                toggleScreenRecording();
            });
        }
        const hudDecode = document.getElementById("hud-decode-btn");
        if (hudDecode) {
            hudDecode.addEventListener("click", (e) => {
                e.stopPropagation();
                showSimpleCatDialog("dmarc");
            });
        }
        const hudDock = document.getElementById("hud-dock-btn");
        if (hudDock) {
            hudDock.addEventListener("click", (e) => {
                e.stopPropagation();
                dockAstroCat();
            });
        }

        // Tour speech bubble buttons
        const tourPrevBtn = document.getElementById("tour-prev-btn");
        if (tourPrevBtn) {
            tourPrevBtn.addEventListener("click", (e) => {
                e.stopPropagation();
                prevTourStep();
            });
        }
        const tourNextBtn = document.getElementById("tour-next-btn");
        if (tourNextBtn) {
            tourNextBtn.addEventListener("click", (e) => {
                e.stopPropagation();
                nextTourStep();
            });
        }
        const tourExitBtn = document.getElementById("tour-exit-btn");
        if (tourExitBtn) {
            tourExitBtn.addEventListener("click", (e) => {
                e.stopPropagation();
                exitSiteTour();
            });
        }
        const decodeFindingBtn = document.getElementById("bubble-decode-finding-btn");
        if (decodeFindingBtn) {
            decodeFindingBtn.addEventListener("click", (e) => {
                e.stopPropagation();
                const term = decodeFindingBtn.getAttribute("data-term") || "dmarc";
                hideSpeechBubble();
                showSimpleCatDialog(term);
            });
        }

        const bubbleClose = document.getElementById("astro-bubble-close");
        if (bubbleClose) {
            bubbleClose.addEventListener("click", (e) => {
                e.stopPropagation();
                if (copilot.state === 'tour') {
                    exitSiteTour();
                    return;
                }
                hideSpeechBubble();
            });
        }

        const bubbleEl = document.getElementById("astro-speech-bubble");
        if (bubbleEl) {
            bubbleEl.addEventListener("mouseenter", () => {
                clearTimeout(copilot.speechTimer);
            });
            bubbleEl.addEventListener("mouseleave", () => {
                if (copilot.state === 'tour') return;
                clearTimeout(copilot.speechTimer);
                copilot.speechTimer = setTimeout(() => {
                    hideSpeechBubble();
                }, 3500);
            });
        }

        // Rec Clip for X button
        const dockRecBtn = document.getElementById("dock-rec-btn");
        if (dockRecBtn) {
            dockRecBtn.addEventListener("click", () => {
                toggleScreenRecording();
            });
        }

        // Dock Stop Laser button
        const dockLaserStopBtn = document.getElementById("dock-laser-stop-btn");
        if (dockLaserStopBtn) {
            dockLaserStopBtn.addEventListener("click", (e) => {
                e.stopPropagation();
                stopLaserChase();
            });
        }

        // Finish recording button on banner
        const recFinishBtn = document.getElementById("orbit-rec-finish-btn");
        if (recFinishBtn) {
            recFinishBtn.addEventListener("click", () => {
                stopScreenRecording();
            });
        }

        // Click ANYWHERE to disengage laser chase easily! Or drop Cosmic Treats when active!
        window.addEventListener("pointerdown", (e) => {
            if (copilot.laserActive) {
                if (!e.target.closest('#hud-laser-btn') && !e.target.closest('#dock-laser-stop-btn') && !e.target.closest('#simple-cat-modal')) {
                    stopLaserChase();
                }
            }
            if (copilot.treatsActive) {
                if (!e.target.closest('button, a, input, select, textarea, #astro-cat-hud, #station-touch-drawer, #simple-cat-modal, #pdfFlipbookModal, #astro-speech-bubble, #simple-cat-dock, #cat-avatar-box')) {
                    dropCosmicTreat(e.clientX, e.clientY);
                }
            }
        }, true);

        // Escape / L / Tour Arrow key bindings + Idle wake tracking
        window.addEventListener("pointerdown", () => resetIdleSleepTimer(), { passive: true });
        window.addEventListener("keydown", (e) => {
            resetIdleSleepTimer();
            const activeTag = document.activeElement?.tagName;
            const inEditable = ['INPUT', 'TEXTAREA', 'SELECT'].includes(activeTag);
            if (e.key === "Escape" || e.key === "l" || e.key === "L") {
                if (copilot.laserActive) {
                    stopLaserChase();
                }
            }
            if (copilot.state === 'tour' && !inEditable) {
                if (e.key === "ArrowRight") {
                    e.preventDefault();
                    nextTourStep();
                    return;
                }
                if (e.key === "Enter" && !['A', 'BUTTON'].includes(activeTag)) {
                    e.preventDefault();
                    nextTourStep();
                    return;
                }
                if (e.key === "ArrowLeft") {
                    e.preventDefault();
                    prevTourStep();
                    return;
                }
            }
            if (e.key === "Escape") {
                if (copilot.state === 'tour') {
                    exitSiteTour();
                }
                if (copilot.treatsActive) {
                    stopTreatsGame();
                }
                closeTouchDrawer();
            }
        });

        // Pointer Drag & Toss Controls
        const catBody = document.getElementById("astro-cat-body");

        catBody.addEventListener("pointerdown", (e) => {
            if (copilot.state === 'docked') return;
            copilot.isDragging = true;
            catBody.setPointerCapture(e.pointerId);
            copilot.dragStartX = e.clientX;
            copilot.dragStartY = e.clientY;
            copilot.lastX = e.clientX;
            copilot.lastY = e.clientY;
            copilot.dragVx = 0;
            copilot.dragVy = 0;
            copilot.vx = 0;
            copilot.vy = 0;
            copilotEl.classList.add("grabbing");
            playThruster();
        });

        window.addEventListener("pointermove", (e) => {
            copilot.mouseX = e.clientX;
            copilot.mouseY = e.clientY;

            // Move Laser Reticle if active
            if (copilot.laserActive && laserDotEl) {
                laserDotEl.style.transform = `translate(${e.clientX - 12}px, ${e.clientY - 12}px)`;
            }

            if (!copilot.isDragging) return;

            const dx = e.clientX - copilot.lastX;
            const dy = e.clientY - copilot.lastY;
            copilot.dragVx = dx;
            copilot.dragVy = dy;
            copilot.x += dx;
            copilot.y += dy;
            copilot.lastX = e.clientX;
            copilot.lastY = e.clientY;

            // Emit dragging spark particles
            spawnSparks(copilot.x + 32, copilot.y + 54, 1, '#38bdf8');
        });

        const endDrag = (e) => {
            if (!copilot.isDragging) return;
            copilot.isDragging = false;
            copilotEl.classList.remove("grabbing");

            const totalDragDist = Math.hypot(e.clientX - copilot.dragStartX, e.clientY - copilot.dragStartY);

            if (totalDragDist < 5) {
                // Treated as click / pet!
                petAstroCat();
            } else {
                // Toss with momentum!
                copilot.vx = Math.max(-18, Math.min(18, copilot.dragVx * 0.9));
                copilot.vy = Math.max(-18, Math.min(18, copilot.dragVy * 0.9));
                copilot.rot += (copilot.dragVx * 3);
                playThruster();
                spawnSparks(copilot.x + 32, copilot.y + 54, 8, '#f59e0b');
            }
        };

        window.addEventListener("pointerup", endDrag);
        window.addEventListener("pointercancel", endDrag);
    }

    function launchAstroCatIntoZeroG() {
        copilot.state = 'floating';
        dockEl.classList.add("opacity-50", "hover:opacity-100");
        copilotEl.classList.remove("hidden");

        const statusPill = document.getElementById("station-status-pill");
        if (statusPill) {
            statusPill.textContent = "DOCK EMPTY";
            statusPill.className = "text-[8px] font-mono px-1 py-0.2 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30";
        }
        
        // Spawn smoothly above dock
        copilot.x = window.innerWidth - 180;
        copilot.y = window.innerHeight - 240;
        copilot.vx = -4.5;
        copilot.vy = -3.5;
        copilot.rot = -10;

        playPowerUp();
        playThruster();
        spawnSparks(copilot.x + 32, copilot.y + 54, 12, '#38bdf8');
        showSpeechBubble("Thrusters engaged! Drag & toss me around the screen! 🐾", 7500, false, "ASTRO-CAT // ZERO-G LAUNCH");
    }

    function dockAstroCat() {
        clearActiveGameModes();
        copilot.state = 'docked';

        const statusPill = document.getElementById("station-status-pill");
        if (statusPill) {
            statusPill.textContent = "DOCK OCCUPIED";
            statusPill.className = "text-[8px] font-mono px-1 py-0.2 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30";
        }

        hideSpeechBubble();

        playBoing();
        copilotEl.classList.add("hidden");
        dockEl.classList.remove("opacity-50");
        setVisorMood('normal');
        resetIdleSleepTimer();
    }

    function setVisorMood(mood = 'normal', revertMs = 0) {
        const valid = ['normal', 'happy', 'radar', 'alert', 'sleeping'];
        const nextMood = valid.includes(mood) ? mood : 'normal';
        copilot.mood = nextMood;
        clearTimeout(copilot.moodTimer);
        if (copilotEl) {
            copilotEl.setAttribute('data-mood', nextMood);
        }
        const pod = document.getElementById("space-station-pod");
        if (pod) {
            pod.setAttribute('data-mood', nextMood);
        }
        const zzzEl = document.getElementById("station-zzz");
        if (zzzEl) {
            if (nextMood === 'sleeping' && copilot.state === 'docked') {
                zzzEl.classList.remove("hidden");
            } else {
                zzzEl.classList.add("hidden");
            }
        }
        if (revertMs > 0 && nextMood !== 'normal' && nextMood !== 'sleeping') {
            copilot.moodTimer = setTimeout(() => {
                setVisorMood('normal');
            }, revertMs);
        }
    }

    function resetIdleSleepTimer() {
        clearTimeout(copilot.idleSleepTimer);
        if (copilot.mood === 'sleeping') {
            setVisorMood('normal');
        }
        copilot.idleSleepTimer = setTimeout(() => {
            if (copilot.state === 'docked' && !document.hidden) {
                setVisorMood('sleeping');
            }
        }, 45000);
    }

    function petStationCat() {
        const pod = document.getElementById("space-station-pod");
        if (pod) {
            pod.style.transform = "scale(1.1)";
            setTimeout(() => { pod.style.transform = ""; }, 220);
            const rect = pod.getBoundingClientRect();
            spawnHearts(rect.left + 48, rect.top + 28, 4);
        }
        setVisorMood('happy', 2600);
        resetIdleSleepTimer();
        const isMeow = Math.random() > 0.4;
        if (isMeow) {
            playMeow();
        } else {
            playPurr();
        }
        showSpeechBubble(getContextualQuip(), 5500, false, "ORBIT STATION // COMMS");
    }

    function syncCommandDeckCrtUi() {
        const enabled = typeof localStorage !== "undefined" ? localStorage.getItem("orbit_crt_lines_enabled") !== "false" : true;
        if (document.body) {
            document.body.classList.toggle("crt-lines-disabled", !enabled);
        }
        const scanlinesEl = document.getElementById("retro-scanlines");
        if (scanlinesEl) {
            scanlinesEl.style.display = enabled ? "block" : "none";
        }
        const btn = document.getElementById("crtShaderToggleBtn");
        if (btn) {
            btn.setAttribute("aria-pressed", enabled ? "true" : "false");
            btn.textContent = enabled ? "Disable CRT Scanlines" : "Enable CRT Scanlines";
        }
        const badge = document.getElementById("crtShaderStatusBadge");
        if (badge) {
            badge.textContent = enabled ? "ACTIVE // PHOSPHOR SCANLINES ON" : "PAUSED // CLEAN MODE (LINES OFF)";
            badge.className = enabled
                ? "inline-block mt-1 px-2 py-0.5 rounded bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 font-mono text-[9px] truncate max-w-full"
                : "inline-block mt-1 px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-400 font-mono text-[9px] truncate max-w-full";
        }
        const canvas = document.getElementById("crt-arcade-shader-canvas");
        if (canvas && canvas.getContext && typeof window.initCrtArcadeShaderCanvas !== "function") {
            const ctx = canvas.getContext("2d");
            if (ctx) {
                ctx.fillStyle = "#020617";
                ctx.fillRect(0, 0, canvas.width, canvas.height);
                if (enabled) {
                    ctx.fillStyle = "rgba(16, 185, 129, 0.18)";
                    for (let y = 0; y < canvas.height; y += 3) {
                        ctx.fillRect(0, y, canvas.width, 1);
                    }
                    ctx.strokeStyle = "#10b981";
                    ctx.lineWidth = 1.5;
                    ctx.beginPath();
                    for (let x = 0; x < canvas.width; x += 4) {
                        const y = (canvas.height / 2) + Math.sin(x * 0.15) * 10;
                        if (x === 0) ctx.moveTo(x, y);
                        else ctx.lineTo(x, y);
                    }
                    ctx.stroke();
                }
            }
        }
    }

    function toggleCommandDeckCrt() {
        if (typeof window.toggleCrtArcadeShader === "function") {
            window.toggleCrtArcadeShader();
            syncCommandDeckCrtUi();
            return;
        }
        const currentlyEnabled = typeof localStorage !== "undefined" ? localStorage.getItem("orbit_crt_lines_enabled") !== "false" : true;
        const nextEnabled = !currentlyEnabled;
        try {
            localStorage.setItem("orbit_crt_lines_enabled", nextEnabled ? "true" : "false");
        } catch (e) {}
        playBlip();
        syncCommandDeckCrtUi();
    }

    function ensureKeyboardHudModal() {
        let modal = document.getElementById("keyboardHudModal");
        if (modal) return modal;
        modal = document.createElement("div");
        modal.id = "keyboardHudModal";
        modal.className = "fixed inset-0 hidden items-center justify-center p-4 transition-all";
        modal.style.cssText = "z-index: 999999 !important; background-color: rgba(4, 8, 18, 0.90); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px);";
        modal.setAttribute("aria-modal", "true");
        modal.setAttribute("role", "dialog");
        modal.setAttribute("aria-labelledby", "hudTitle");
        modal.innerHTML = `
            <div class="p-6 rounded-2xl max-w-lg w-full relative text-left" style="background: #0b1329; border: 2px solid rgba(16, 185, 129, 0.7); box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.95), 0 0 30px rgba(16, 185, 129, 0.25);">
                <div class="flex items-center justify-between pb-3 border-b border-emerald-500/30">
                    <div class="flex items-center gap-2">
                        <span class="text-xl">⌨️</span>
                        <h3 id="hudTitle" class="font-pixel text-emerald-400 text-sm tracking-wide">KEYBOARD COMMAND CENTER</h3>
                    </div>
                    <button type="button" id="fallbackHudCloseBtn" class="text-slate-400 hover:text-white font-arcade text-xs min-w-[48px] min-h-[48px] px-3 py-2 rounded bg-slate-900 border border-slate-700 cursor-pointer flex items-center justify-center" aria-label="Close modal">✕ ESC</button>
                </div>
                <div class="mt-4 grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs font-mono">
                    <div class="flex items-center justify-between p-2 rounded bg-slate-900/80 border border-slate-800"><span class="text-slate-300">Section Down</span><kbd class="px-2 py-0.5 rounded bg-slate-800 border border-emerald-500/40 text-emerald-300 font-bold">j</kbd></div>
                    <div class="flex items-center justify-between p-2 rounded bg-slate-900/80 border border-slate-800"><span class="text-slate-300">Section Up</span><kbd class="px-2 py-0.5 rounded bg-slate-800 border border-emerald-500/40 text-emerald-300 font-bold">k</kbd></div>
                    <div class="flex items-center justify-between p-2 rounded bg-slate-900/80 border border-slate-800"><span class="text-slate-300">Focus Radar Scan</span><kbd class="px-2 py-0.5 rounded bg-slate-800 border border-emerald-500/40 text-emerald-300 font-bold">s</kbd></div>
                    <div class="flex items-center justify-between p-2 rounded bg-slate-900/80 border border-slate-800"><span class="text-slate-300">Simple Cat Decoder</span><kbd class="px-2 py-0.5 rounded bg-slate-800 border border-emerald-500/40 text-emerald-300 font-bold">c</kbd></div>
                    <div class="flex items-center justify-between p-2 rounded bg-slate-900/80 border border-slate-800"><span class="text-slate-300">Toggle Audio Mute</span><kbd class="px-2 py-0.5 rounded bg-slate-800 border border-emerald-500/40 text-emerald-300 font-bold">m</kbd></div>
                    <div class="flex items-center justify-between p-2 rounded bg-slate-900/80 border border-slate-800"><span class="text-slate-300">Jump to Pricing</span><kbd class="px-2 py-0.5 rounded bg-slate-800 border border-emerald-500/40 text-emerald-300 font-bold">p</kbd></div>
                    <div class="flex items-center justify-between p-2 rounded bg-slate-900/80 border border-slate-800"><span class="text-slate-300">Fleet Arena Live</span><kbd class="px-2 py-0.5 rounded bg-slate-800 border border-emerald-500/40 text-emerald-300 font-bold">f</kbd></div>
                    <div class="flex items-center justify-between p-2 rounded bg-slate-900/80 border border-slate-800"><span class="text-slate-300">Close Overlay / Menu</span><kbd class="px-2 py-0.5 rounded bg-slate-800 border border-emerald-500/40 text-emerald-300 font-bold">Esc</kbd></div>
                </div>
            </div>
        `;
        document.body.appendChild(modal);
        const closeModal = () => {
            modal.classList.add("hidden");
            modal.classList.remove("flex");
            document.body.classList.remove("modal-open");
        };
        const closeBtn = document.getElementById("fallbackHudCloseBtn");
        if (closeBtn) closeBtn.addEventListener("click", closeModal);
        modal.addEventListener("click", (e) => {
            if (e.target === modal) closeModal();
        });
        window.addEventListener("keydown", (e) => {
            if (e.key === "Escape" && !modal.classList.contains("hidden")) closeModal();
        });
        return modal;
    }

    function openCommandDeckShortcuts() {
        if (typeof window.showKeyboardHud === "function" && document.getElementById("keyboardHudModal")) {
            window.showKeyboardHud();
            return;
        }
        const modal = ensureKeyboardHudModal();
        modal.classList.remove("hidden");
        modal.classList.add("flex");
        document.body.classList.add("modal-open");
        playBlip();
    }

    function toggleTouchDrawer() {
        const drawer = document.getElementById("station-touch-drawer");
        const deckBtn = document.getElementById("dock-deck-btn");
        if (!drawer) return;
        if (drawer.classList.contains("hidden")) {
            drawer.classList.remove("hidden");
            if (deckBtn) deckBtn.setAttribute("aria-expanded", "true");
            syncCommandDeckCrtUi();
            if (typeof window.initCrtArcadeShaderCanvas === "function") {
                window.initCrtArcadeShaderCanvas();
            }
            playHoverTick();
        } else {
            drawer.classList.add("hidden");
            if (deckBtn) deckBtn.setAttribute("aria-expanded", "false");
        }
    }

    function closeTouchDrawer() {
        const drawer = document.getElementById("station-touch-drawer");
        const deckBtn = document.getElementById("dock-deck-btn");
        if (drawer) drawer.classList.add("hidden");
        if (deckBtn) deckBtn.setAttribute("aria-expanded", "false");
    }

    // =========================================================================
    // 6. ASTRO-CAT GUIDED SITE TOUR (TACTICAL SPOTLIGHT + PAGE-AWARE ROUTES)
    // =========================================================================
    function getHeaderClearance() {
        const hdr = document.querySelector("header");
        const hdrH = hdr ? hdr.getBoundingClientRect().height : 80;
        return Math.max(76, Math.round((hdrH || 80) + 14));
    }

    const TOUR_STEPS = _CAT_DATA.TOUR_STEPS || [];
    const TOUR_ROUTES = _CAT_DATA.TOUR_ROUTES || { index: TOUR_STEPS };

    let currentTourStep = 0;
    let tourSettleRaf = null;
    let tourPostSettleTimer = null;
    let tourMorphTimer = null;
    let tourScrollBound = false;

    function resolveTourFocusElement(step) {
        if (!step) return null;
        if (step.focusSelector) {
            const focused = document.querySelector(step.focusSelector);
            if (focused) return focused;
        }
        return step.targetId ? document.getElementById(step.targetId) : null;
    }

    function resolveActiveTourSteps() {
        const pageKey = detectOrbitPageKey();
        if (TOUR_ROUTES[pageKey]) {
            const available = TOUR_ROUTES[pageKey].filter((step) => {
                if (!step.targetId && !step.focusSelector) return true;
                return Boolean(resolveTourFocusElement(step));
            });
            if (available.length > 0) {
                return available;
            }
        }
        const discovered = [];
        document.querySelectorAll('main section[id], section[id]').forEach((sec) => {
            if (!sec.id || discovered.length >= 4) return;
            const heading = sec.querySelector('h1, h2, h3');
            const label = heading ? heading.textContent.trim().slice(0, 48) : sec.id;
            discovered.push({
                targetId: sec.id,
                focusSelector: `#${sec.id} > div`,
                align: "top",
                icon: "🛰️",
                label: label.toUpperCase(),
                title: `${discovered.length + 1}/? 🛰️ ${label.toUpperCase()}`,
                text: `Inspecting ${label} on this page. Use Back / Next or arrow keys to step through active sections.`,
                btnText: "Next ➔"
            });
        });
        if (discovered.length > 0) {
            return discovered.map((s, idx) => ({
                ...s,
                title: s.title.replace('/?', `/${discovered.length}`),
                btnText: idx === discovered.length - 1 ? "🎉 Finish Tour!" : "Next ➔",
                actionLabel: idx === discovered.length - 1 ? "Open Main Guided Tour →" : undefined,
                actionHref: idx === discovered.length - 1 ? (['benchmark', 'portals', 'ghostdns', 'stealthbridge'].includes(pageKey) ? "../index.html?tour=1" : "index.html?tour=1") : undefined
            }));
        }
        const homeHref = ['benchmark', 'portals', 'ghostdns', 'stealthbridge'].includes(pageKey)
            ? "../index.html?tour=1"
            : "index.html?tour=1";
        return [
            {
                targetId: null,
                icon: "🛰️",
                label: "ORBIT TOUR ROUTE",
                title: "1/1 🛰️ ORBIT TOUR ROUTE",
                text: "The full guided tour runs on the main Radar homepage and Security Labs. Jump right back to start it!",
                btnText: "🎉 Done",
                actionLabel: "Launch Main Guided Tour →",
                actionHref: homeHref
            }
        ];
    }

    function hideTourSpotlight() {
        const spot = document.getElementById("astro-tour-spotlight");
        if (spot) {
            spot.classList.add("hidden");
            spot.classList.remove("spotlight-step-morph");
        }
        copilot.tourTargetEl = null;
        copilot.tourSpotRect = null;
        if (tourSettleRaf !== null) {
            cancelAnimationFrame(tourSettleRaf);
            tourSettleRaf = null;
        }
        if (tourPostSettleTimer !== null) {
            clearTimeout(tourPostSettleTimer);
            tourPostSettleTimer = null;
        }
        if (tourMorphTimer !== null) {
            clearTimeout(tourMorphTimer);
            tourMorphTimer = null;
        }
    }

    function syncTourSpotlight() {
        const spot = document.getElementById("astro-tour-spotlight");
        if (!spot) return;
        if (copilot.state !== 'tour' || !copilot.tourTargetEl) {
            spot.classList.add("hidden");
            copilot.tourSpotRect = null;
            return;
        }
        const rect = copilot.tourTargetEl.getBoundingClientRect();
        const headerClear = getHeaderClearance();
        const isMobile = window.innerWidth < 640;
        const bubbleEl = document.getElementById("astro-speech-bubble");
        const bubbleH = (bubbleEl && !bubbleEl.classList.contains("hidden")) ? (bubbleEl.offsetHeight || 200) : 200;
        const pad = isMobile ? 6 : 12;
        const minSpotTop = Math.max(headerClear + 10, 96);
        const maxSpotBottom = isMobile
            ? Math.max(minSpotTop + 100, window.innerHeight - bubbleH - 26)
            : (window.innerHeight - 16);

        const viewTop = Math.max(minSpotTop, rect.top - pad);
        const viewLeft = Math.max(10, rect.left - pad);
        const maxBottom = Math.min(maxSpotBottom, rect.bottom + pad);
        const maxRight = Math.min(window.innerWidth - 10, rect.right + pad);
        const clampedW = Math.max(120, maxRight - viewLeft);
        const clampedH = Math.max(80, maxBottom - viewTop);

        spot.style.top = `${Math.round(viewTop)}px`;
        spot.style.left = `${Math.round(viewLeft)}px`;
        spot.style.width = `${Math.round(clampedW)}px`;
        spot.style.height = `${Math.round(clampedH)}px`;
        spot.classList.remove("hidden");

        copilot.tourSpotRect = {
            top: viewTop,
            left: viewLeft,
            right: viewLeft + clampedW,
            bottom: viewTop + clampedH,
            width: clampedW,
            height: clampedH
        };
    }

    function bindTourSpotlightTracking() {
        if (tourScrollBound) return;
        tourScrollBound = true;
        window.addEventListener("scroll", () => {
            if (copilot.state === 'tour') {
                const spot = document.getElementById("astro-tour-spotlight");
                if (spot) spot.classList.remove("spotlight-step-morph");
                syncTourSpotlight();
            }
        }, { passive: true });
        window.addEventListener("resize", () => {
            if (copilot.state === 'tour') syncTourSpotlight();
        }, { passive: true });
    }

    function startSiteTour() {
        if (copilot.state === 'docked') {
            launchAstroCatIntoZeroG();
        }
        closeTouchDrawer();
        clearActiveGameModes('tour');
        bindTourSpotlightTracking();
        document.body.classList.add("astro-tour-active");
        void document.body.offsetHeight;
        copilot.state = 'tour';
        copilot.tourSteps = resolveActiveTourSteps();
        const tourBtn = document.getElementById("hud-tour-btn");
        if (tourBtn) tourBtn.classList.add("astro-hud-btn-active");
        setVisorMood('radar');
        currentTourStep = 0;
        playPowerUp();
        executeTourStep(0);
    }

    function executeTourStep(stepIndex) {
        const steps = copilot.tourSteps && copilot.tourSteps.length ? copilot.tourSteps : resolveActiveTourSteps();
        copilot.tourSteps = steps;

        if (stepIndex < 0) stepIndex = 0;
        if (stepIndex >= steps.length) {
            finishSiteTour();
            return;
        }
        currentTourStep = stepIndex;
        const step = steps[stepIndex];
        const focusEl = resolveTourFocusElement(step);
        copilot.tourTargetEl = focusEl;

        const dynamicTitle = step.icon && step.label
            ? `${stepIndex + 1}/${steps.length} ${step.icon} ${step.label}`
            : step.title;

        const headerH = document.querySelector("header")?.getBoundingClientRect().height || 80;
        const isMobile = window.innerWidth < 640;
        const topOffset = Math.max(88, Math.round(headerH + 26));
        const bottomReserve = isMobile ? 255 : 28;

        if (focusEl) {
            const rect = focusEl.getBoundingClientRect();
            const docTop = rect.top + window.scrollY;
            const availH = Math.max(200, window.innerHeight - topOffset - bottomReserve);
            let desiredScrollY = Math.max(0, docTop - topOffset);
            if (step.align === 'center' && rect.height <= availH - 20) {
                desiredScrollY = Math.max(0, docTop - topOffset - Math.round((availH - rect.height) / 2));
            }
            window.scrollTo({ top: desiredScrollY, behavior: 'smooth' });
        }

        const targetX = window.innerWidth > 640 ? Math.min(window.innerWidth - 220, Math.max(80, window.innerWidth * 0.7)) : 24;
        const targetY = window.innerWidth > 640 ? 190 : 210;
        copilot.tourTargetX = targetX;
        copilot.tourTargetY = targetY;

        const spotLabel = document.getElementById("astro-spotlight-label");
        if (spotLabel) {
            spotLabel.textContent = step.label || dynamicTitle.replace(/^\d+\/\d+\s*/, '');
        }

        const progressTrack = document.getElementById("tour-progress-track");
        const progressBar = document.getElementById("tour-progress-bar");
        if (progressTrack) progressTrack.classList.remove("hidden");
        if (progressBar) {
            progressBar.style.width = `${Math.round(((stepIndex + 1) / steps.length) * 100)}%`;
        }

        spawnSparks(copilot.x + 32, copilot.y + 54, 8, '#38bdf8');
        playThruster();
        playChirp();

        const bubbleTitle = document.getElementById("astro-bubble-title");
        if (bubbleTitle) bubbleTitle.textContent = dynamicTitle;

        const prevBtn = document.getElementById("tour-prev-btn");
        if (prevBtn) prevBtn.disabled = (stepIndex === 0);

        const nextBtn = document.getElementById("tour-next-btn");
        if (nextBtn) nextBtn.textContent = step.btnText;

        const counterEl = document.getElementById("tour-step-counter");
        if (counterEl) counterEl.textContent = `${stepIndex + 1}/${steps.length}`;

        const pipsEl = document.getElementById("tour-step-pips");
        if (pipsEl) {
            pipsEl.innerHTML = steps.map((_, idx) =>
                `<button type="button" class="tour-pip ${idx === stepIndex ? 'active' : ''}" data-tour-step="${idx}" aria-label="Go to step ${idx + 1}"></button>`
            ).join('');
            pipsEl.querySelectorAll('.tour-pip').forEach((pip) => {
                pip.addEventListener('click', (ev) => {
                    ev.stopPropagation();
                    const idx = parseInt(pip.getAttribute('data-tour-step'), 10);
                    if (!isNaN(idx)) executeTourStep(idx);
                });
            });
        }

        const actionBtn = document.getElementById("tour-action-btn");
        if (actionBtn) {
            if (step.actionHref && step.actionLabel) {
                actionBtn.href = step.actionHref;
                actionBtn.textContent = step.actionLabel;
                actionBtn.classList.remove("hidden");
            } else {
                actionBtn.classList.add("hidden");
            }
        }

        const bubbleEl = document.getElementById("astro-speech-bubble");
        if (bubbleEl) bubbleEl.classList.add("astro-bubble-tour");
        showSpeechBubble(step.text, 0, true, dynamicTitle);

        const spot = document.getElementById("astro-tour-spotlight");
        if (spot) {
            spot.classList.add("spotlight-step-morph");
            if (tourMorphTimer !== null) clearTimeout(tourMorphTimer);
            tourMorphTimer = setTimeout(() => {
                spot.classList.remove("spotlight-step-morph");
                tourMorphTimer = null;
            }, 260);
        }

        if (tourSettleRaf !== null) cancelAnimationFrame(tourSettleRaf);
        if (tourPostSettleTimer !== null) clearTimeout(tourPostSettleTimer);
        const startTs = performance.now();
        const settleTick = (now) => {
            if (copilot.state !== 'tour') return;
            syncTourSpotlight();
            if (now - startTs < 750) {
                tourSettleRaf = requestAnimationFrame(settleTick);
            } else {
                tourSettleRaf = null;
            }
        };
        syncTourSpotlight();
        tourSettleRaf = requestAnimationFrame(settleTick);

        if (focusEl) {
            tourPostSettleTimer = setTimeout(() => {
                tourPostSettleTimer = null;
                if (copilot.state !== 'tour' || !copilot.tourTargetEl) return;
                const r = copilot.tourTargetEl.getBoundingClientRect();
                const availNow = Math.max(200, window.innerHeight - topOffset - bottomReserve);
                const expectedTop = (step.align === 'center' && r.height <= availNow - 20)
                    ? topOffset + Math.round((availNow - r.height) / 2)
                    : topOffset;
                if (Math.abs(r.top - expectedTop) > 50) {
                    window.scrollTo({ top: Math.max(0, window.scrollY + r.top - expectedTop), behavior: 'auto' });
                }
                syncTourSpotlight();
            }, 780);
        }
    }

    function prevTourStep() {
        if (currentTourStep > 0) {
            executeTourStep(currentTourStep - 1);
        }
    }

    function nextTourStep() {
        executeTourStep(currentTourStep + 1);
    }

    function finishSiteTour() {
        clearActiveGameModes();
        hideTourSpotlight();
        document.body.classList.remove("astro-tour-active");
        setVisorMood('happy', 3200);
        copilot.state = 'floating';
        const tourControls = document.getElementById("astro-tour-controls");
        if (tourControls) tourControls.classList.add("hidden");
        const progressTrack = document.getElementById("tour-progress-track");
        if (progressTrack) progressTrack.classList.add("hidden");
        const bubbleEl = document.getElementById("astro-speech-bubble");
        if (bubbleEl) bubbleEl.classList.remove("astro-bubble-tour");

        const catBody = document.getElementById("astro-cat-body");
        if (catBody) {
            catBody.classList.remove("astro-flip");
            void catBody.offsetWidth;
            catBody.classList.add("astro-flip");
        }

        playPowerUp();
        playMeow();
        spawnSparks(copilot.x + 32, copilot.y + 32, 16, '#10b981');
        showSpeechBubble("🎉 Tour Complete! Enjoy exploring Orbit Security, or toss me around in zero-G! 😸", 8000, false, "ASTRO-CAT // TOUR COMPLETE");
    }

    function exitSiteTour() {
        clearActiveGameModes();
        hideTourSpotlight();
        document.body.classList.remove("astro-tour-active");
        setVisorMood('normal');
        copilot.state = 'floating';
        const tourControls = document.getElementById("astro-tour-controls");
        if (tourControls) tourControls.classList.add("hidden");
        const progressTrack = document.getElementById("tour-progress-track");
        if (progressTrack) progressTrack.classList.add("hidden");
        const bubbleEl = document.getElementById("astro-speech-bubble");
        if (bubbleEl) bubbleEl.classList.remove("astro-bubble-tour");
        hideSpeechBubble();
        playPurr();
    }

    // =========================================================================
    // 6a. GAME MODES COORDINATOR & MUTUAL EXCLUSIVITY GUARD
    // =========================================================================
    function clearActiveGameModes(keepMode = null) {
        // 1. Laser Mode cleanup
        if (keepMode !== 'laser') {
            copilot.laserActive = false;
            clearTimeout(copilot.laserAutoStopTimer);
            const laserHudBtn = document.getElementById("hud-laser-btn");
            if (laserHudBtn) laserHudBtn.classList.remove("astro-hud-btn-active");
            const dockLaserStop = document.getElementById("dock-laser-stop-btn");
            if (dockLaserStop) dockLaserStop.classList.add("hidden");
            if (laserDotEl) laserDotEl.classList.add("hidden");
        }

        // 2. Treats Mode cleanup
        if (keepMode !== 'treats') {
            copilot.treatsActive = false;
            const treatsHudBtn = document.getElementById("hud-treats-btn");
            if (treatsHudBtn) treatsHudBtn.classList.remove("astro-hud-btn-active");
            if (copilot.treatsList && copilot.treatsList.length > 0) {
                copilot.treatsList.forEach(t => {
                    if (t.el && t.el.parentElement) {
                        t.el.parentElement.removeChild(t.el);
                    }
                });
                copilot.treatsList = [];
            }
        }

        // 3. Patrol Mode cleanup
        if (keepMode !== 'patrol') {
            copilot.patrolActive = false;
            const patrolHudBtn = document.getElementById("hud-patrol-btn");
            if (patrolHudBtn) patrolHudBtn.classList.remove("astro-hud-btn-active");
            if (copilot.patrolThreats && copilot.patrolThreats.length > 0) {
                copilot.patrolThreats.forEach(t => {
                    if (t.el && t.el.parentElement) {
                        t.el.parentElement.removeChild(t.el);
                    }
                });
                copilot.patrolThreats = [];
            }
        }

        // 4. Tour Mode cleanup
        if (keepMode !== 'tour') {
            document.body.classList.remove("astro-tour-active");
            const tourHudBtn = document.getElementById("hud-tour-btn");
            if (tourHudBtn) tourHudBtn.classList.remove("astro-hud-btn-active");
            const tourControls = document.getElementById("astro-tour-controls");
            if (tourControls) tourControls.classList.add("hidden");
            const progressTrack = document.getElementById("tour-progress-track");
            if (progressTrack) progressTrack.classList.add("hidden");
            const bubbleEl = document.getElementById("astro-speech-bubble");
            if (bubbleEl) bubbleEl.classList.remove("astro-bubble-tour");
            const actionBtn = document.getElementById("tour-action-btn");
            if (actionBtn) actionBtn.classList.add("hidden");
            hideTourSpotlight();
        }

        // 5. Arcade Defense Mode cleanup
        if (keepMode !== 'defense') {
            if (typeof stopArcadeDefenseMode === 'function') {
                stopArcadeDefenseMode();
            }
        }
    }

    // =========================================================================
    // 6b. COSMIC TREATS & MINI-GAMES ("STARFISH CHOMP")
    // =========================================================================
    function toggleTreatsGame() {
        if (copilot.treatsActive) {
            stopTreatsGame();
            return;
        }
        startTreatsGame();
    }

    function startTreatsGame() {
        if (copilot.state === 'docked') {
            launchAstroCatIntoZeroG();
        }
        clearActiveGameModes('treats');
        copilot.treatsActive = true;
        copilot.state = 'treats';
        copilot.treatsScore = 0;
        copilot.treatsCount = 0;
        copilot.treatsList = [];

        const treatsBtn = document.getElementById("hud-treats-btn");
        if (treatsBtn) treatsBtn.classList.add("astro-hud-btn-active");

        playPowerUp();
        showSpeechBubble("🐟 Treat Mode Active! Tap anywhere on screen to drop cosmic fish snacks! 🐾", 10000, false, "ASTRO-CAT // TREATS");
    }

    function stopTreatsGame() {
        clearActiveGameModes();
        if (copilot.state === 'treats') {
            copilot.state = 'floating';
        }
        playPurr();
        showSpeechBubble(`Whew! Astro-Cat ate ${copilot.treatsCount || 0} treats (+${copilot.treatsScore || 0} PTS)! Floating happy in zero-g. 😸`, 6000, false, "ASTRO-CAT // TREATS");
    }

    function dropCosmicTreat(x, y) {
        if (!copilot.treatsList) copilot.treatsList = [];
        if (copilot.treatsList.length >= 8) return;

        // Viewport safe-boundary clamping: prevent treats from dropping off-screen or under edge UI
        const safeX = Math.max(50, Math.min(window.innerWidth - 70, x));
        const safeY = Math.max(90, Math.min(window.innerHeight - 100, y));

        const treatId = 'treat-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
        const treatEl = document.createElement("div");
        treatEl.id = treatId;
        treatEl.className = "astro-cosmic-treat";
        treatEl.style.left = `${safeX - 14}px`;
        treatEl.style.top = `${safeY - 14}px`;
        treatEl.innerHTML = `
            <span class="treat-icon">🐟</span>
        `;
        document.body.appendChild(treatEl);
        copilot.treatsList.push({ id: treatId, x: safeX, y: safeY, el: treatEl, spawnedAt: Date.now() });

        playChirp();
        spawnSparks(safeX, safeY, 4, '#38bdf8');

        if (copilot.state === 'docked') {
            launchAstroCatIntoZeroG();
            copilot.treatsActive = true;
            copilot.state = 'treats';
        }
    }

    function showFloatingScore(x, y, text) {
        const scoreEl = document.createElement("div");
        scoreEl.className = "astro-floating-score";
        scoreEl.style.left = `${x}px`;
        scoreEl.style.top = `${y}px`;
        scoreEl.textContent = text;
        document.body.appendChild(scoreEl);
        setTimeout(() => {
            if (scoreEl.parentElement) scoreEl.parentElement.removeChild(scoreEl);
        }, 1200);
    }

    function spawnHearts(x, y, count = 3) {
        for (let i = 0; i < count; i++) {
            const heartEl = document.createElement("div");
            heartEl.className = "astro-floating-heart";
            heartEl.style.left = `${x + (Math.random() * 24 - 12)}px`;
            heartEl.style.top = `${y + (Math.random() * 16 - 8)}px`;
            heartEl.textContent = "💖";
            document.body.appendChild(heartEl);
            setTimeout(() => {
                if (heartEl.parentElement) heartEl.parentElement.removeChild(heartEl);
            }, 1100);
        }
    }

    function petAstroCat() {
        const catBody = document.getElementById("astro-cat-body");
        if (catBody) {
            catBody.classList.remove("astro-flip");
            void catBody.offsetWidth; // Trigger reflow
            catBody.classList.add("astro-flip");
        }

        setVisorMood('happy', 2600);
        resetIdleSleepTimer();
        const isMeow = Math.random() > 0.4;
        if (isMeow) {
            playMeow();
        } else {
            playPurr();
        }

        spawnSparks(copilot.x + 32, copilot.y + 20, 6, '#34d399');
        showSpeechBubble(getContextualQuip(), 6000, false, "ASTRO-CAT // PURR");
    }

    function reactToScan(audit) {
        if (!audit || typeof audit !== 'object') return;
        resetIdleSleepTimer();

        const domain = audit.domain || 'target';
        const grade = audit.grade || 'B';
        const findings = Array.isArray(audit.findings) ? audit.findings : [];
        const hasFail = findings.some(f => f.status === 'FAIL');
        const hasWarn = findings.some(f => f.status === 'WARN');

        const hasTakeoverIssue = audit.cnameStatus === 'critical' || audit.cnameStatus === 'warn' || (
            !audit.cnameStatus && Boolean(audit.takeoverWarning)
        );
        const findingText = (f) => `${f.category || ''} ${f.title || ''} ${f.desc || ''} ${f.detail || ''}`;
        const isIssueStatus = (f) => f.status === 'FAIL' || f.status === 'WARN';

        let termKey = 'doh';
        let termLabel = 'DoH';
        if (hasTakeoverIssue || findings.some(f => isIssueStatus(f) && /cname|takeover/i.test(findingText(f)))) {
            termKey = 'cname';
            termLabel = 'Dangling CNAME';
        } else if (findings.some(f => isIssueStatus(f) && /dmarc/i.test(findingText(f)))) {
            termKey = 'dmarc';
            termLabel = 'DMARC';
        } else if (findings.some(f => isIssueStatus(f) && /spf/i.test(findingText(f)))) {
            termKey = 'spf';
            termLabel = 'SPF';
        } else if (findings.some(f => isIssueStatus(f) && /\bmx\b/i.test(findingText(f)))) {
            termKey = 'mx';
            termLabel = 'MX Records';
        }

        const isCritical = grade === 'F' || audit.cnameStatus === 'critical' || (!audit.cnameStatus && Boolean(audit.takeoverWarning)) || hasFail;
        const isModerate = !isCritical && (grade === 'C' || grade === 'D' || audit.cnameStatus === 'warn' || hasWarn);

        let message;
        if (isCritical) {
            setVisorMood('alert', 5500);
            spawnSparks(copilot.x + 32, copilot.y + 32, 12, '#f59e0b');
            message = `⚠️ ${domain} scored Grade ${grade}. Top exposure: ${termLabel}—click below to decode the fix in plain English.`;
        } else if (isModerate) {
            setVisorMood('alert', 4000);
            spawnSparks(copilot.x + 32, copilot.y + 32, 8, '#38bdf8');
            message = `🛰️ ${domain} landed at Grade ${grade}. Hardening ${termLabel} will tighten spoof resistance.`;
        } else {
            setVisorMood('happy', 4000);
            spawnSparks(copilot.x + 32, copilot.y + 32, 10, '#10b981');
            message = `🐾 ${domain} cleared Grade ${grade} (${audit.score ?? 90}/100)! Zero-knowledge DoH perimeter looks clean.`;
        }

        if (copilot.state === 'tour' || (typeof defenseState !== 'undefined' && defenseState.active)) {
            return;
        }

        const reactionControls = document.getElementById("astro-reaction-controls");
        const decodeBtn = document.getElementById("bubble-decode-finding-btn");
        if (decodeBtn) {
            decodeBtn.setAttribute("data-term", termKey);
            decodeBtn.textContent = `📖 Decode ${termLabel}`;
        }
        showSpeechBubble(message, 11000, false, `ASTRO-CAT // SCAN (${grade})`);
        if (reactionControls) {
            reactionControls.classList.remove("hidden");
        }
    }

    function toggleLaserChase() {
        if (copilot.laserActive) {
            stopLaserChase();
            return;
        }

        clearActiveGameModes('laser');
        copilot.laserActive = true;
        copilot.state = 'laser';
        const btn = document.getElementById("hud-laser-btn");
        if (btn) btn.classList.add("astro-hud-btn-active");
        const dockLaserStop = document.getElementById("dock-laser-stop-btn");
        if (dockLaserStop) dockLaserStop.classList.remove("hidden");

        if (laserDotEl) {
            laserDotEl.classList.remove("hidden");
            laserDotEl.style.transform = `translate(${copilot.mouseX - 12}px, ${copilot.mouseY - 12}px)`;
        }
        playPowerUp();
        showSpeechBubble("Laser locked! Click anywhere, press ESC, or I'll catch my breath in 15s! 🎯", 7500, false, "ASTRO-CAT // LASER CHASE");

        // Auto-stop after 15 seconds so cat doesn't exhaust itself or trap the user
        clearTimeout(copilot.laserAutoStopTimer);
        copilot.laserAutoStopTimer = setTimeout(() => {
            if (copilot.laserActive) {
                stopLaserChase("Whew! Astro-Cat caught his breath. Good chase! 🐾");
            }
        }, 15000);
    }

    function stopLaserChase(customMsg) {
        if (!copilot.laserActive) return;
        clearActiveGameModes();
        copilot.state = 'floating';
        playPurr();
        showSpeechBubble(customMsg || "Laser disengaged! Floating smooth in zero-g. 😸", 6000, false, "ASTRO-CAT // LASER CHASE");
    }

    // =========================================================================
    // 6b. BROADCAST-GRADE IN-BROWSER CLIP STUDIO & X RECORDER (DESKTOP + MOBILE)
    // =========================================================================
    let mediaRecorder = null;
    let recordedChunks = [];
    let recTimerInterval = null;
    let recSeconds = 0;
    let recStartTimeMs = 0;
    let recStream = null;
    let isStartingRecording = false;
    let lastRecordedClipFile = null;
    let lastRecordedClipUrl = null;
    let lastCopyStatusMessage = "";
    let clipCopyStatusTimer = null;

    function escapeClipHtml(str) {
        return String(str == null ? "" : str)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function isMobileOrTouchDevice() {
        if (typeof window === "undefined" || typeof navigator === "undefined") return false;
        const ua = navigator.userAgent || "";
        return /Android|webOS|iPhone|iPad|iPod|BlackBerry|IEMobile|Opera Mini|Mobile/i.test(ua) ||
            Boolean(navigator.maxTouchPoints && navigator.maxTouchPoints > 1 && window.innerWidth < 1024);
    }

    function sanitizeClipDomain(raw) {
        return String(raw || "")
            .trim()
            .replace(/^https?:\/\//i, "")
            .replace(/\/.*$/, "")
            .replace(/[^a-zA-Z0-9.-]/g, "")
            .toLowerCase();
    }

    function resolveClipTelemetry() {
        const audit = (typeof window !== "undefined" && window._lastAuditResult) ? window._lastAuditResult : null;
        const domainInput = (typeof document !== "undefined")
            ? (document.getElementById("targetDomain") || document.getElementById("realScanDomain"))
            : null;
        const typedDomain = sanitizeClipDomain(domainInput && domainInput.value);
        const auditDomain = sanitizeClipDomain(audit && audit.domain);

        // Use live audit result if present and either no different domain is typed or it matches
        if (audit && auditDomain && typeof audit.score === "number" && (!typedDomain || typedDomain === auditDomain)) {
            const score = Math.max(0, Math.min(100, Math.round(audit.score)));
            const grade = String(audit.grade || (score >= 90 ? "A+" : score >= 80 ? "B" : score >= 60 ? "C" : "F"));
            const dmarcStatus = String(audit.dmarcStatus || "missing").toUpperCase();
            const spfStatus = String(audit.spfStatus || "missing").toUpperCase();
            const cnameStatus = String(audit.cnameStatus || "pass").toUpperCase();
            return {
                isLive: true,
                domain: auditDomain,
                score,
                grade,
                dmarcStatus,
                spfStatus,
                cnameStatus,
                summaryLine: buildTelemetrySummaryLine(auditDomain, score, grade, dmarcStatus, spfStatus, cnameStatus)
            };
        }

        // Fall back to most recent stored probe that actually recorded a numeric score
        try {
            const rawStored = localStorage.getItem("orbit_radar_recent_probes") || localStorage.getItem("orbit_radar_probe_telemetry_v1") || "[]";
            const stored = JSON.parse(rawStored);
            if (Array.isArray(stored) && stored.length > 0) {
                const match = stored.find((item) => item && item.domain && typeof item.score === "number" && (!typedDomain || sanitizeClipDomain(item.domain) === typedDomain));
                if (match) {
                    const dom = sanitizeClipDomain(match.domain);
                    const score = Math.max(0, Math.min(100, Math.round(match.score)));
                    const grade = String(match.grade || (score >= 90 ? "A+" : score >= 80 ? "B" : score >= 60 ? "C" : "F"));
                    const dmarcStatus = String(match.dmarcStatus || "UNKNOWN").toUpperCase();
                    const spfStatus = String(match.spfStatus || "UNKNOWN").toUpperCase();
                    const cnameStatus = String(match.cnameStatus || "UNKNOWN").toUpperCase();
                    return {
                        isLive: true,
                        domain: dom,
                        score,
                        grade,
                        dmarcStatus,
                        spfStatus,
                        cnameStatus,
                        summaryLine: buildTelemetrySummaryLine(dom, score, grade, dmarcStatus, spfStatus, cnameStatus)
                    };
                }
            }
        } catch (_) {}

        // No live scan yet: stay honest and never fabricate a 95/100 score for an unscanned domain
        return {
            isLive: false,
            domain: typedDomain || "example.com",
            score: null,
            grade: "--",
            dmarcStatus: "PENDING",
            spfStatus: "PENDING",
            cnameStatus: "PENDING",
            summaryLine: typedDomain
                ? `Ready to run passive RFC-8484 DNS audit on ${typedDomain}.`
                : "Zero-server RFC-8484 DNS, DMARC, SPF & takeover radar."
        };
    }

    function buildTelemetrySummaryLine(domain, score, grade, dmarcStatus, spfStatus, cnameStatus) {
        const issues = [];
        if (cnameStatus === "CRITICAL" || cnameStatus === "FAIL") issues.push("dangling CNAME detected");
        else if (cnameStatus === "WARN") issues.push("SaaS CNAME review needed");
        if (dmarcStatus === "MISSING" || dmarcStatus === "FAIL") issues.push("missing DMARC");
        else if (dmarcStatus === "WARN") issues.push("DMARC monitor-only");
        if (spfStatus === "MISSING" || spfStatus === "FAIL") issues.push("missing SPF");
        else if (spfStatus === "WARN") issues.push("SPF softfail");

        if (issues.length === 0) {
            return `${domain} passed DMARC, SPF, and subdomain takeover checks (${score}/100 · ${grade}).`;
        }
        return `${domain} scored ${score}/100 (${grade}) — ${issues.slice(0, 2).join(", ")}.`;
    }

    function buildDefaultXPostText(telemetry) {
        if (telemetry && telemetry.isLive && typeof telemetry.score === "number") {
            const flags = [];
            flags.push(`DMARC: ${telemetry.dmarcStatus === "PASS" ? "Enforced" : telemetry.dmarcStatus === "WARN" ? "Monitor" : "Missing"}`);
            flags.push(`SPF: ${telemetry.spfStatus === "PASS" ? "Pass" : telemetry.spfStatus === "WARN" ? "Softfail" : "Missing"}`);
            flags.push(`CNAME: ${telemetry.cnameStatus === "PASS" || telemetry.cnameStatus === "SECURE" ? "Clean" : telemetry.cnameStatus === "WARN" ? "Review" : "Dangling"}`);
            return `Passive RFC-8484 DNS audit for ${telemetry.domain}: ${telemetry.score}/100 (Grade ${telemetry.grade})\n${flags.join(" · ")}\n\nScanned in-browser via @_arsoncode:`;
        }
        return `Checking DNS, DMARC, SPF, and dangling CNAME takeover exposure in-browser via RFC-8484 DNS-over-HTTPS on @_arsoncode:`;
    }

    function formatClipBytes(bytes) {
        if (!bytes || bytes <= 0) return "0 KB";
        if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
        return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    }

    function formatElapsedMMSS(secFloat) {
        const total = Math.max(0, Math.floor(secFloat));
        const mins = String(Math.floor(total / 60)).padStart(2, "0");
        const secs = String(total % 60).padStart(2, "0");
        return `${mins}:${secs}`;
    }

    function getStatusDescriptor(kind, rawStatus) {
        const st = String(rawStatus || "PENDING").toUpperCase();
        if (kind === "dmarc") {
            if (st === "PASS") return { label: "ENFORCED", sub: "RFC 7489 · Reject/Quarantine", color: "#10b981", bg: "rgba(16,185,129,0.12)" };
            if (st === "WARN") return { label: "MONITOR", sub: "RFC 7489 · p=none", color: "#f59e0b", bg: "rgba(245,158,11,0.12)" };
            if (st === "PENDING" || st === "UNKNOWN") return { label: "READY", sub: "RFC 7489 · Run Scan", color: "#94a3b8", bg: "rgba(148,163,184,0.10)" };
            return { label: "MISSING", sub: "RFC 7489 · Spoof Risk", color: "#f43f5e", bg: "rgba(244,63,94,0.12)" };
        }
        if (kind === "spf") {
            if (st === "PASS") return { label: "VALIDATED", sub: "RFC 7208 · Strict", color: "#10b981", bg: "rgba(16,185,129,0.12)" };
            if (st === "WARN") return { label: "SOFTFAIL", sub: "RFC 7208 · ~all", color: "#f59e0b", bg: "rgba(245,158,11,0.12)" };
            if (st === "PENDING" || st === "UNKNOWN") return { label: "READY", sub: "RFC 7208 · Run Scan", color: "#94a3b8", bg: "rgba(148,163,184,0.10)" };
            return { label: "MISSING", sub: "RFC 7208 · No Policy", color: "#f43f5e", bg: "rgba(244,63,94,0.12)" };
        }
        // takeover / cname
        if (st === "PASS" || st === "SECURE") return { label: "HARDENED", sub: "0 Dangling CNAMEs", color: "#10b981", bg: "rgba(16,185,129,0.12)" };
        if (st === "WARN") return { label: "REVIEW", sub: "Multi-Tenant SaaS", color: "#f59e0b", bg: "rgba(245,158,11,0.12)" };
        if (st === "PENDING" || st === "UNKNOWN") return { label: "READY", sub: "16-Subdomain Probe", color: "#94a3b8", bg: "rgba(148,163,184,0.10)" };
        return { label: "DANGLING", sub: "Takeover Risk", color: "#f43f5e", bg: "rgba(244,63,94,0.12)" };
    }

    function drawScorecardCanvasFrame(ctx, w, h, elapsedSec, telemetry, clipStars, isPortrait) {
        const easeOutCubic = (t) => 1 - Math.pow(1 - Math.max(0, Math.min(1, t)), 3);
        const fCount = elapsedSec * 30;

        function drawBox(c, x, y, bw, bh, r, fill, stroke, lw) {
            lw = lw || 1;
            c.save();
            c.beginPath();
            if (typeof c.roundRect === "function") {
                c.roundRect(x, y, bw, bh, r);
            } else {
                c.moveTo(x + r, y);
                c.lineTo(x + bw - r, y);
                c.quadraticCurveTo(x + bw, y, x + bw, y + r);
                c.lineTo(x + bw, y + bh - r);
                c.quadraticCurveTo(x + bw, y + bh, x + bw - r, y + bh);
                c.lineTo(x + r, y + bh);
                c.quadraticCurveTo(x, y + bh, x, y + bh - r);
                c.lineTo(x, y + r);
                c.quadraticCurveTo(x, y, x + r, y);
                c.closePath();
            }
            if (fill) { c.fillStyle = fill; c.fill(); }
            if (stroke && lw > 0) { c.strokeStyle = stroke; c.lineWidth = lw; c.stroke(); }
            c.restore();
        }

        function drawAstroCat(c, cx, cy, scale) {
            c.save();
            c.translate(cx, cy);
            c.scale(scale, scale);

            const flk = Math.sin(fCount * 0.45) * 3;
            const flGrad = c.createLinearGradient(0, 18, 0, 34);
            flGrad.addColorStop(0, "#38bdf8");
            flGrad.addColorStop(0.5, "#34d399");
            flGrad.addColorStop(1, "transparent");
            c.fillStyle = flGrad;

            c.beginPath();
            c.moveTo(-12, 18); c.quadraticCurveTo(-10, 30 + flk, -8, 18); c.fill();
            c.beginPath();
            c.moveTo(8, 18); c.quadraticCurveTo(10, 30 + flk, 12, 18); c.fill();

            drawBox(c, -16, 2, 8, 17, 3, "#0f172a", "#10b981", 1.2);
            drawBox(c, 8, 2, 8, 17, 3, "#0f172a", "#10b981", 1.2);
            drawBox(c, -8, 5, 16, 11, 2, "#1e293b", "#334155", 1);

            c.fillStyle = "#1e293b";
            c.strokeStyle = "#10b981";
            c.lineWidth = 1.6;
            c.beginPath();
            c.ellipse(0, 11, 12, 11, 0, 0, Math.PI * 2);
            c.fill(); c.stroke();

            c.fillStyle = "#0f172a";
            c.strokeStyle = "#10b981";
            c.lineWidth = 1.6;
            c.beginPath();
            c.ellipse(0, 0, 15, 4.5, 0, 0, Math.PI * 2);
            c.fill(); c.stroke();

            // Ear pods
            c.beginPath(); c.moveTo(-14, -11); c.lineTo(-10, -21); c.lineTo(-5, -14); c.closePath(); c.fill(); c.stroke();
            c.beginPath(); c.moveTo(14, -11); c.lineTo(10, -21); c.lineTo(5, -14); c.closePath(); c.fill(); c.stroke();

            // Helmet glass
            const hGlass = c.createRadialGradient(-3, -11, 2, 0, -8, 16);
            hGlass.addColorStop(0, "rgba(56, 189, 248, 0.30)");
            hGlass.addColorStop(0.7, "rgba(15, 23, 42, 0.92)");
            hGlass.addColorStop(1, "rgba(2, 6, 23, 0.98)");
            c.fillStyle = hGlass;
            c.beginPath(); c.arc(0, -8, 16, 0, Math.PI * 2); c.fill();

            // Head & eyes
            c.fillStyle = "#090d16";
            c.beginPath(); c.ellipse(0, -7, 11, 9.5, 0, 0, Math.PI * 2); c.fill();

            const isBlink = (Math.floor(fCount) % 110) > 104;
            if (isBlink) {
                c.strokeStyle = "#10b981";
                c.lineWidth = 1.8;
                c.beginPath();
                c.moveTo(-7, -8); c.lineTo(-3, -8);
                c.moveTo(3, -8); c.lineTo(7, -8);
                c.stroke();
            } else {
                c.fillStyle = "#10b981";
                c.beginPath(); c.ellipse(-4.8, -8, 2.3, 3.2, 0, 0, Math.PI * 2); c.fill();
                c.beginPath(); c.ellipse(4.8, -8, 2.3, 3.2, 0, 0, Math.PI * 2); c.fill();
                c.fillStyle = "#ffffff";
                c.beginPath(); c.arc(-4, -9, 1.0, 0, Math.PI * 2); c.fill();
                c.beginPath(); c.arc(5.6, -9, 1.0, 0, Math.PI * 2); c.fill();
            }

            c.strokeStyle = "#38bdf8";
            c.lineWidth = 1.6;
            c.beginPath(); c.arc(0, -8, 16, 0, Math.PI * 2); c.stroke();
            c.strokeStyle = "rgba(255,255,255,0.55)";
            c.lineWidth = 1.4;
            c.beginPath(); c.arc(0, -8, 13.5, -Math.PI * 0.78, -Math.PI * 0.34); c.stroke();
            c.restore();
        }

        // 1. Clean Obsidian Space Backdrop
        const bgGrad = ctx.createLinearGradient(0, 0, w, h);
        bgGrad.addColorStop(0, "#020617");
        bgGrad.addColorStop(0.5, "#071022");
        bgGrad.addColorStop(1, "#020617");
        ctx.fillStyle = bgGrad;
        ctx.fillRect(0, 0, w, h);

        // Subtle ambient emerald/cyan glow
        const scoreColor = !telemetry.isLive
            ? "#38bdf8"
            : telemetry.score >= 80
                ? "#10b981"
                : telemetry.score >= 50
                    ? "#f59e0b"
                    : "#f43f5e";

        const glowA = ctx.createRadialGradient(w * 0.18, h * 0.22, 0, w * 0.18, h * 0.22, Math.max(w, h) * 0.45);
        glowA.addColorStop(0, telemetry.isLive && telemetry.score < 50 ? "rgba(244,63,94,0.12)" : "rgba(16,185,129,0.12)");
        glowA.addColorStop(1, "transparent");
        ctx.fillStyle = glowA;
        ctx.fillRect(0, 0, w, h);

        const glowB = ctx.createRadialGradient(w * 0.85, h * 0.75, 0, w * 0.85, h * 0.75, Math.max(w, h) * 0.42);
        glowB.addColorStop(0, "rgba(56,189,248,0.10)");
        glowB.addColorStop(1, "transparent");
        ctx.fillStyle = glowB;
        ctx.fillRect(0, 0, w, h);

        // Subtle dot grid
        ctx.fillStyle = "rgba(148, 163, 184, 0.08)";
        const gridStep = 40;
        for (let gx = 20; gx < w; gx += gridStep) {
            for (let gy = 20; gy < h; gy += gridStep) {
                ctx.fillRect(gx, gy, 1.5, 1.5);
            }
        }

        // Gentle starfield
        clipStars.forEach((st) => {
            const sy = (st.y + elapsedSec * st.speed * 14) % h;
            const alpha = Math.max(0.15, Math.min(0.85, st.opacity + Math.sin(elapsedSec * 2 + st.twinkle) * 0.2));
            ctx.fillStyle = st.color;
            ctx.globalAlpha = alpha;
            ctx.fillRect(Math.floor(st.x), Math.floor(sy), st.size, st.size);
        });
        ctx.globalAlpha = 1.0;

        // Animated score reveal
        const scoreAnim = easeOutCubic((elapsedSec - 0.25) / 1.25);
        const displayScore = telemetry.isLive ? Math.round(telemetry.score * scoreAnim) : null;
        const arcRatio = telemetry.isLive ? (telemetry.score / 100) * scoreAnim : (0.72 * scoreAnim);

        const dmarcMeta = getStatusDescriptor("dmarc", telemetry.dmarcStatus);
        const spfMeta = getStatusDescriptor("spf", telemetry.spfStatus);
        const cnameMeta = getStatusDescriptor("cname", telemetry.cnameStatus);
        const badges = [
            { title: "DMARC", ...dmarcMeta },
            { title: "SPF", ...spfMeta },
            { title: "TAKEOVER", ...cnameMeta }
        ];

        const radarBlips = [
            { a: 0.75, d: 0.52, label: `DMARC: ${dmarcMeta.label}`, col: dmarcMeta.color },
            { a: 2.55, d: 0.74, label: `SPF: ${spfMeta.label}`, col: spfMeta.color },
            { a: 4.45, d: 0.80, label: `CNAME: ${cnameMeta.label}`, col: cnameMeta.color }
        ];

        function drawRadarWidget(rCx, rCy, rRadius) {
            [0.33, 0.66, 1.0].forEach((scale) => {
                ctx.strokeStyle = "rgba(148, 163, 184, 0.16)";
                ctx.lineWidth = 1.2;
                ctx.beginPath();
                ctx.arc(rCx, rCy, rRadius * scale, 0, Math.PI * 2);
                ctx.stroke();
            });
            ctx.strokeStyle = "rgba(148, 163, 184, 0.10)";
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(rCx - rRadius, rCy); ctx.lineTo(rCx + rRadius, rCy);
            ctx.moveTo(rCx, rCy - rRadius); ctx.lineTo(rCx, rCy + rRadius);
            ctx.stroke();

            const sweep = (elapsedSec * 1.55) % (Math.PI * 2);
            ctx.save();
            ctx.beginPath();
            ctx.moveTo(rCx, rCy);
            ctx.arc(rCx, rCy, rRadius, sweep - 0.65, sweep, false);
            ctx.closePath();
            const beamGrad = ctx.createRadialGradient(rCx, rCy, 0, rCx, rCy, rRadius);
            beamGrad.addColorStop(0, "rgba(16, 185, 129, 0.28)");
            beamGrad.addColorStop(1, "rgba(16, 185, 129, 0.02)");
            ctx.fillStyle = beamGrad;
            ctx.fill();
            ctx.restore();

            ctx.strokeStyle = "#34d399";
            ctx.lineWidth = 2;
            ctx.beginPath();
            ctx.moveTo(rCx, rCy);
            ctx.lineTo(rCx + Math.cos(sweep) * rRadius, rCy + Math.sin(sweep) * rRadius);
            ctx.stroke();

            radarBlips.forEach((b) => {
                const bx = rCx + Math.cos(b.a) * (rRadius * b.d);
                const by = rCy + Math.sin(b.a) * (rRadius * b.d);
                const angleDelta = Math.abs(((sweep - b.a + Math.PI * 3) % (Math.PI * 2)) - Math.PI);
                const pingBoost = angleDelta < 0.6 ? (1 - angleDelta / 0.6) : 0;

                ctx.fillStyle = b.col;
                ctx.beginPath();
                ctx.arc(bx, by, 4.5 + pingBoost * 2, 0, Math.PI * 2);
                ctx.fill();

                ctx.strokeStyle = b.col;
                ctx.globalAlpha = 0.35 + pingBoost * 0.55;
                ctx.lineWidth = 1.4;
                ctx.beginPath();
                ctx.arc(bx, by, 9 + pingBoost * 8, 0, Math.PI * 2);
                ctx.stroke();
                ctx.globalAlpha = 1.0;

                ctx.fillStyle = "#e2e8f0";
                ctx.font = "bold 11px ui-monospace, SFMono-Regular, monospace";
                ctx.fillText(b.label, bx + 12, by + 4);
            });

            const catX = rCx + Math.sin(elapsedSec * 1.15) * (rRadius * 0.32);
            const catY = rCy + Math.cos(elapsedSec * 1.35) * (rRadius * 0.26);
            drawAstroCat(ctx, catX, catY, isPortrait ? 1.85 : 2.05);
        }

        const timeLabel = formatElapsedMMSS(elapsedSec);
        const pad = isPortrait ? 32 : 36;

        // Top Bar
        const headH = isPortrait ? 72 : 60;
        drawBox(ctx, pad, pad, w - pad * 2, headH, 16, "rgba(15, 23, 42, 0.88)", "rgba(148, 163, 184, 0.20)", 1.2);

        const recPulse = 0.5 + 0.5 * Math.sin(elapsedSec * 5);
        ctx.fillStyle = "#10b981";
        ctx.beginPath();
        ctx.arc(pad + 26, pad + headH / 2, 6, 0, Math.PI * 2);
        ctx.fill();
        ctx.strokeStyle = `rgba(16, 185, 129, ${0.25 + recPulse * 0.4})`;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(pad + 26, pad + headH / 2, 10 + recPulse * 2, 0, Math.PI * 2);
        ctx.stroke();

        ctx.fillStyle = "#f8fafc";
        ctx.font = `bold ${isPortrait ? 19 : 17}px system-ui, -apple-system, sans-serif`;
        ctx.fillText("ORBIT SECURITY", pad + 48, pad + (isPortrait ? 33 : 29));

        ctx.fillStyle = "#94a3b8";
        ctx.font = "600 11px ui-monospace, SFMono-Regular, monospace";
        ctx.fillText("RFC-8484 PASSIVE PERIMETER TELEMETRY", pad + 48, pad + (isPortrait ? 52 : 47));

        drawBox(ctx, w - pad - 122, pad + (headH - 34) / 2, 108, 34, 10, "rgba(2, 6, 23, 0.78)", "rgba(56, 189, 248, 0.35)", 1);
        ctx.fillStyle = "#38bdf8";
        ctx.font = "bold 12px ui-monospace, SFMono-Regular, monospace";
        ctx.textAlign = "center";
        ctx.fillText(`LIVE · ${timeLabel}`, w - pad - 68, pad + headH / 2 + 4);
        ctx.textAlign = "left";

        if (isPortrait) {
            // PORTRAIT 720x1280
            const cardY = pad + headH + 22;
            const cardW = w - pad * 2;
            const cardH = 356;
            drawBox(ctx, pad, cardY, cardW, cardH, 22, "rgba(15, 23, 42, 0.90)", "rgba(148, 163, 184, 0.22)", 1.4);

            // Top pill
            const pillText = telemetry.isLive ? "VERIFIED PASSIVE AUDIT" : "PREVIEW · RUN LIVE SCAN";
            drawBox(ctx, pad + 24, cardY + 24, 215, 28, 8, "rgba(56, 189, 248, 0.12)", "rgba(56, 189, 248, 0.35)", 1);
            ctx.fillStyle = "#38bdf8";
            ctx.font = "bold 11px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText(pillText, pad + 36, cardY + 42);

            ctx.fillStyle = "#ffffff";
            ctx.font = "bold 28px system-ui, -apple-system, sans-serif";
            ctx.fillText(telemetry.domain.slice(0, 24), pad + 24, cardY + 94);

            ctx.fillStyle = "#94a3b8";
            ctx.font = "14px system-ui, -apple-system, sans-serif";
            ctx.fillText("Zero-Server DNS-over-HTTPS Inspection", pad + 24, cardY + 120);

            // Score ring
            const gR = 52;
            const gX = pad + cardW - gR - 28;
            const gY = cardY + 88;
            ctx.strokeStyle = "rgba(51, 65, 85, 0.65)";
            ctx.lineWidth = 10;
            ctx.beginPath(); ctx.arc(gX, gY, gR, 0, Math.PI * 2); ctx.stroke();

            ctx.strokeStyle = scoreColor;
            ctx.lineWidth = 10;
            ctx.lineCap = "round";
            ctx.beginPath(); ctx.arc(gX, gY, gR, -Math.PI / 2, -Math.PI / 2 + arcRatio * Math.PI * 2); ctx.stroke();
            ctx.lineCap = "butt";

            ctx.fillStyle = "#ffffff";
            ctx.font = "bold 26px ui-monospace, SFMono-Regular, monospace";
            ctx.textAlign = "center";
            ctx.fillText(displayScore !== null ? String(displayScore) : "DoH", gX, gY + 4);
            ctx.fillStyle = "#94a3b8";
            ctx.font = "bold 11px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText(displayScore !== null ? "/100" : "READY", gX, gY + 22);
            ctx.textAlign = "left";

            // Grade pill
            drawBox(ctx, pad + 24, cardY + 144, 152, 40, 10, "rgba(2, 6, 23, 0.72)", scoreColor, 1.4);
            ctx.fillStyle = scoreColor;
            ctx.font = "bold 16px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText(telemetry.isLive ? `GRADE: ${telemetry.grade}` : "MODE: READY", pad + 38, cardY + 170);

            // 3 Staggered Metric Tiles
            const tileW = (cardW - 48 - 20) / 3;
            const tileH = 114;
            const tileY = cardY + 214;
            badges.forEach((b, idx) => {
                const reveal = easeOutCubic((elapsedSec - (0.6 + idx * 0.22)) / 0.5);
                ctx.save();
                ctx.globalAlpha = Math.max(0.15, reveal);
                const bx = pad + 24 + idx * (tileW + 10);
                const dy = (1 - reveal) * 10;
                drawBox(ctx, bx, tileY + dy, tileW, tileH, 14, b.bg, b.color, 1.2);
                ctx.fillStyle = "#94a3b8";
                ctx.font = "bold 11px ui-monospace, SFMono-Regular, monospace";
                ctx.fillText(b.title, bx + 14, tileY + dy + 28);
                ctx.fillStyle = b.color;
                ctx.font = "bold 15px system-ui, -apple-system, sans-serif";
                ctx.fillText(b.label, bx + 14, tileY + dy + 58);
                ctx.fillStyle = "#cbd5e1";
                ctx.font = "11px ui-monospace, SFMono-Regular, monospace";
                ctx.fillText(b.sub.slice(0, 18), bx + 14, tileY + dy + 88);
                ctx.restore();
            });

            // Radar Pane
            const radarY = cardY + cardH + 22;
            const radarH = 446;
            drawBox(ctx, pad, radarY, cardW, radarH, 22, "rgba(15, 23, 42, 0.88)", "rgba(148, 163, 184, 0.20)", 1.2);
            ctx.fillStyle = "#38bdf8";
            ctx.font = "bold 12px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText("PERIMETER SWEEP // LIVE SIGNALS", pad + 24, radarY + 34);
            drawRadarWidget(w / 2, radarY + 236, 152);

            // Summary strip
            const commsY = radarY + radarH + 22;
            const commsH = 92;
            drawBox(ctx, pad, commsY, cardW, commsH, 16, "rgba(15, 23, 42, 0.90)", "rgba(16, 185, 129, 0.30)", 1.2);
            ctx.fillStyle = "#34d399";
            ctx.font = "bold 11px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText("AUDIT SUMMARY", pad + 22, commsY + 28);
            ctx.fillStyle = "#f1f5f9";
            ctx.font = "600 14px system-ui, -apple-system, sans-serif";
            ctx.fillText(telemetry.summaryLine.slice(0, 62), pad + 22, commsY + 58);
        } else {
            // LANDSCAPE 1280x720 (Optimal 16:9 X Feed)
            const paneY = pad + headH + 20;
            const gap = 20;
            const leftW = Math.round((w - pad * 2 - gap) * 0.56);
            const rightW = (w - pad * 2 - gap) - leftW;
            const paneH = h - paneY - 62;

            // Left Scorecard Pane
            drawBox(ctx, pad, paneY, leftW, paneH, 20, "rgba(15, 23, 42, 0.90)", "rgba(148, 163, 184, 0.22)", 1.4);

            const pillText = telemetry.isLive ? "VERIFIED PASSIVE AUDIT" : "PREVIEW · RUN LIVE SCAN";
            drawBox(ctx, pad + 24, paneY + 24, 212, 26, 8, "rgba(56, 189, 248, 0.12)", "rgba(56, 189, 248, 0.35)", 1);
            ctx.fillStyle = "#38bdf8";
            ctx.font = "bold 11px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText(pillText, pad + 35, paneY + 41);

            ctx.fillStyle = "#ffffff";
            ctx.font = "bold 30px system-ui, -apple-system, sans-serif";
            ctx.fillText(telemetry.domain.slice(0, 26), pad + 24, paneY + 94);

            ctx.fillStyle = "#94a3b8";
            ctx.font = "14px system-ui, -apple-system, sans-serif";
            ctx.fillText("Zero-Server RFC-8484 DNS & Attack Surface Audit", pad + 24, paneY + 120);

            // Score Ring
            const gR = 52;
            const gX = pad + leftW - gR - 30;
            const gY = paneY + 86;
            ctx.strokeStyle = "rgba(51, 65, 85, 0.65)";
            ctx.lineWidth = 10;
            ctx.beginPath(); ctx.arc(gX, gY, gR, 0, Math.PI * 2); ctx.stroke();

            ctx.strokeStyle = scoreColor;
            ctx.lineWidth = 10;
            ctx.lineCap = "round";
            ctx.beginPath(); ctx.arc(gX, gY, gR, -Math.PI / 2, -Math.PI / 2 + arcRatio * Math.PI * 2); ctx.stroke();
            ctx.lineCap = "butt";

            ctx.fillStyle = "#ffffff";
            ctx.font = "bold 26px ui-monospace, SFMono-Regular, monospace";
            ctx.textAlign = "center";
            ctx.fillText(displayScore !== null ? String(displayScore) : "DoH", gX, gY + 4);
            ctx.fillStyle = "#94a3b8";
            ctx.font = "bold 11px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText(displayScore !== null ? "/100" : "READY", gX, gY + 22);
            ctx.textAlign = "left";

            // Grade Pill
            drawBox(ctx, pad + 24, paneY + 146, 152, 38, 10, "rgba(2, 6, 23, 0.75)", scoreColor, 1.4);
            ctx.fillStyle = scoreColor;
            ctx.font = "bold 16px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText(telemetry.isLive ? `GRADE: ${telemetry.grade}` : "MODE: READY", pad + 38, paneY + 170);

            // 3 Metric Tiles
            const tileW = (leftW - 48 - 20) / 3;
            const tileH = 112;
            const tileY = paneY + 210;
            badges.forEach((b, idx) => {
                const reveal = easeOutCubic((elapsedSec - (0.6 + idx * 0.22)) / 0.5);
                ctx.save();
                ctx.globalAlpha = Math.max(0.15, reveal);
                const bx = pad + 24 + idx * (tileW + 10);
                const dy = (1 - reveal) * 10;
                drawBox(ctx, bx, tileY + dy, tileW, tileH, 14, b.bg, b.color, 1.2);
                ctx.fillStyle = "#94a3b8";
                ctx.font = "bold 11px ui-monospace, SFMono-Regular, monospace";
                ctx.fillText(b.title, bx + 14, tileY + dy + 28);
                ctx.fillStyle = b.color;
                ctx.font = "bold 15px system-ui, -apple-system, sans-serif";
                ctx.fillText(b.label, bx + 14, tileY + dy + 58);
                ctx.fillStyle = "#cbd5e1";
                ctx.font = "11px ui-monospace, SFMono-Regular, monospace";
                ctx.fillText(b.sub.slice(0, 18), bx + 14, tileY + dy + 88);
                ctx.restore();
            });

            // Summary Box
            const sumY = tileY + tileH + 22;
            const sumH = paneH - (sumY - paneY) - 24;
            drawBox(ctx, pad + 24, sumY, leftW - 48, sumH, 14, "rgba(2, 6, 23, 0.72)", "rgba(16, 185, 129, 0.28)", 1.1);
            ctx.fillStyle = "#34d399";
            ctx.font = "bold 11px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText("AUDIT SUMMARY", pad + 40, sumY + 28);
            ctx.fillStyle = "#f1f5f9";
            ctx.font = "600 15px system-ui, -apple-system, sans-serif";
            ctx.fillText(telemetry.summaryLine.slice(0, 68), pad + 40, sumY + 58);
            ctx.fillStyle = "#94a3b8";
            ctx.font = "12px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText("100% Client-Side · Zero Server Storage · RFC 8484 DoH", pad + 40, sumY + 86);

            // Right Radar Pane
            const rightX = pad + leftW + gap;
            drawBox(ctx, rightX, paneY, rightW, paneH, 20, "rgba(15, 23, 42, 0.88)", "rgba(148, 163, 184, 0.20)", 1.2);
            ctx.fillStyle = "#38bdf8";
            ctx.font = "bold 12px ui-monospace, SFMono-Regular, monospace";
            ctx.fillText("PERIMETER SWEEP // LIVE SIGNALS", rightX + 24, paneY + 34);
            drawRadarWidget(rightX + rightW / 2, paneY + paneH / 2 + 12, Math.min(168, rightW * 0.36));
        }

        // Clean Footer
        ctx.fillStyle = "#94a3b8";
        ctx.font = "600 13px ui-monospace, SFMono-Regular, monospace";
        ctx.textAlign = "center";
        ctx.fillText("cmfh009.github.io/Orbit-Security   ·   @_arsoncode", w / 2, h - 24);
        ctx.textAlign = "left";
    }

    function createMobileCanvasStream() {
        const opts = (arguments.length > 0 && arguments[0] && typeof arguments[0] === "object") ? arguments[0] : {};
        const canvas = document.createElement("canvas");
        const isPortrait = opts.aspect === "portrait"
            ? true
            : opts.aspect === "landscape"
                ? false
                : (typeof window !== "undefined" && window.innerHeight >= window.innerWidth);
        const baseW = isPortrait ? 720 : 1280;
        const baseH = isPortrait ? 1280 : 720;
        canvas.width = baseW;
        canvas.height = baseH;
        canvas.id = "orbit-capture-canvas";
        canvas.style.cssText = "position: fixed; top: 0; left: 0; width: 1px; height: 1px; opacity: 0.01; pointer-events: none; z-index: -9999;";
        if (typeof document !== "undefined" && document.body) {
            document.body.appendChild(canvas);
        }
        const ctx = canvas.getContext("2d");
        const telemetry = resolveClipTelemetry();

        const starColors = ["#10b981", "#38bdf8", "#cbd5e1", "#ffffff"];
        const clipStars = [];
        for (let i = 0; i < 45; i++) {
            clipStars.push({
                x: Math.random() * baseW,
                y: Math.random() * baseH,
                size: Math.random() < 0.3 ? 2 : 1.5,
                color: starColors[Math.floor(Math.random() * starColors.length)],
                speed: 0.2 + Math.random() * 0.5,
                opacity: 0.2 + Math.random() * 0.5,
                twinkle: Math.random() * Math.PI * 2
            });
        }

        const startMs = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        let stopped = false;
        let rafId = null;
        let fallbackInterval = null;

        const renderFrame = () => {
            if (!ctx || stopped) return;
            const nowMs = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
            const elapsedSec = Math.max(0, (nowMs - startMs) / 1000);
            drawScorecardCanvasFrame(ctx, baseW, baseH, elapsedSec, telemetry, clipStars, isPortrait);
        };

        const tick = () => {
            if (stopped) return;
            renderFrame();
            if (typeof requestAnimationFrame === "function") {
                rafId = requestAnimationFrame(tick);
            }
        };

        renderFrame();
        if (typeof requestAnimationFrame === "function") {
            rafId = requestAnimationFrame(tick);
        } else {
            fallbackInterval = setInterval(renderFrame, 33);
        }

        const streamFn = canvas.captureStream || canvas.webkitCaptureStream || canvas.mozCaptureStream;
        if (!streamFn) {
            stopped = true;
            if (rafId && typeof cancelAnimationFrame === "function") cancelAnimationFrame(rafId);
            if (fallbackInterval) clearInterval(fallbackInterval);
            if (canvas.parentNode) canvas.parentNode.removeChild(canvas);
            throw new Error("Canvas captureStream is not supported on this browser.");
        }

        const stream = streamFn.call(canvas, 30);
        stream._clipWidth = baseW;
        stream._clipHeight = baseH;
        stream._canvasCleanup = () => {
            stopped = true;
            if (rafId && typeof cancelAnimationFrame === "function") cancelAnimationFrame(rafId);
            if (fallbackInterval) clearInterval(fallbackInterval);
            if (canvas.parentNode) canvas.parentNode.removeChild(canvas);
        };
        stream.getTracks().forEach((track) => {
            const origStop = track.stop.bind(track);
            track.stop = () => {
                if (stream._canvasCleanup) stream._canvasCleanup();
                origStop();
            };
        });
        return stream;
    }

    function exportScorecardPng(aspect) {
        const isPortrait = aspect === "portrait";
        const w = isPortrait ? 720 : 1280;
        const h = isPortrait ? 1280 : 720;
        const canvas = document.createElement("canvas");
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext("2d");
        if (!ctx) return null;
        const telemetry = resolveClipTelemetry();
        const stars = [];
        for (let i = 0; i < 40; i++) {
            stars.push({
                x: (i * 97) % w,
                y: (i * 173) % h,
                size: i % 3 === 0 ? 2 : 1.5,
                color: i % 2 === 0 ? "#38bdf8" : "#cbd5e1",
                speed: 0.3,
                opacity: 0.35,
                twinkle: i
            });
        }
        drawScorecardCanvasFrame(ctx, w, h, 3.6, telemetry, stars, isPortrait);
        return { dataUrl: canvas.toDataURL("image/png"), telemetry, width: w, height: h };
    }

    function ensureClipDialog() {
        let dialog = document.getElementById("orbit-clip-share-modal");
        if (dialog && dialog.tagName !== "DIALOG") {
            dialog.remove();
            dialog = null;
        }
        if (!dialog) {
            dialog = document.createElement("dialog");
            dialog.id = "orbit-clip-share-modal";
            dialog.setAttribute("closedby", "any");
            dialog.setAttribute("aria-labelledby", "orbit-clip-dialog-title");
            dialog.className = "orbit-clip-dialog";
            document.body.appendChild(dialog);

            // Light-dismiss fallback for browsers without native <dialog closedby="any"> (e.g., Safari)
            if (typeof HTMLDialogElement !== "undefined" && !("closedBy" in HTMLDialogElement.prototype)) {
                const isOutside = (e) => {
                    const r = dialog.getBoundingClientRect();
                    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
                };
                let pressedOutside = false;
                dialog.addEventListener("pointerdown", (e) => { pressedOutside = isOutside(e); });
                dialog.addEventListener("pointerup", (e) => {
                    if (pressedOutside && isOutside(e) && dialog.open) dialog.close();
                });
            }

            dialog.addEventListener("close", () => {
                const vid = dialog.querySelector("video");
                if (vid && typeof vid.pause === "function") {
                    try { vid.pause(); } catch (_) {}
                }
                dialog.returnValue = "";
            });
        }
        return dialog;
    }

    function openClipDialog(dialog) {
        if (!dialog) return;
        hideSpeechBubble();
        if (typeof dialog.showModal === "function") {
            if (!dialog.open) dialog.showModal();
        } else {
            dialog.setAttribute("open", "");
            dialog.classList.remove("hidden");
        }
    }

    function closeClipDialog() {
        const dialog = document.getElementById("orbit-clip-share-modal");
        if (!dialog) return;
        const vid = dialog.querySelector("video");
        if (vid && typeof vid.pause === "function") {
            try { vid.pause(); } catch (_) {}
        }
        if (typeof dialog.close === "function" && dialog.open) {
            dialog.close();
        } else {
            dialog.removeAttribute("open");
            dialog.classList.add("hidden");
        }
    }

    function legacyCopyClipText(text) {
        const previousFocus = document.activeElement;
        const field = document.createElement("textarea");
        field.value = text;
        field.setAttribute("readonly", "");
        field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
        document.body.appendChild(field);
        field.select();
        try {
            return document.execCommand("copy");
        } catch (_) {
            return false;
        } finally {
            field.remove();
            if (previousFocus && typeof previousFocus.focus === "function") {
                try { previousFocus.focus({ preventScroll: true }); } catch (_) {}
            }
        }
    }

    async function copyClipPostText(button, textarea, statusEl) {
        const text = textarea ? textarea.value.trim() : "";
        if (!text) return;
        let ok = false;
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(text);
                ok = true;
            } else {
                ok = legacyCopyClipText(text);
            }
        } catch (_) {
            ok = legacyCopyClipText(text);
        }

        if (clipCopyStatusTimer) clearTimeout(clipCopyStatusTimer);
        if (button) {
            button.removeAttribute("data-copied");
            button.removeAttribute("data-failed");
            void button.offsetWidth;
            button.setAttribute(ok ? "data-copied" : "data-failed", "");
        }
        if (statusEl) {
            let msg = ok ? "Copied post text" : "Copy failed";
            if (msg === lastCopyStatusMessage) msg += "\u00A0";
            lastCopyStatusMessage = msg;
            statusEl.textContent = "";
            if (typeof requestAnimationFrame === "function") {
                requestAnimationFrame(() => { statusEl.textContent = msg; });
            } else {
                statusEl.textContent = msg;
            }
        }
        clipCopyStatusTimer = setTimeout(() => {
            if (button) {
                button.removeAttribute("data-copied");
                button.removeAttribute("data-failed");
            }
            if (statusEl) statusEl.textContent = "";
        }, 2200);
    }

    function openRecordStudioDialog() {
        const dialog = ensureClipDialog();
        const telemetry = resolveClipTelemetry();
        const safeDomain = escapeClipHtml(telemetry.domain);
        const scoreCls = telemetry.score >= 80 ? "text-emerald-400" : (telemetry.score >= 50 ? "text-amber-400" : "text-rose-400");
        const statusPill = telemetry.isLive
            ? `<span class="${scoreCls} font-bold">${telemetry.score}/100 · Grade ${escapeClipHtml(telemetry.grade)}</span>`
            : `<span class="text-sky-400">Preview mode (run a scan first for live scores)</span>`;

        dialog.innerHTML = `
            <div class="orbit-clip-shell">
                <div class="flex items-center justify-between border-b border-slate-800 pb-3">
                    <div>
                        <h2 id="orbit-clip-dialog-title" class="text-sm font-bold text-white tracking-tight">Clip Studio for X</h2>
                        <p class="text-[11px] font-mono text-slate-400 mt-0.5">${safeDomain} · ${statusPill}</p>
                    </div>
                    <button type="button" data-sc-action="close-clip-modal" aria-label="Close Clip Studio" class="min-w-[36px] min-h-[36px] rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 flex items-center justify-center text-lg cursor-pointer transition-colors">&times;</button>
                </div>

                <div class="space-y-2.5">
                    <div class="p-3.5 rounded-xl bg-slate-900/90 border border-emerald-500/35 space-y-2.5">
                        <div class="flex items-center justify-between gap-2">
                            <div>
                                <div class="text-xs font-bold text-white">Animated Scorecard Clip (5s)</div>
                                <div class="text-[11px] text-slate-400">Instant X-ready video of your audit. No screen-share prompt.</div>
                            </div>
                            <span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-mono text-[10px] font-bold shrink-0">BEST FOR X</span>
                        </div>
                        <div class="flex items-center gap-2">
                            <button type="button" id="orbit-studio-card-16-9" autofocus class="flex-1 min-h-[40px] px-3 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-mono font-bold text-xs cursor-pointer transition-colors">
                                Record 16:9 (X Feed)
                            </button>
                            <button type="button" id="orbit-studio-card-9-16" class="flex-1 min-h-[40px] px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 font-mono font-bold text-xs cursor-pointer transition-colors">
                                Record 9:16 (Vertical)
                            </button>
                        </div>
                    </div>

                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        <button type="button" id="orbit-studio-live-tab" class="text-left p-3 rounded-xl bg-slate-900/70 hover:bg-slate-800/90 border border-slate-800 hover:border-cyan-500/40 cursor-pointer transition-colors space-y-1">
                            <div class="text-xs font-bold text-cyan-300">Live Tab Capture</div>
                            <div class="text-[11px] text-slate-400 leading-snug">Record your live browser tab, scanner, or Astro-Cat tricks (up to 60s).</div>
                        </button>
                        <button type="button" id="orbit-studio-png-card" class="text-left p-3 rounded-xl bg-slate-900/70 hover:bg-slate-800/90 border border-slate-800 hover:border-emerald-500/40 cursor-pointer transition-colors space-y-1">
                            <div class="text-xs font-bold text-emerald-300">Instant PNG Card</div>
                            <div class="text-[11px] text-slate-400 leading-snug">Download a crisp 1280×720 scorecard image and open X composer.</div>
                        </button>
                    </div>
                </div>
            </div>
        `;

        const btn16 = document.getElementById("orbit-studio-card-16-9");
        const btn9 = document.getElementById("orbit-studio-card-9-16");
        const btnLive = document.getElementById("orbit-studio-live-tab");
        const btnPng = document.getElementById("orbit-studio-png-card");

        if (btn16) btn16.onclick = () => { closeClipDialog(); startScreenRecording({ mode: "card", aspect: "landscape" }); };
        if (btn9) btn9.onclick = () => { closeClipDialog(); startScreenRecording({ mode: "card", aspect: "portrait" }); };
        if (btnLive) btnLive.onclick = () => { closeClipDialog(); startScreenRecording({ mode: "display" }); };
        if (btnPng) btnPng.onclick = () => {
            const snap = exportScorecardPng("landscape");
            if (!snap) return;
            const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
            const pngName = `orbit-security-${snap.telemetry.domain}-${ts}.png`;
            const a = document.createElement("a");
            a.href = snap.dataUrl;
            a.download = pngName;
            document.body.appendChild(a);
            a.click();
            setTimeout(() => { try { a.remove(); } catch (_) {} }, 120);
            const postText = buildDefaultXPostText(snap.telemetry);
            const shareUrl = (snap.telemetry && snap.telemetry.isLive && snap.telemetry.domain)
                ? `https://cmfh009.github.io/Orbit-Security/?domain=${encodeURIComponent(snap.telemetry.domain)}#audit-terminal`
                : "https://cmfh009.github.io/Orbit-Security/#audit-terminal";
            const xUrl = `https://x.com/intent/tweet?text=${encodeURIComponent(postText)}&url=${encodeURIComponent(shareUrl)}`;
            closeClipDialog();
            window.open(xUrl, "_blank", "noopener,noreferrer");
            playCoin();
        };

        openClipDialog(dialog);
    }

    function showClipSavedShareBanner(blob, fileExt, filename, meta) {
        try {
            if (lastRecordedClipUrl) {
                window.URL.revokeObjectURL(lastRecordedClipUrl);
            }
            lastRecordedClipUrl = URL.createObjectURL(blob);
            const mimeType = fileExt === "mp4" ? "video/mp4" : "video/webm";
            try {
                lastRecordedClipFile = new File([blob], filename, { type: mimeType, lastModified: Date.now() });
            } catch (_) {
                try {
                    blob.name = filename;
                    lastRecordedClipFile = blob;
                } catch (_2) {
                    lastRecordedClipFile = null;
                }
            }

            const telemetry = resolveClipTelemetry();
            const safeDomain = escapeClipHtml(telemetry.domain);
            const safeFilename = escapeClipHtml(filename);
            const defaultPostText = buildDefaultXPostText(telemetry);
            const shareUrl = (telemetry && telemetry.isLive && telemetry.domain)
                ? `https://cmfh009.github.io/Orbit-Security/?domain=${encodeURIComponent(telemetry.domain)}#audit-terminal`
                : "https://cmfh009.github.io/Orbit-Security/#audit-terminal";

            const clipMeta = meta || {};
            const durationStr = clipMeta.durationSec ? `${clipMeta.durationSec.toFixed(1)}s` : "";
            const sizeStr = formatClipBytes(blob.size);
            const resStr = (clipMeta.width && clipMeta.height) ? `${clipMeta.width}×${clipMeta.height}` : "";
            const isMp4 = fileExt === "mp4";
            const formatBadge = isMp4 ? "MP4 · X-Ready" : "WebM · Browser Native";
            const metaLine = [formatBadge, resStr, durationStr, sizeStr].filter(Boolean).join(" · ");

            let canShareFiles = false;
            try {
                if (isMobileOrTouchDevice() && navigator.share && lastRecordedClipFile && typeof navigator.canShare === "function") {
                    canShareFiles = navigator.canShare({ files: [lastRecordedClipFile] });
                }
            } catch (_) {
                canShareFiles = false;
            }

            const dialog = ensureClipDialog();
            dialog.innerHTML = `
                <div class="orbit-clip-shell">
                    <div class="flex items-center justify-between border-b border-slate-800 pb-2.5">
                        <div>
                            <h2 id="orbit-clip-dialog-title" class="text-sm font-bold text-white tracking-tight">Clip Ready for X</h2>
                            <p class="text-[11px] font-mono text-slate-400 mt-0.5">${escapeClipHtml(metaLine)}</p>
                        </div>
                        <button type="button" data-sc-action="close-clip-modal" aria-label="Close Clip Preview" class="min-w-[36px] min-h-[36px] rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 flex items-center justify-center text-lg cursor-pointer transition-colors">&times;</button>
                    </div>

                    <div class="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-950">
                        <video id="orbit-clip-preview-video" controls playsinline webkit-playsinline muted autoplay loop class="w-full max-h-56 bg-slate-950 object-contain"></video>
                    </div>

                    ${!isMp4 ? `<p class="text-[11px] font-mono text-amber-300/90 bg-amber-500/10 border border-amber-500/25 rounded-lg px-2.5 py-1.5 leading-snug">Browser recorded WebM. If X rejects WebM upload, use Save PNG below for an instant X-ready card.</p>` : ""}

                    <div class="space-y-1.5">
                        <div class="flex items-center justify-between text-[11px] font-mono">
                            <label for="orbit-x-post-draft" class="text-slate-300 font-semibold">X Post Text (${safeDomain})</label>
                            <span id="orbit-x-char-count" class="text-slate-400">0 / 280</span>
                        </div>
                        <textarea id="orbit-x-post-draft" rows="3" class="w-full rounded-xl bg-slate-950 border border-slate-700 focus:border-emerald-400 focus:outline-none px-3 py-2 text-xs text-slate-100 font-sans leading-relaxed resize-none"></textarea>
                        <div class="flex items-center justify-between gap-2">
                            <span class="text-[10px] font-mono text-slate-500 truncate" title="${safeFilename}">${safeFilename}</span>
                            <div class="flex items-center gap-2 shrink-0">
                                <span id="orbit-clip-copy-status" role="status" class="text-[11px] font-mono text-emerald-400"></span>
                                <button type="button" id="orbit-clip-copy-text-btn" class="min-h-[30px] px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-mono text-[11px] font-semibold cursor-pointer transition-colors">Copy Text</button>
                            </div>
                        </div>
                    </div>

                    <div class="flex flex-col gap-2 pt-1">
                        <button type="button" id="orbit-native-share-clip-btn" autofocus class="w-full min-h-[44px] px-4 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-mono font-bold text-xs uppercase tracking-wide cursor-pointer flex items-center justify-center gap-2 transition-colors">
                            <span>${canShareFiles ? "Share Video to X" : "Save Video & Open X"}</span>
                        </button>
                        <div class="grid grid-cols-3 gap-2">
                            <a id="orbit-clip-save-link" class="min-h-[38px] px-2.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-emerald-300 border border-slate-700 font-mono font-bold text-[11px] cursor-pointer flex items-center justify-center transition-colors">Save Video</a>
                            <button type="button" id="orbit-clip-save-png-btn" class="min-h-[38px] px-2.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-cyan-300 border border-slate-700 font-mono font-bold text-[11px] cursor-pointer flex items-center justify-center transition-colors">Save PNG</button>
                            <button type="button" id="orbit-clip-retake-btn" class="min-h-[38px] px-2.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 font-mono font-bold text-[11px] cursor-pointer flex items-center justify-center transition-colors">Retake</button>
                        </div>
                        ${!canShareFiles ? `<p class="text-[10px] font-mono text-slate-500 text-center">Desktop X opens with your text pre-filled — drag the saved video into the X composer.</p>` : ""}
                    </div>
                </div>
            `;

            const videoEl = document.getElementById("orbit-clip-preview-video");
            const draftEl = document.getElementById("orbit-x-post-draft");
            const countEl = document.getElementById("orbit-x-char-count");
            const copyBtn = document.getElementById("orbit-clip-copy-text-btn");
            const copyStatus = document.getElementById("orbit-clip-copy-status");
            const primaryBtn = document.getElementById("orbit-native-share-clip-btn");
            const saveLink = document.getElementById("orbit-clip-save-link");
            const pngBtn = document.getElementById("orbit-clip-save-png-btn");
            const retakeBtn = document.getElementById("orbit-clip-retake-btn");

            if (videoEl) {
                if (clipMeta.isCanvasCard) {
                    const posterSnap = exportScorecardPng(clipMeta.height > clipMeta.width ? "portrait" : "landscape");
                    if (posterSnap && posterSnap.dataUrl) videoEl.poster = posterSnap.dataUrl;
                }
                videoEl.src = lastRecordedClipUrl;
                videoEl.play().catch(() => {});
            }
            if (saveLink) {
                saveLink.href = lastRecordedClipUrl;
                saveLink.download = filename;
            }
            if (draftEl) {
                draftEl.value = defaultPostText;
                const updateCharCount = () => {
                    // X counts URLs as 23 chars via t.co + 1 space
                    const total = draftEl.value.length + 24;
                    if (countEl) {
                        countEl.textContent = `${total} / 280`;
                        countEl.className = total > 280 ? "text-rose-400 font-bold" : "text-slate-400";
                    }
                };
                updateCharCount();
                draftEl.addEventListener("input", updateCharCount);
            }

            const getCurrentPostText = () => (draftEl && draftEl.value.trim()) ? draftEl.value.trim() : defaultPostText;
            const getCurrentXIntentUrl = () => `https://x.com/intent/tweet?text=${encodeURIComponent(getCurrentPostText())}&url=${encodeURIComponent(shareUrl)}`;

            const triggerDownload = () => {
                const dl = document.createElement("a");
                dl.href = lastRecordedClipUrl;
                dl.download = filename;
                document.body.appendChild(dl);
                dl.click();
                setTimeout(() => { try { dl.remove(); } catch (_) {} }, 120);
            };

            function triggerNativeOrFallbackShare() {
                const postText = getCurrentPostText();
                const xIntentUrl = getCurrentXIntentUrl();

                if (canShareFiles && navigator.share) {
                    navigator.share({
                        files: [lastRecordedClipFile],
                        title: `Orbit Security — ${telemetry.domain}`,
                        text: `${postText}\n${shareUrl}`
                    }).catch((err) => {
                        if (err && err.name === "AbortError") return;
                        triggerDownload();
                        window.open(xIntentUrl, "_blank", "noopener,noreferrer");
                    });
                    return;
                }

                // Desktop / non-file-share path: download video once, copy text, open X composer
                triggerDownload();
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(`${postText}\n${shareUrl}`).catch(() => {});
                }
                window.open(xIntentUrl, "_blank", "noopener,noreferrer");
            }

            if (copyBtn) {
                copyBtn.onclick = () => copyClipPostText(copyBtn, draftEl, copyStatus);
            }
            if (primaryBtn) {
                primaryBtn.onclick = (e) => {
                    e.preventDefault();
                    triggerNativeOrFallbackShare();
                };
            }
            if (pngBtn) {
                pngBtn.onclick = () => {
                    const snap = exportScorecardPng(clipMeta.height > clipMeta.width ? "portrait" : "landscape");
                    if (!snap) return;
                    const a = document.createElement("a");
                    a.href = snap.dataUrl;
                    a.download = filename.replace(/\.(mp4|webm)$/i, ".png");
                    document.body.appendChild(a);
                    a.click();
                    setTimeout(() => { try { a.remove(); } catch (_) {} }, 120);
                    playCoin();
                };
            }
            if (retakeBtn) {
                retakeBtn.onclick = () => {
                    closeClipDialog();
                    if (isMobileOrTouchDevice()) {
                        startScreenRecording({ mode: "card" });
                    } else {
                        openRecordStudioDialog();
                    }
                };
            }

            // Keep speech bubble clip links synced if referenced elsewhere
            const bubbleDlBtn = document.getElementById("bubble-dl-btn");
            const bubbleXBtn = document.getElementById("bubble-x-btn");
            const bubbleShareBtn = document.getElementById("bubble-share-btn");
            if (bubbleDlBtn) { bubbleDlBtn.href = lastRecordedClipUrl; bubbleDlBtn.download = filename; }
            if (bubbleXBtn) { bubbleXBtn.href = getCurrentXIntentUrl(); }
            if (bubbleShareBtn) {
                bubbleShareBtn.onclick = (e) => { e.preventDefault(); triggerNativeOrFallbackShare(); };
            }

            openClipDialog(dialog);
        } catch (e) {
            console.warn("Could not render clip share modal:", e);
        }
    }

    function resetRecorderUI() {
        if (recTimerInterval) {
            clearInterval(recTimerInterval);
            recTimerInterval = null;
        }
        const banner = document.getElementById("orbit-rec-banner");
        if (banner) banner.classList.add("hidden");
        const dockRecBtn = document.getElementById("dock-rec-btn");
        if (dockRecBtn) dockRecBtn.innerHTML = '<span>📹 Clip</span>';
        const touchRecBtn = document.getElementById("touch-rec-btn");
        if (touchRecBtn) touchRecBtn.innerHTML = '<span>📹 Record Clip for X</span>';
    }

    async function toggleScreenRecording() {
        if (mediaRecorder && mediaRecorder.state === "recording") {
            stopScreenRecording();
            return;
        }
        if (isStartingRecording) return;
        if (isMobileOrTouchDevice()) {
            startScreenRecording({ mode: "card" });
        } else {
            openRecordStudioDialog();
        }
    }

    async function startScreenRecording(options = {}) {
        if (isStartingRecording || (mediaRecorder && mediaRecorder.state === "recording")) return;
        isStartingRecording = true;

        try {
            if (typeof MediaRecorder === "undefined") {
                throw new Error("MediaRecorder is not supported in this browser.");
            }

            const requestedMode = options.mode || (isMobileOrTouchDevice() ? "card" : "display");
            let usingCanvasRecorder = false;

            if (requestedMode === "display" && navigator.mediaDevices && typeof navigator.mediaDevices.getDisplayMedia === "function") {
                const captureOptions = {
                    video: {
                        displaySurface: "browser",
                        width: { ideal: 1280, max: 1920 },
                        height: { ideal: 720, max: 1080 },
                        frameRate: { ideal: 30, max: 30 }
                    },
                    audio: true,
                    preferCurrentTab: true,
                    selfBrowserSurface: "include",
                    surfaceSwitching: "include",
                    systemAudio: "include"
                };

                try {
                    recStream = await navigator.mediaDevices.getDisplayMedia(captureOptions);
                } catch (captureErr) {
                    if (captureErr && (captureErr.name === "NotAllowedError" || captureErr.name === "AbortError")) {
                        throw captureErr;
                    }
                    try {
                        recStream = await navigator.mediaDevices.getDisplayMedia({
                            video: true,
                            audio: true,
                            selfBrowserSurface: "include"
                        });
                    } catch (_) {
                        recStream = createMobileCanvasStream({ aspect: options.aspect || "landscape" });
                        usingCanvasRecorder = true;
                    }
                }
            } else {
                recStream = createMobileCanvasStream({ aspect: options.aspect });
                usingCanvasRecorder = true;
            }

            recordedChunks = [];
            const hasAudioTracks = Boolean(recStream.getAudioTracks && recStream.getAudioTracks().length > 0);
            let chosenMime = "";
            let fileExt = "webm";

            const candidates = hasAudioTracks ? [
                { mime: "video/mp4;codecs=avc1.42E01E,mp4a.40.2", ext: "mp4" },
                { mime: "video/mp4;codecs=avc1,mp4a.40.2", ext: "mp4" },
                { mime: "video/mp4;codecs=avc1", ext: "mp4" },
                { mime: "video/mp4", ext: "mp4" },
                { mime: "video/webm;codecs=h264,opus", ext: "webm" },
                { mime: "video/webm;codecs=vp9,opus", ext: "webm" },
                { mime: "video/webm;codecs=vp8,opus", ext: "webm" },
                { mime: "video/webm", ext: "webm" }
            ] : [
                { mime: "video/mp4;codecs=avc1.42E01E", ext: "mp4" },
                { mime: "video/mp4;codecs=avc1", ext: "mp4" },
                { mime: "video/mp4", ext: "mp4" },
                { mime: "video/webm;codecs=h264", ext: "webm" },
                { mime: "video/webm;codecs=vp9", ext: "webm" },
                { mime: "video/webm;codecs=vp8", ext: "webm" },
                { mime: "video/webm", ext: "webm" }
            ];

            for (const c of candidates) {
                if (MediaRecorder.isTypeSupported && MediaRecorder.isTypeSupported(c.mime)) {
                    chosenMime = c.mime;
                    fileExt = c.ext;
                    break;
                }
            }

            const recorderOptions = {
                videoBitsPerSecond: usingCanvasRecorder ? 5000000 : 3000000
            };
            if (chosenMime) recorderOptions.mimeType = chosenMime;

            let activeRecorder;
            try {
                activeRecorder = new MediaRecorder(recStream, recorderOptions);
            } catch (_) {
                try {
                    activeRecorder = chosenMime ? new MediaRecorder(recStream, { mimeType: chosenMime }) : new MediaRecorder(recStream);
                } catch (_2) {
                    activeRecorder = new MediaRecorder(recStream);
                }
            }
            mediaRecorder = activeRecorder;

            if (activeRecorder.mimeType && activeRecorder.mimeType.includes("mp4")) {
                fileExt = "mp4";
            }

            const videoTrack = recStream.getVideoTracks && recStream.getVideoTracks()[0];
            const trackSettings = (videoTrack && typeof videoTrack.getSettings === "function") ? videoTrack.getSettings() : {};
            const clipWidth = recStream._clipWidth || trackSettings.width || 0;
            const clipHeight = recStream._clipHeight || trackSettings.height || 0;

            activeRecorder.ondataavailable = (e) => {
                if (e.data && e.data.size > 0) {
                    recordedChunks.push(e.data);
                }
            };

            activeRecorder.onstop = () => {
                const elapsedSec = recStartTimeMs ? Math.max(0.5, (Date.now() - recStartTimeMs) / 1000) : recSeconds;
                const finalMime = activeRecorder.mimeType || (fileExt === "mp4" ? "video/mp4" : "video/webm");
                const chunksCopy = recordedChunks.slice();
                recordedChunks = [];
                mediaRecorder = null;

                resetRecorderUI();

                if (recStream) {
                    if (recStream._canvasCleanup) recStream._canvasCleanup();
                    recStream.getTracks().forEach((track) => track.stop());
                    recStream = null;
                }

                if (chunksCopy.length === 0) {
                    showSpeechBubble("Clip was too short to save. Try recording for at least 1 second.", 4500, false, "CLIP RECORDER");
                    return;
                }

                const blob = new Blob(chunksCopy, { type: finalMime });
                const telemetry = resolveClipTelemetry();
                const timestamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
                const filename = `orbit-security-${telemetry.domain}-${timestamp}.${fileExt}`;

                playCoin();
                showClipSavedShareBanner(blob, fileExt, filename, {
                    durationSec: elapsedSec,
                    width: clipWidth,
                    height: clipHeight,
                    isCanvasCard: usingCanvasRecorder
                });
            };

            if (videoTrack) {
                videoTrack.onended = () => {
                    if (mediaRecorder && mediaRecorder.state === "recording") {
                        stopScreenRecording();
                    }
                };
            }

            recStartTimeMs = Date.now();
            recSeconds = 0;
            activeRecorder.start(250);

            const banner = document.getElementById("orbit-rec-banner");
            const timerEl = document.getElementById("orbit-rec-timer");
            if (banner) banner.classList.remove("hidden");

            const cardDurationMs = 5000;
            if (usingCanvasRecorder) {
                if (timerEl) timerEl.textContent = "5.0s";
                recTimerInterval = setInterval(() => {
                    const remainingMs = Math.max(0, cardDurationMs - (Date.now() - recStartTimeMs));
                    if (timerEl) timerEl.textContent = `${(remainingMs / 1000).toFixed(1)}s`;
                    if (remainingMs <= 0) {
                        stopScreenRecording();
                    }
                }, 100);
            } else {
                if (timerEl) timerEl.textContent = "00:00";
                recTimerInterval = setInterval(() => {
                    recSeconds = Math.floor((Date.now() - recStartTimeMs) / 1000);
                    if (timerEl) timerEl.textContent = formatElapsedMMSS(recSeconds);
                    if (recSeconds >= 60) {
                        stopScreenRecording();
                    }
                }, 250);
            }

            const dockRecBtn = document.getElementById("dock-rec-btn");
            if (dockRecBtn) dockRecBtn.innerHTML = '<span class="text-rose-400 animate-pulse">⏹ Stop</span>';
            const touchRecBtn = document.getElementById("touch-rec-btn");
            if (touchRecBtn) touchRecBtn.innerHTML = '<span class="text-rose-400 animate-pulse">⏹ Stop &amp; Preview</span>';

            playPowerUp();
        } catch (err) {
            console.warn("Screen recording cancelled or failed:", err);
            resetRecorderUI();
            if (recStream) {
                if (recStream._canvasCleanup) recStream._canvasCleanup();
                recStream.getTracks().forEach((track) => track.stop());
                recStream = null;
            }
            mediaRecorder = null;
            if (!err || (err.name !== "NotAllowedError" && err.name !== "AbortError")) {
                showSpeechBubble("Video recording isn't supported in this browser. You can still download a crisp PNG scorecard from Clip Studio.", 5500, false, "CLIP RECORDER");
            }
        } finally {
            isStartingRecording = false;
        }
    }

    function stopScreenRecording() {
        if (recTimerInterval) {
            clearInterval(recTimerInterval);
            recTimerInterval = null;
        }
        if (mediaRecorder && mediaRecorder.state === "recording") {
            mediaRecorder.stop();
        }
    }

    function startSpacePatrol() {
        if (copilot.patrolActive) return;
        clearActiveGameModes('patrol');
        copilot.patrolActive = true;
        copilot.state = 'patrol';
        copilot.patrolScore = 0;

        const patrolBtn = document.getElementById("hud-patrol-btn");
        if (patrolBtn) patrolBtn.classList.add("astro-hud-btn-active");

        playPowerUp();
        showSpeechBubble("🚨 Threat Alert! 3 rogue DNS anomalies detected! Intercepting...", 7500, false, "ASTRO-CAT // THREAT PATROL");

        // Spawn 3 Threat Bugs across the viewport
        const threats = [
            { id: 1, name: "DANGLING CNAME", color: "#ef4444", x: window.innerWidth * 0.25, y: window.innerHeight * 0.3 },
            { id: 2, name: "EXPIRED SSL", color: "#f59e0b", x: window.innerWidth * 0.70, y: window.innerHeight * 0.35 },
            { id: 3, name: "SPOOF DRIFT", color: "#a855f7", x: window.innerWidth * 0.45, y: window.innerHeight * 0.65 }
        ];

        copilot.patrolThreats = threats.map(t => {
            const el = document.createElement("div");
            el.className = "astro-threat-chip";
            el.style.cssText = `position: fixed; left: ${t.x}px; top: ${t.y}px; z-index: 99985; border-color: ${t.color}; box-shadow: 0 0 15px ${t.color};`;
            el.innerHTML = `
                <span class="threat-dot" style="background-color: ${t.color};"></span>
                <span>👾 ${t.name}</span>
            `;
            document.body.appendChild(el);
            return { ...t, el, alive: true };
        });
    }

    function clearPatrolThreats() {
        if (copilot.patrolThreats && copilot.patrolThreats.length > 0) {
            copilot.patrolThreats.forEach(t => {
                if (t.el && t.el.parentElement) {
                    t.el.parentElement.removeChild(t.el);
                }
            });
            copilot.patrolThreats = [];
        }
        copilot.patrolActive = false;
        const patrolBtn = document.getElementById("hud-patrol-btn");
        if (patrolBtn) patrolBtn.classList.remove("astro-hud-btn-active");
    }

    // =========================================================================
    // 6c. ARCADE PERIMETER DEFENSE MODE MINI-GAME
    // =========================================================================
    const DEFENSE_THREAT_SPECS = _CAT_DATA.DEFENSE_THREAT_SPECS || [];

    const defenseState = {
        active: false,
        canvas: null,
        ctx: null,
        animId: null,
        width: 720,
        height: 480,
        centerX: 360,
        centerY: 240,
        turretAngle: -Math.PI / 2,
        aimRotationSpeed: 0.065,
        perimeterRadius: 44,
        shieldHp: 100,
        score: 0,
        combo: 1,
        maxCombo: 1,
        threatsTotal: 16,
        threatsSpawned: 0,
        threatsDefeated: 0,
        lastSpawn: 0,
        spawnInterval: 1350,
        state: 'playing',
        threats: [],
        pulses: [],
        sparks: [],
        floatingScores: [],
        keys: {},
        handlersBound: false,
        lastPulseTime: 0,
        screenShake: 0,
        touchLeftInterval: null,
        touchRightInterval: null
    };

    function ensureArcadeDefenseDOM() {
        let overlay = document.getElementById("arcadeDefenseMode");
        if (!overlay) {
            overlay = document.createElement("div");
            overlay.id = "arcadeDefenseMode";
            overlay.className = "hidden fixed inset-0 z-50 bg-slate-950/95 backdrop-blur-md flex items-center justify-center p-3 sm:p-6 overflow-hidden select-none";
            overlay.innerHTML = `
                <div class="relative w-full max-w-4xl bg-slate-950 border-2 border-red-500/70 rounded-2xl shadow-[0_0_50px_rgba(239,68,68,0.35)] overflow-hidden flex flex-col max-h-[96dvh]">
                    <div class="absolute inset-0 scanlines pointer-events-none z-20 opacity-40"></div>
                    <div class="absolute top-2 left-2 w-4 h-4 border-t-2 border-l-2 border-red-400 z-30 pointer-events-none"></div>
                    <div class="absolute top-2 right-2 w-4 h-4 border-t-2 border-r-2 border-red-400 z-30 pointer-events-none"></div>
                    <div class="absolute bottom-2 left-2 w-4 h-4 border-b-2 border-l-2 border-red-400 z-30 pointer-events-none"></div>
                    <div class="absolute bottom-2 right-2 w-4 h-4 border-b-2 border-r-2 border-red-400 z-30 pointer-events-none"></div>

                    <div class="px-4 py-2.5 bg-slate-900 border-b border-red-500/40 flex items-center justify-between relative z-30 flex-shrink-0">
                        <div class="flex items-center gap-2.5">
                            <span class="w-3 h-3 rounded-full bg-red-500 animate-ping"></span>
                            <span class="font-arcade text-xs text-white uppercase tracking-wider">ASTRO-CAT // PERIMETER DEFENSE ARCADE</span>
                        </div>
                        <div class="flex items-center gap-3">
                            <div class="hidden sm:flex items-center gap-2 text-[10px] font-mono text-slate-300">
                                <span class="text-slate-500">CONTROLS:</span>
                                <kbd class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-emerald-400">←/A</kbd>
                                <kbd class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-emerald-400">→/D</kbd>
                                <span class="text-slate-500">AIM</span>
                                <kbd class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-amber-400">SPACE</kbd>
                                <span class="text-slate-500">FIRE</span>
                            </div>
                            <button type="button" id="defense-close-btn" class="min-w-[38px] min-h-[38px] px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-red-500 hover:text-slate-950 text-slate-300 border border-slate-700 font-arcade text-xs transition-all cursor-pointer flex items-center justify-center" title="Exit Defense Mode (ESC)">✕</button>
                        </div>
                    </div>

                    <div class="px-4 py-2 bg-slate-950/90 border-b border-slate-800 grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs font-mono relative z-30 flex-shrink-0">
                        <div class="flex items-center gap-2">
                            <span class="text-slate-400 text-[11px]">SHIELD:</span>
                            <div class="flex-1 bg-slate-900 rounded-full h-3 border border-slate-700 overflow-hidden relative">
                                <div id="defense-shield-bar" class="h-full bg-gradient-to-r from-emerald-500 to-teal-400 transition-all duration-200" style="width: 100%;"></div>
                            </div>
                            <span id="defense-shield-val" class="text-emerald-400 font-bold text-xs">100%</span>
                        </div>
                        <div class="flex items-center justify-between sm:justify-center gap-2">
                            <span class="text-slate-400 text-[11px]">SCORE:</span>
                            <span id="defense-score-val" class="text-amber-400 font-arcade text-xs">00000</span>
                        </div>
                        <div class="flex items-center justify-between sm:justify-center gap-2">
                            <span class="text-slate-400 text-[11px]">COMBO:</span>
                            <span id="defense-combo-val" class="text-cyan-400 font-bold text-xs">x1</span>
                        </div>
                        <div class="flex items-center justify-between sm:justify-end gap-2">
                            <span class="text-slate-400 text-[11px]">REMAINING:</span>
                            <span id="defense-threats-val" class="text-red-400 font-bold text-xs">16 THREATS</span>
                        </div>
                    </div>

                    <div class="relative flex-1 bg-slate-950 flex items-center justify-center overflow-hidden min-h-[300px] sm:min-h-[420px]">
                        <canvas id="defenseCanvas" class="w-full h-full cursor-crosshair block"></canvas>

                        <div id="defense-gameover-overlay" class="hidden absolute inset-0 bg-slate-950/90 backdrop-blur-md flex flex-col items-center justify-center p-6 text-center z-40">
                            <div class="p-6 rounded-2xl bg-slate-900 border-2 border-red-500/80 shadow-[0_0_40px_rgba(239,68,68,0.5)] max-w-md w-full space-y-4">
                                <div class="text-4xl animate-bounce">💥</div>
                                <div class="font-arcade text-xl text-red-400 tracking-wider">PERIMETER BREACHED</div>
                                <div class="text-xs text-slate-300 font-mono">CRITICAL THREAT ENTERED CLIENT DOMAIN ROOT</div>
                                <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono space-y-1.5 text-left">
                                    <div class="flex justify-between"><span class="text-slate-400">Final Score:</span><span id="gameover-score" class="text-amber-400 font-bold">0</span></div>
                                    <div class="flex justify-between"><span class="text-slate-400">Threats Neutralized:</span><span id="gameover-threats" class="text-emerald-400 font-bold">0</span></div>
                                    <div class="flex justify-between"><span class="text-slate-400">Max Combo:</span><span id="gameover-combo" class="text-cyan-400 font-bold">x1</span></div>
                                </div>
                                <div class="flex gap-2.5 pt-2">
                                    <button type="button" id="gameover-retry-btn" class="flex-1 min-h-[46px] py-2.5 rounded-xl bg-red-500 hover:bg-red-400 text-slate-950 font-bold text-xs uppercase transition-all pixel-btn cursor-pointer">Retry Defense</button>
                                    <button type="button" id="gameover-exit-btn" class="flex-1 min-h-[46px] py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold text-xs uppercase transition-all pixel-btn cursor-pointer">Exit</button>
                                </div>
                            </div>
                        </div>

                        <div id="defense-victory-overlay" class="hidden absolute inset-0 bg-slate-950/90 backdrop-blur-md flex flex-col items-center justify-center p-6 text-center z-40">
                            <div class="p-6 rounded-2xl bg-slate-900 border-2 border-emerald-500/80 shadow-[0_0_40px_rgba(16,185,129,0.5)] max-w-md w-full space-y-4">
                                <div class="text-4xl animate-bounce">🏆</div>
                                <div class="font-arcade text-xl text-emerald-400 tracking-wider">PERIMETER SECURED // GRADE: A+</div>
                                <div class="text-xs text-slate-300 font-mono">ALL INCOMING THREATS DEFLECTED & INTERCEPTED</div>
                                <div class="p-3 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono space-y-1.5 text-left">
                                    <div class="flex justify-between"><span class="text-slate-400">Final Score:</span><span id="victory-score" class="text-amber-400 font-bold">0</span></div>
                                    <div class="flex justify-between"><span class="text-slate-400">Threats Neutralized:</span><span id="victory-threats" class="text-emerald-400 font-bold">16 / 16</span></div>
                                    <div class="flex justify-between"><span class="text-slate-400">Max Combo:</span><span id="victory-combo" class="text-cyan-400 font-bold">x5</span></div>
                                    <div class="flex justify-between"><span class="text-slate-400">Clean Perimeter Bonus:</span><span id="victory-bonus" class="text-emerald-300 font-bold">+500 PTS</span></div>
                                </div>
                                <div class="flex gap-2.5 pt-2">
                                    <button type="button" id="victory-retry-btn" class="flex-1 min-h-[46px] py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs uppercase transition-all pixel-btn cursor-pointer">Play Again</button>
                                    <button type="button" id="victory-exit-btn" class="flex-1 min-h-[46px] py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold text-xs uppercase transition-all pixel-btn cursor-pointer">Close Radar</button>
                                </div>
                            </div>
                        </div>
                    </div>

                    <div class="p-3 bg-slate-900/95 border-t border-slate-800 flex items-center justify-between gap-3 relative z-30 flex-shrink-0">
                        <div class="flex items-center gap-2">
                            <button type="button" id="defense-touch-left" class="min-w-[48px] min-h-[48px] px-4 py-2.5 rounded-xl bg-slate-800 active:bg-emerald-500/30 text-white font-arcade text-xs border border-slate-700 transition-all select-none cursor-pointer flex items-center justify-center">◀ AIM L</button>
                            <button type="button" id="defense-touch-right" class="min-w-[48px] min-h-[48px] px-4 py-2.5 rounded-xl bg-slate-800 active:bg-emerald-500/30 text-white font-arcade text-xs border border-slate-700 transition-all select-none cursor-pointer flex items-center justify-center">AIM R ▶</button>
                        </div>
                        <div class="flex-1 max-w-xs">
                            <button type="button" id="defense-touch-fire" class="w-full min-h-[48px] px-5 py-2.5 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-400 active:scale-95 text-slate-950 font-arcade text-xs transition-all shadow-md shadow-emerald-500/20 select-none cursor-pointer flex items-center justify-center gap-2">
                                <span>⚡</span>
                                <span>FIRE PULSE</span>
                            </button>
                        </div>
                    </div>
                </div>
            `;
            document.body.appendChild(overlay);
        }
        return overlay;
    }

    function fireDefensePulse() {
        if (!defenseState.active || defenseState.state !== 'playing') return;
        const now = performance.now();
        if (now - defenseState.lastPulseTime < 160) return;
        defenseState.lastPulseTime = now;

        playLaser();
        const tipX = defenseState.centerX + Math.cos(defenseState.turretAngle) * (defenseState.perimeterRadius + 6);
        const tipY = defenseState.centerY + Math.sin(defenseState.turretAngle) * (defenseState.perimeterRadius + 6);
        const speed = 9.5;

        defenseState.pulses.push({
            x: tipX,
            y: tipY,
            vx: Math.cos(defenseState.turretAngle) * speed,
            vy: Math.sin(defenseState.turretAngle) * speed,
            radius: 5,
            life: 0
        });

        for (let i = 0; i < 3; i++) {
            const spread = (Math.random() - 0.5) * 0.5;
            defenseState.sparks.push({
                x: tipX,
                y: tipY,
                vx: Math.cos(defenseState.turretAngle + spread) * (Math.random() * 2 + 1),
                vy: Math.sin(defenseState.turretAngle + spread) * (Math.random() * 2 + 1),
                color: '#34d399',
                alpha: 1.0,
                decay: 0.1
            });
        }
    }

    function updateDefenseGame(now) {
        if (!defenseState.active) return;

        if (defenseState.keys['ArrowLeft'] || defenseState.keys['KeyA'] || defenseState.keys['a']) {
            defenseState.turretAngle -= defenseState.aimRotationSpeed;
        }
        if (defenseState.keys['ArrowRight'] || defenseState.keys['KeyD'] || defenseState.keys['d']) {
            defenseState.turretAngle += defenseState.aimRotationSpeed;
        }

        if (defenseState.keys['Space'] || defenseState.keys[' '] || defenseState.keys['ArrowUp'] || defenseState.keys['KeyW'] || defenseState.keys['w']) {
            fireDefensePulse();
        }

        if (defenseState.state === 'playing' && defenseState.threatsSpawned < defenseState.threatsTotal) {
            if (now - defenseState.lastSpawn > defenseState.spawnInterval) {
                defenseState.lastSpawn = now;
                const spec = DEFENSE_THREAT_SPECS[defenseState.threatsSpawned % DEFENSE_THREAT_SPECS.length];
                const theta = Math.random() * Math.PI * 2;
                const spawnDist = Math.max(defenseState.centerX, defenseState.centerY) + 60;
                const sx = defenseState.centerX + Math.cos(theta) * spawnDist;
                const sy = defenseState.centerY + Math.sin(theta) * spawnDist;

                const angleToCenter = Math.atan2(defenseState.centerY - sy, defenseState.centerX - sx);
                defenseState.threats.push({
                    type: spec.type,
                    name: spec.name,
                    symbol: spec.symbol,
                    color: spec.color,
                    pts: spec.pts,
                    radius: spec.radius,
                    x: sx,
                    y: sy,
                    vx: Math.cos(angleToCenter) * spec.speed,
                    vy: Math.sin(angleToCenter) * spec.speed,
                    hp: spec.hp
                });
                defenseState.threatsSpawned++;
                const remainingEl = document.getElementById("defense-threats-val");
                const remCount = Math.max(0, (defenseState.threatsTotal - defenseState.threatsSpawned) + defenseState.threats.length);
                if (remainingEl) remainingEl.textContent = `${remCount} THREATS`;
            }
        }

        for (let i = defenseState.pulses.length - 1; i >= 0; i--) {
            const p = defenseState.pulses[i];
            p.x += p.vx;
            p.y += p.vy;
            p.life++;

            if (p.x < -20 || p.x > defenseState.width + 20 || p.y < -20 || p.y > defenseState.height + 20) {
                defenseState.pulses.splice(i, 1);
                continue;
            }

            let hit = false;
            for (let j = defenseState.threats.length - 1; j >= 0; j--) {
                const t = defenseState.threats[j];
                const dist = Math.hypot(p.x - t.x, p.y - t.y);
                if (dist < t.radius + p.radius) {
                    hit = true;
                    playDeflect();

                    for (let s = 0; s < 12; s++) {
                        const sAngle = Math.random() * Math.PI * 2;
                        const sSpeed = Math.random() * 3 + 1;
                        defenseState.sparks.push({
                            x: t.x,
                            y: t.y,
                            vx: Math.cos(sAngle) * sSpeed,
                            vy: Math.sin(sAngle) * sSpeed,
                            color: t.color,
                            alpha: 1.0,
                            decay: 0.04
                        });
                    }

                    defenseState.threatsDefeated++;
                    defenseState.combo++;
                    if (defenseState.combo > defenseState.maxCombo) {
                        defenseState.maxCombo = defenseState.combo;
                    }
                    const earned = t.pts * defenseState.combo;
                    defenseState.score += earned;

                    defenseState.floatingScores.push({
                        text: `+${earned} (COMBO x${defenseState.combo})`,
                        color: t.color,
                        x: t.x,
                        y: t.y,
                        alpha: 1.0
                    });

                    defenseState.threats.splice(j, 1);
                    break;
                }
            }

            if (hit) {
                defenseState.pulses.splice(i, 1);
            }
        }

        for (let i = defenseState.threats.length - 1; i >= 0; i--) {
            const t = defenseState.threats[i];
            t.x += t.vx;
            t.y += t.vy;

            const distToCenter = Math.hypot(t.x - defenseState.centerX, t.y - defenseState.centerY);
            if (distToCenter <= defenseState.perimeterRadius + t.radius - 8) {
                playAlarm();
                defenseState.shieldHp = Math.max(0, defenseState.shieldHp - 25);
                defenseState.screenShake = 7;
                defenseState.combo = 1;

                for (let s = 0; s < 14; s++) {
                    const sAngle = Math.random() * Math.PI * 2;
                    defenseState.sparks.push({
                        x: t.x,
                        y: t.y,
                        vx: Math.cos(sAngle) * 3,
                        vy: Math.sin(sAngle) * 3,
                        color: '#ef4444',
                        alpha: 1.0,
                        decay: 0.05
                    });
                }

                defenseState.threats.splice(i, 1);

                if (defenseState.shieldHp <= 0) {
                    defenseState.shieldHp = 0;
                    triggerDefenseGameOver();
                    return;
                }
            }
        }

        for (let i = defenseState.sparks.length - 1; i >= 0; i--) {
            const s = defenseState.sparks[i];
            s.x += s.vx;
            s.y += s.vy;
            s.alpha -= s.decay;
            if (s.alpha <= 0) {
                defenseState.sparks.splice(i, 1);
            }
        }

        for (let i = defenseState.floatingScores.length - 1; i >= 0; i--) {
            const fs = defenseState.floatingScores[i];
            fs.y -= 0.8;
            fs.alpha -= 0.02;
            if (fs.alpha <= 0) {
                defenseState.floatingScores.splice(i, 1);
            }
        }

        const allSpawned = defenseState.threatsSpawned >= defenseState.threatsTotal;
        const noneRemaining = defenseState.threats.length === 0;
        if (defenseState.state === 'playing' && allSpawned && noneRemaining && defenseState.shieldHp > 0) {
            triggerDefenseVictory();
            return;
        }

        const shieldBar = document.getElementById("defense-shield-bar");
        const shieldVal = document.getElementById("defense-shield-val");
        const scoreVal = document.getElementById("defense-score-val");
        const comboVal = document.getElementById("defense-combo-val");
        const remainingVal = document.getElementById("defense-threats-val");

        if (shieldBar) shieldBar.style.width = `${defenseState.shieldHp}%`;
        if (shieldVal) {
            shieldVal.textContent = `${defenseState.shieldHp}%`;
            shieldVal.className = defenseState.shieldHp > 50 ? 'text-emerald-400 font-bold text-xs' : (defenseState.shieldHp > 25 ? 'text-amber-400 font-bold text-xs' : 'text-red-400 font-bold text-xs');
        }
        if (scoreVal) scoreVal.textContent = String(defenseState.score).padStart(5, '0');
        if (comboVal) comboVal.textContent = `x${defenseState.combo}`;
        if (remainingVal) {
            const remCount = Math.max(0, (defenseState.threatsTotal - defenseState.threatsSpawned) + defenseState.threats.length);
            remainingVal.textContent = `${remCount} THREATS`;
        }
    }

    function renderDefenseGame() {
        const ctx = defenseState.ctx;
        if (!ctx) return;

        const w = defenseState.width;
        const h = defenseState.height;
        const cx = defenseState.centerX;
        const cy = defenseState.centerY;

        ctx.save();

        if (defenseState.screenShake > 0) {
            const dx = (Math.random() - 0.5) * defenseState.screenShake * 2.5;
            const dy = (Math.random() - 0.5) * defenseState.screenShake * 2.5;
            ctx.translate(dx, dy);
            defenseState.screenShake--;
        }

        // Cyber Grid Background
        ctx.fillStyle = '#020617';
        ctx.fillRect(0, 0, w, h);

        ctx.strokeStyle = 'rgba(16, 185, 129, 0.08)';
        ctx.lineWidth = 1;
        const gridSize = 36;
        for (let x = 0; x < w; x += gridSize) {
            ctx.beginPath();
            ctx.moveTo(x, 0);
            ctx.lineTo(x, h);
            ctx.stroke();
        }
        for (let y = 0; y < h; y += gridSize) {
            ctx.beginPath();
            ctx.moveTo(0, y);
            ctx.lineTo(w, y);
            ctx.stroke();
        }

        // Radar Range Rings
        [80, 150, 220, 290].forEach(r => {
            ctx.strokeStyle = 'rgba(6, 182, 212, 0.12)';
            ctx.beginPath();
            ctx.arc(cx, cy, r, 0, Math.PI * 2);
            ctx.stroke();
        });

        // Central Agency Domain Perimeter Shield
        const shieldColor = defenseState.shieldHp > 50 ? '#10b981' : (defenseState.shieldHp > 25 ? '#f59e0b' : '#ef4444');
        const shieldPulse = Math.sin(performance.now() * 0.005) * 2;

        ctx.save();
        ctx.strokeStyle = shieldColor;
        ctx.lineWidth = 2.5;
        ctx.shadowColor = shieldColor;
        ctx.shadowBlur = 15;
        ctx.beginPath();
        ctx.arc(cx, cy, defenseState.perimeterRadius + shieldPulse, 0, Math.PI * 2);
        ctx.stroke();

        ctx.fillStyle = 'rgba(15, 23, 42, 0.85)';
        ctx.beginPath();
        ctx.arc(cx, cy, defenseState.perimeterRadius, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();

        // Perimeter Label
        ctx.fillStyle = '#94a3b8';
        ctx.font = 'bold 9px ui-monospace, SFMono-Regular, monospace';
        ctx.textAlign = 'center';
        ctx.fillText("AGENCY PERIMETER", cx, cy + defenseState.perimeterRadius + 14);

        // Central Turret & Astro-Cat Pilot
        ctx.save();
        ctx.translate(cx, cy);
        ctx.rotate(defenseState.turretAngle);

        ctx.fillStyle = '#10b981';
        ctx.fillRect(8, -4, 28, 8);
        ctx.fillStyle = '#34d399';
        ctx.fillRect(28, -5, 10, 10);

        ctx.fillStyle = '#1e293b';
        ctx.strokeStyle = '#10b981';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(0, 0, 16, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = '#38bdf8';
        ctx.beginPath();
        ctx.arc(0, 0, 11, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = '#10b981';
        ctx.beginPath();
        ctx.moveTo(-7, -4);
        ctx.lineTo(-4, -10);
        ctx.lineTo(-1, -5);
        ctx.fill();

        ctx.beginPath();
        ctx.moveTo(1, -5);
        ctx.lineTo(4, -10);
        ctx.lineTo(7, -4);
        ctx.fill();

        ctx.fillStyle = '#020617';
        ctx.fillRect(-4, -2, 2, 2);
        ctx.fillRect(2, -2, 2, 2);
        ctx.restore();

        // Pulses
        defenseState.pulses.forEach(p => {
            ctx.save();
            ctx.fillStyle = '#38bdf8';
            ctx.shadowColor = '#34d399';
            ctx.shadowBlur = 12;
            ctx.beginPath();
            ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
            ctx.fill();

            ctx.strokeStyle = 'rgba(56, 189, 248, 0.4)';
            ctx.lineWidth = 2;
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(p.x - p.vx * 2, p.y - p.vy * 2);
            ctx.stroke();
            ctx.restore();
        });

        // Threats
        defenseState.threats.forEach(t => {
            ctx.save();
            ctx.translate(t.x, t.y);

            ctx.strokeStyle = t.color;
            ctx.lineWidth = 1.5;
            ctx.shadowColor = t.color;
            ctx.shadowBlur = 10;
            ctx.beginPath();
            ctx.arc(0, 0, t.radius, 0, Math.PI * 2);
            ctx.stroke();

            ctx.fillStyle = 'rgba(15, 23, 42, 0.9)';
            ctx.beginPath();
            ctx.arc(0, 0, t.radius - 1, 0, Math.PI * 2);
            ctx.fill();

            ctx.font = '14px system-ui, sans-serif';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(t.symbol, 0, 1);

            ctx.fillStyle = '#cbd5e1';
            ctx.font = 'bold 9px ui-monospace, SFMono-Regular, monospace';
            ctx.fillText(t.name, 0, -t.radius - 4);
            ctx.restore();
        });

        // Sparks
        defenseState.sparks.forEach(s => {
            ctx.save();
            ctx.globalAlpha = Math.max(0, s.alpha);
            ctx.fillStyle = s.color;
            ctx.shadowColor = s.color;
            ctx.shadowBlur = 6;
            ctx.fillRect(s.x - 1.5, s.y - 1.5, 3, 3);
            ctx.restore();
        });

        // Floating Scores
        defenseState.floatingScores.forEach(fs => {
            ctx.save();
            ctx.globalAlpha = Math.max(0, fs.alpha);
            ctx.fillStyle = fs.color;
            ctx.font = 'bold 11px ui-monospace, SFMono-Regular, monospace';
            ctx.textAlign = 'center';
            ctx.shadowColor = fs.color;
            ctx.shadowBlur = 8;
            ctx.fillText(fs.text, fs.x, fs.y);
            ctx.restore();
        });

        ctx.restore();
    }

    function defenseLoop(now) {
        if (!defenseState.active) return;
        updateDefenseGame(now);
        renderDefenseGame();
        if (defenseState.active && defenseState.state === 'playing') {
            defenseState.animId = requestAnimationFrame(defenseLoop);
        }
    }

    function triggerDefenseGameOver() {
        defenseState.state = 'gameover';
        if (defenseState.touchLeftInterval) {
            clearInterval(defenseState.touchLeftInterval);
            defenseState.touchLeftInterval = null;
        }
        if (defenseState.touchRightInterval) {
            clearInterval(defenseState.touchRightInterval);
            defenseState.touchRightInterval = null;
        }
        if (defenseState.touchFireInterval) {
            clearInterval(defenseState.touchFireInterval);
            defenseState.touchFireInterval = null;
        }
        defenseState.keys = {};
        playGameOver();
        const goOverlay = document.getElementById("defense-gameover-overlay");
        const sVal = document.getElementById("gameover-score");
        const tVal = document.getElementById("gameover-threats");
        const cVal = document.getElementById("gameover-combo");

        if (sVal) sVal.textContent = String(defenseState.score);
        if (tVal) tVal.textContent = `${defenseState.threatsDefeated} / ${defenseState.threatsTotal}`;
        if (cVal) cVal.textContent = `x${defenseState.maxCombo}`;
        if (goOverlay) goOverlay.classList.remove("hidden");
    }

    function triggerDefenseVictory() {
        defenseState.state = 'victory';
        if (defenseState.touchLeftInterval) {
            clearInterval(defenseState.touchLeftInterval);
            defenseState.touchLeftInterval = null;
        }
        if (defenseState.touchRightInterval) {
            clearInterval(defenseState.touchRightInterval);
            defenseState.touchRightInterval = null;
        }
        if (defenseState.touchFireInterval) {
            clearInterval(defenseState.touchFireInterval);
            defenseState.touchFireInterval = null;
        }
        defenseState.keys = {};
        playVictory();
        const cleanBonus = defenseState.threatsDefeated === defenseState.threatsTotal ? 500 : 250;
        defenseState.score += cleanBonus;

        const vicOverlay = document.getElementById("defense-victory-overlay");
        const sVal = document.getElementById("victory-score");
        const tVal = document.getElementById("victory-threats");
        const cVal = document.getElementById("victory-combo");
        const bVal = document.getElementById("victory-bonus");

        if (sVal) sVal.textContent = String(defenseState.score);
        if (tVal) tVal.textContent = `${defenseState.threatsDefeated} / ${defenseState.threatsTotal}`;
        if (cVal) cVal.textContent = `x${defenseState.maxCombo}`;
        if (bVal) bVal.textContent = `+${cleanBonus} PTS`;
        if (vicOverlay) vicOverlay.classList.remove("hidden");
    }

    function resizeDefenseCanvas() {
        if (!defenseState.active) return;
        const canvas = defenseState.canvas || document.getElementById("defenseCanvas");
        if (!canvas) return;
        const rect = canvas.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) {
            const oldCx = defenseState.centerX;
            const oldCy = defenseState.centerY;
            canvas.width = Math.max(320, Math.floor(rect.width));
            canvas.height = Math.max(240, Math.floor(rect.height));
            defenseState.width = canvas.width;
            defenseState.height = canvas.height;
            defenseState.centerX = canvas.width / 2;
            defenseState.centerY = canvas.height / 2;

            if (oldCx && oldCy && (oldCx !== defenseState.centerX || oldCy !== defenseState.centerY)) {
                const dx = defenseState.centerX - oldCx;
                const dy = defenseState.centerY - oldCy;
                if (Array.isArray(defenseState.threats)) {
                    defenseState.threats.forEach(t => {
                        t.x += dx;
                        t.y += dy;
                        const currentSpeed = Math.hypot(t.vx, t.vy) || 1.5;
                        const newAngle = Math.atan2(defenseState.centerY - t.y, defenseState.centerX - t.x);
                        t.vx = Math.cos(newAngle) * currentSpeed;
                        t.vy = Math.sin(newAngle) * currentSpeed;
                    });
                }
                if (Array.isArray(defenseState.pulses)) {
                    defenseState.pulses.forEach(p => { p.x += dx; p.y += dy; });
                }
                if (Array.isArray(defenseState.sparks)) {
                    defenseState.sparks.forEach(s => { s.x += dx; s.y += dy; });
                }
                if (Array.isArray(defenseState.floatingScores)) {
                    defenseState.floatingScores.forEach(fs => { fs.x += dx; fs.y += dy; });
                }
            }
        }
    }

    function bindDefenseDOMControls() {
        if (defenseState.handlersBound) return;
        defenseState.handlersBound = true;

        const overlay = document.getElementById("arcadeDefenseMode");
        if (!overlay) return;

        const closeBtn = document.getElementById("defense-close-btn");
        if (closeBtn) closeBtn.addEventListener("click", stopArcadeDefenseMode);

        const goRetry = document.getElementById("gameover-retry-btn");
        if (goRetry) goRetry.addEventListener("click", startArcadeDefenseMode);
        const goExit = document.getElementById("gameover-exit-btn");
        if (goExit) goExit.addEventListener("click", stopArcadeDefenseMode);

        const vicRetry = document.getElementById("victory-retry-btn");
        if (vicRetry) vicRetry.addEventListener("click", startArcadeDefenseMode);
        const vicExit = document.getElementById("victory-exit-btn");
        if (vicExit) vicExit.addEventListener("click", stopArcadeDefenseMode);

        // Mobile Touch Buttons (>=44px touch targets)
        const touchLeft = document.getElementById("defense-touch-left");
        const touchRight = document.getElementById("defense-touch-right");
        const touchFire = document.getElementById("defense-touch-fire");

        if (touchLeft) {
            const startLeft = (e) => {
                e.preventDefault();
                defenseState.turretAngle -= defenseState.aimRotationSpeed * 1.5;
                if (defenseState.touchLeftInterval) clearInterval(defenseState.touchLeftInterval);
                defenseState.touchLeftInterval = setInterval(() => { defenseState.turretAngle -= defenseState.aimRotationSpeed * 1.5; }, 50);
            };
            const stopLeft = () => {
                if (defenseState.touchLeftInterval) {
                    clearInterval(defenseState.touchLeftInterval);
                    defenseState.touchLeftInterval = null;
                }
            };
            touchLeft.addEventListener("pointerdown", startLeft);
            touchLeft.addEventListener("pointerup", stopLeft);
            touchLeft.addEventListener("pointerleave", stopLeft);
            touchLeft.addEventListener("pointercancel", stopLeft);
        }

        if (touchRight) {
            const startRight = (e) => {
                e.preventDefault();
                defenseState.turretAngle += defenseState.aimRotationSpeed * 1.5;
                if (defenseState.touchRightInterval) clearInterval(defenseState.touchRightInterval);
                defenseState.touchRightInterval = setInterval(() => { defenseState.turretAngle += defenseState.aimRotationSpeed * 1.5; }, 50);
            };
            const stopRight = () => {
                if (defenseState.touchRightInterval) {
                    clearInterval(defenseState.touchRightInterval);
                    defenseState.touchRightInterval = null;
                }
            };
            touchRight.addEventListener("pointerdown", startRight);
            touchRight.addEventListener("pointerup", stopRight);
            touchRight.addEventListener("pointerleave", stopRight);
            touchRight.addEventListener("pointercancel", stopRight);
        }

        if (touchFire) {
            const startFire = (e) => {
                e.preventDefault();
                fireDefensePulse();
                if (defenseState.touchFireInterval) clearInterval(defenseState.touchFireInterval);
                defenseState.touchFireInterval = setInterval(() => { fireDefensePulse(); }, 160);
            };
            const stopFire = () => {
                if (defenseState.touchFireInterval) {
                    clearInterval(defenseState.touchFireInterval);
                    defenseState.touchFireInterval = null;
                }
            };
            touchFire.addEventListener("pointerdown", startFire);
            touchFire.addEventListener("pointerup", stopFire);
            touchFire.addEventListener("pointerleave", stopFire);
            touchFire.addEventListener("pointercancel", stopFire);
        }

        const canvas = document.getElementById("defenseCanvas");
        if (canvas) {
            canvas.addEventListener("pointerdown", (e) => {
                if (!defenseState.active || defenseState.state !== 'playing') return;
                const rect = canvas.getBoundingClientRect();
                const clickX = (e.clientX - rect.left) * (canvas.width / rect.width);
                const clickY = (e.clientY - rect.top) * (canvas.height / rect.height);
                defenseState.turretAngle = Math.atan2(clickY - defenseState.centerY, clickX - defenseState.centerX);
                fireDefensePulse();
            });
        }
    }

    const defenseKeyHandler = (e) => {
        if (!defenseState.active) return;
        if (e.key === 'Escape') {
            stopArcadeDefenseMode();
            return;
        }
        if (['ArrowLeft', 'ArrowRight', 'ArrowUp', 'Space', ' ', 'KeyA', 'KeyD', 'KeyW', 'a', 'd', 'w', 'A', 'D', 'W'].includes(e.code) || ['ArrowLeft', 'ArrowRight', 'ArrowUp', ' ', 'a', 'd', 'w', 'A', 'D', 'W'].includes(e.key)) {
            e.preventDefault();
            defenseState.keys[e.code || e.key] = true;
            defenseState.keys[e.key] = true;
            if (e.key) {
                defenseState.keys[e.key.toLowerCase()] = true;
                defenseState.keys[e.key.toUpperCase()] = true;
            }
        }
    };

    const defenseKeyUpHandler = (e) => {
        if (!defenseState.active) return;
        defenseState.keys[e.code || e.key] = false;
        defenseState.keys[e.key] = false;
        if (e.key) {
            defenseState.keys[e.key.toLowerCase()] = false;
            defenseState.keys[e.key.toUpperCase()] = false;
        }
    };

    function startArcadeDefenseMode() {
        ensureArcadeDefenseDOM();
        clearActiveGameModes('defense');

        defenseState.active = true;
        defenseState.state = 'playing';
        defenseState.shieldHp = 100;
        defenseState.score = 0;
        defenseState.combo = 1;
        defenseState.maxCombo = 1;
        defenseState.threatsSpawned = 0;
        defenseState.threatsDefeated = 0;
        defenseState.threats = [];
        defenseState.pulses = [];
        defenseState.sparks = [];
        defenseState.floatingScores = [];
        defenseState.turretAngle = -Math.PI / 2;
        defenseState.lastSpawn = performance.now();
        defenseState.keys = {};
        defenseState.screenShake = 0;

        const overlay = document.getElementById("arcadeDefenseMode");
        if (overlay) overlay.classList.remove("hidden");
        document.body.classList.add("modal-open");

        const goOverlay = document.getElementById("defense-gameover-overlay");
        if (goOverlay) goOverlay.classList.add("hidden");
        const vicOverlay = document.getElementById("defense-victory-overlay");
        if (vicOverlay) vicOverlay.classList.add("hidden");

        const canvas = document.getElementById("defenseCanvas");
        if (canvas) {
            defenseState.canvas = canvas;
            defenseState.ctx = canvas.getContext("2d");
            const rect = canvas.getBoundingClientRect();
            canvas.width = Math.max(320, Math.floor(rect.width || 720));
            canvas.height = Math.max(260, Math.floor(rect.height || 460));
            defenseState.width = canvas.width;
            defenseState.height = canvas.height;
            defenseState.centerX = canvas.width / 2;
            defenseState.centerY = canvas.height / 2;
        }

        bindDefenseDOMControls();

        // Prevent duplicate listener accumulation on retries & enable responsive resizing
        window.removeEventListener("keydown", defenseKeyHandler);
        window.removeEventListener("keyup", defenseKeyUpHandler);
        window.removeEventListener("resize", resizeDefenseCanvas);

        window.addEventListener("keydown", defenseKeyHandler);
        window.addEventListener("keyup", defenseKeyUpHandler);
        window.addEventListener("resize", resizeDefenseCanvas);

        playPowerUp();
        if (defenseState.animId) cancelAnimationFrame(defenseState.animId);
        defenseState.animId = requestAnimationFrame(defenseLoop);

        showSpeechBubble("🛡️ Perimeter Defense Active! Use Arrow Keys or Tap to deploy shields & intercept threats! 🐾", 8000, false, "ASTRO-CAT // PERIMETER DEFENSE");
    }

    function stopArcadeDefenseMode() {
        const wasActive = defenseState.active;
        if (defenseState.animId) {
            cancelAnimationFrame(defenseState.animId);
            defenseState.animId = null;
        }
        defenseState.active = false;
        defenseState.state = 'stopped';
        defenseState.threats = [];
        defenseState.pulses = [];
        defenseState.sparks = [];

        if (defenseState.touchLeftInterval) {
            clearInterval(defenseState.touchLeftInterval);
            defenseState.touchLeftInterval = null;
        }
        if (defenseState.touchRightInterval) {
            clearInterval(defenseState.touchRightInterval);
            defenseState.touchRightInterval = null;
        }
        if (defenseState.touchFireInterval) {
            clearInterval(defenseState.touchFireInterval);
            defenseState.touchFireInterval = null;
        }
        defenseState.keys = {};

        window.removeEventListener("keydown", defenseKeyHandler);
        window.removeEventListener("keyup", defenseKeyUpHandler);
        window.removeEventListener("resize", resizeDefenseCanvas);

        const overlay = document.getElementById("arcadeDefenseMode");
        if (overlay) overlay.classList.add("hidden");
        if (wasActive) {
            document.body.classList.remove("modal-open");
        }

        if (window.location.hash === '#arcadeDefenseMode' || window.location.hash === '#arcadeDefense') {
            if (window.history && window.history.replaceState) {
                window.history.replaceState(null, '', window.location.pathname + window.location.search);
            }
        }

        if (wasActive) {
            playPurr();
        }
    }

    function toggleArcadeDefenseMode() {
        if (defenseState.active) {
            stopArcadeDefenseMode();
        } else {
            startArcadeDefenseMode();
        }
    }

    function showSpeechBubble(text, duration = 7500, isTour = false, customTitle = null) {
        const bubble = document.getElementById("astro-speech-bubble");
        const bubbleText = document.getElementById("astro-bubble-text");
        const bubbleTitle = document.getElementById("astro-bubble-title");
        const tourControls = document.getElementById("astro-tour-controls");
        const clipControls = document.getElementById("astro-clip-controls");
        const reactionControls = document.getElementById("astro-reaction-controls");
        if (!bubble || !bubbleText) return;

        bubbleText.innerText = text;

        if (bubbleTitle) {
            if (customTitle) {
                bubbleTitle.textContent = customTitle;
            } else if (!isTour) {
                if (copilot.state === 'treats' || copilot.treatsActive) {
                    bubbleTitle.textContent = "ASTRO-CAT // TREATS";
                } else if (copilot.state === 'patrol' || copilot.patrolActive) {
                    bubbleTitle.textContent = "ASTRO-CAT // THREAT PATROL";
                } else if (copilot.state === 'laser' || copilot.laserActive) {
                    bubbleTitle.textContent = "ASTRO-CAT // LASER CHASE";
                } else if (copilot.state === 'docked') {
                    bubbleTitle.textContent = "ORBIT STATION // COMMS";
                } else {
                    bubbleTitle.textContent = "ASTRO-CAT // COMMS";
                }
            }
        }

        bubble.classList.remove("hidden");

        if (tourControls) {
            if (isTour) {
                tourControls.classList.remove("hidden");
            } else {
                tourControls.classList.add("hidden");
            }
        }

        if (clipControls) {
            if (customTitle && customTitle.includes("CLIP")) {
                clipControls.classList.remove("hidden");
            } else {
                clipControls.classList.add("hidden");
            }
        }

        if (reactionControls) {
            if (customTitle && customTitle.includes("SCAN (")) {
                reactionControls.classList.remove("hidden");
            } else {
                reactionControls.classList.add("hidden");
            }
        }

        clearTimeout(copilot.speechTimer);
        if (duration > 0 && isFinite(duration)) {
            copilot.speechTimer = setTimeout(() => {
                hideSpeechBubble();
            }, duration);
        }
    }

    function hideSpeechBubble() {
        const bubble = document.getElementById("astro-speech-bubble");
        const clipControls = document.getElementById("astro-clip-controls");
        const reactionControls = document.getElementById("astro-reaction-controls");
        if (clipControls) clipControls.classList.add("hidden");
        if (reactionControls) reactionControls.classList.add("hidden");
        if (bubble) bubble.classList.add("hidden");
    }

    function spawnSparks(x, y, count = 4, color = '#38bdf8') {
        for (let i = 0; i < count; i++) {
            const angle = Math.random() * Math.PI * 2;
            const speed = Math.random() * 3 + 1;
            copilot.sparks.push({
                x: x,
                y: y,
                vx: Math.cos(angle) * speed,
                vy: Math.sin(angle) * speed,
                size: Math.random() * 3 + 1.5,
                alpha: 1.0,
                color: color
            });
        }
    }

    let copilotAnimId = null;
    let copilotLoopActive = false;

    function startCopilotAnimation() {
        if (copilotLoopActive || document.hidden) return;
        copilotLoopActive = true;
        copilotAnimId = requestAnimationFrame(updateCopilotLoop);
    }

    function stopCopilotAnimation() {
        copilotLoopActive = false;
        if (copilotAnimId !== null) {
            cancelAnimationFrame(copilotAnimId);
            copilotAnimId = null;
        }
    }

    // Main 60fps Physics & Render Loop (with 0% CPU Idle Governor)
    function updateCopilotLoop() {
        if (document.hidden || !copilotLoopActive) {
            stopCopilotAnimation();
            return;
        }

        if (copilot.state !== 'docked') {
            copilot.bobAngle += 0.05;

            // Physics states
            if (copilot.state === 'laser') {
                const tx = copilot.mouseX - 32;
                const ty = copilot.mouseY - 32;
                const dx = tx - copilot.x;
                const dy = ty - copilot.y;
                const dist = Math.hypot(dx, dy);

                if (dist > 35) {
                    copilot.vx += (dx / dist) * 0.7;
                    copilot.vy += (dy / dist) * 0.7;
                    copilot.vx *= 0.94;
                    copilot.vy *= 0.94;
                    copilot.rot = Math.atan2(copilot.vy, copilot.vx) * (180 / Math.PI) * 0.3;
                    if (Math.random() > 0.4) spawnSparks(copilot.x + 32, copilot.y + 54, 1, '#38bdf8');
                } else {
                    copilot.vx *= 0.8;
                    copilot.vy *= 0.8;
                    if (Math.random() > 0.92) {
                        playPurr();
                        spawnSparks(copilot.x + 32, copilot.y + 20, 2, '#34d399');
                    }
                }
                copilot.x += copilot.vx;
                copilot.y += copilot.vy;

            } else if (copilot.state === 'patrol') {
                const target = copilot.patrolThreats.find(t => t.alive);
                if (target) {
                    const tx = target.x - 20;
                    const ty = target.y - 20;
                    const dx = tx - copilot.x;
                    const dy = ty - copilot.y;
                    const dist = Math.hypot(dx, dy);

                    if (dist > 60) {
                        copilot.vx += (dx / dist) * 0.85;
                        copilot.vy += (dy / dist) * 0.85;
                        copilot.vx *= 0.93;
                        copilot.vy *= 0.93;
                        copilot.rot = Math.atan2(copilot.vy, copilot.vx) * (180 / Math.PI) * 0.3;
                        if (Math.random() > 0.5) spawnSparks(copilot.x + 32, copilot.y + 54, 1, '#f59e0b');
                    } else {
                        // In firing range! Zap the threat!
                        target.alive = false;
                        playLaser();
                        playCoin();
                        spawnSparks(target.x + 40, target.y + 12, 18, target.color);
                        if (target.el && target.el.parentElement) {
                            target.el.parentElement.removeChild(target.el);
                        }
                        copilot.patrolScore += 100;

                        // Check if all cleared
                        const remaining = copilot.patrolThreats.filter(t => t.alive).length;
                        if (remaining === 0) {
                            playPowerUp();
                            showSpeechBubble(`🏆 ALL 3 THREATS PURGED! +300 PTS! Retainer secured!`);
                            setTimeout(() => {
                                copilot.state = 'floating';
                                copilot.patrolActive = false;
                                const pBtn = document.getElementById("hud-patrol-btn");
                                if (pBtn) pBtn.classList.remove("astro-hud-btn-active");
                            }, 2500);
                        }
                    }
                }
                copilot.x += copilot.vx;
                copilot.y += copilot.vy;

            } else if (copilot.state === 'treats' || (copilot.treatsList && copilot.treatsList.length > 0)) {
                let closestDist = Infinity;
                let closestTreat = null;
                let closestIndex = -1;
                for (let i = 0; i < copilot.treatsList.length; i++) {
                    const t = copilot.treatsList[i];
                    const d = Math.hypot(t.x - (copilot.x + 32), t.y - (copilot.y + 32));
                    if (d < closestDist) {
                        closestDist = d;
                        closestTreat = t;
                        closestIndex = i;
                    }
                }

                if (closestTreat) {
                    const tx = closestTreat.x - 32;
                    const ty = closestTreat.y - 32;
                    const dx = tx - copilot.x;
                    const dy = ty - copilot.y;
                    const dist = Math.hypot(dx, dy);

                    if (dist > 46) {
                        copilot.vx += (dx / dist) * 1.05;
                        copilot.vy += (dy / dist) * 1.05;
                        copilot.vx *= 0.93;
                        copilot.vy *= 0.93;
                        copilot.rot = Math.atan2(copilot.vy, copilot.vx) * (180 / Math.PI) * 0.35;
                        if (Math.random() > 0.4) spawnSparks(copilot.x + 32, copilot.y + 54, 1, '#f59e0b');
                    } else {
                        // Chomp!
                        playCoin();
                        spawnSparks(closestTreat.x, closestTreat.y, 14, '#fbbf24');
                        spawnSparks(closestTreat.x, closestTreat.y, 6, '#ec4899');
                        if (closestTreat.el && closestTreat.el.parentElement) {
                            closestTreat.el.parentElement.removeChild(closestTreat.el);
                        }
                        copilot.treatsList.splice(closestIndex, 1);
                        copilot.treatsScore = (copilot.treatsScore || 0) + 100;
                        copilot.treatsCount = (copilot.treatsCount || 0) + 1;

                        showFloatingScore(closestTreat.x, closestTreat.y, "+100 YUM! 🐟");

                        if (copilot.treatsCount % 3 === 0) {
                            petAstroCat();
                            showSpeechBubble(`Nom nom nom! 🐟 Score: ${copilot.treatsScore} PTS! You're the best! 😻`, 4000, false, "ASTRO-CAT // TREATS");
                        }
                    }
                }
                copilot.x += copilot.vx;
                copilot.y += copilot.vy;

            } else if (copilot.state === 'tour') {
                const tx = typeof copilot.tourTargetX === 'number' ? copilot.tourTargetX : copilot.x;
                const ty = typeof copilot.tourTargetY === 'number' ? copilot.tourTargetY : copilot.y;
                const dx = tx - copilot.x;
                const dy = ty - copilot.y;
                const dist = Math.hypot(dx, dy);

                if (dist > 6) {
                    copilot.vx += dx * 0.08;
                    copilot.vy += dy * 0.08;
                    copilot.vx *= 0.72;
                    copilot.vy *= 0.72;
                    copilot.rot += (Math.max(-18, Math.min(18, copilot.vx * 1.4)) - copilot.rot) * 0.2;
                    if (Math.random() > 0.45) spawnSparks(copilot.x + 32, copilot.y + 54, 1, '#38bdf8');
                } else {
                    copilot.vx *= 0.5;
                    copilot.vy *= 0.5;
                    copilot.rot *= 0.85;
                }
                copilot.x += copilot.vx;
                copilot.y += copilot.vy;

            } else if (!copilot.isDragging) {
                // Free Float Mode
                copilot.x += copilot.vx;
                copilot.y += copilot.vy;
                copilot.vx *= 0.985;
                copilot.vy *= 0.985;

                // Ambient cosmic drift
                if (Math.hypot(copilot.vx, copilot.vy) < 0.25) {
                    copilot.vx = Math.sin(copilot.bobAngle * 0.4) * 0.3;
                    copilot.vy = Math.cos(copilot.bobAngle * 0.5) * 0.25;
                }

                copilot.rot += (copilot.vx * 1.5 - copilot.rot) * 0.08;
            }

            // Universal screen edge boundary clamping for ALL active modes
            const minX = 15;
            const maxX = window.innerWidth - 85;
            const minY = 65;
            const maxY = window.innerHeight - 95;

            if (copilot.x < minX) {
                copilot.x = minX;
                copilot.vx = Math.abs(copilot.vx) * 0.85;
                playBoing();
                spawnSparks(copilot.x, copilot.y + 32, 4, '#38bdf8');
            } else if (copilot.x > maxX) {
                copilot.x = maxX;
                copilot.vx = -Math.abs(copilot.vx) * 0.85;
                playBoing();
                spawnSparks(copilot.x + 64, copilot.y + 32, 4, '#38bdf8');
            }

            if (copilot.y < minY) {
                copilot.y = minY;
                copilot.vy = Math.abs(copilot.vy) * 0.85;
                playBoing();
                spawnSparks(copilot.x + 32, copilot.y, 4, '#38bdf8');
            } else if (copilot.y > maxY) {
                copilot.y = maxY;
                copilot.vy = -Math.abs(copilot.vy) * 0.85;
                playBoing();
                spawnSparks(copilot.x + 32, copilot.y + 64, 4, '#38bdf8');
            }

            // Render DOM Position (Astro-Cat wrapper stays upright for HUD stability)
            const visualY = copilot.y + Math.sin(copilot.bobAngle) * 4;
            if (copilotEl) {
                copilotEl.style.transform = `translate3d(${copilot.x}px, ${visualY}px, 0px)`;
                const catBody = document.getElementById("astro-cat-body");
                if (catBody && !catBody.classList.contains("astro-flip")) {
                    catBody.style.transform = `rotate(${copilot.rot}deg)`;
                }

                // HUD Boundary & Collision Guard (Dynamic Flip & Horizontal Clamping)
                const hud = document.getElementById("astro-cat-hud");
                const bubble = document.getElementById("astro-speech-bubble");
                const bubbleVisible = bubble && !bubble.classList.contains("hidden");
                const bubbleH = bubbleVisible ? (bubble.offsetHeight || 80) : 0;
                const bubbleW = bubbleVisible ? (bubble.offsetWidth || 230) : 230;

                // Smart Collision Coordination:
                // If bubble is visible and Astro-Cat is near top of screen (visualY < bubbleH + 32),
                // bubble must go BELOW cat, and HUD must flip ABOVE cat!
                // Otherwise, bubble goes ABOVE cat, and HUD stays BELOW cat (unless near bottom edge).
                const forceHudAbove = (visualY > window.innerHeight - 130) || (bubbleVisible && visualY < bubbleH + 32);

                if (hud) {
                    if (copilot.state === 'tour') {
                        hud.classList.add("hidden");
                    } else {
                        hud.classList.remove("hidden");
                    }
                    if (forceHudAbove) {
                        hud.classList.add("astro-hud-above");
                    } else {
                        hud.classList.remove("astro-hud-above");
                    }

                    // Keep HUD buttons within screen boundaries (full measured half-width)
                    const catCenterX = copilot.x + 32;
                    const measuredHalf = (hud.offsetWidth || 270) / 2;
                    const hudHalfWidth = Math.min((window.innerWidth - 24) / 2, measuredHalf);
                    let hudOffset = 0;
                    if (catCenterX - hudHalfWidth < 12) {
                        hudOffset = 12 - (catCenterX - hudHalfWidth);
                    } else if (catCenterX + hudHalfWidth > window.innerWidth - 12) {
                        hudOffset = (window.innerWidth - 12) - (catCenterX + hudHalfWidth);
                    }
                    hud.style.transform = `translateX(calc(-50% + ${hudOffset}px))`;
                }

                // Render Independent Fixed Speech Bubble (Never tilts, zero collision with HUD or cat)
                if (bubbleVisible) {
                    const tail = document.getElementById("astro-bubble-tail");
                    const minBubbleY = getHeaderClearance();
                    let bubbleX;
                    let bubbleY;

                    if (copilot.state === 'tour') {
                        const sr = copilot.tourSpotRect;
                        const isMobile = window.innerWidth < 640;
                        if (isMobile) {
                            bubbleX = 12;
                            bubbleY = Math.max(minBubbleY, window.innerHeight - bubbleH - 14);
                            copilot.tourTargetX = Math.max(16, window.innerWidth - 84);
                            copilot.tourTargetY = Math.max(minBubbleY, bubbleY - 62);
                        } else if (sr && (window.innerWidth - sr.right >= bubbleW + 18)) {
                            bubbleX = sr.right + 14;
                            bubbleY = Math.max(minBubbleY + 72, Math.min(window.innerHeight - bubbleH - 20, sr.top + 48));
                            copilot.tourTargetX = bubbleX + Math.round(bubbleW / 2) - 32;
                            copilot.tourTargetY = Math.max(minBubbleY, bubbleY - 72);
                        } else {
                            bubbleX = Math.max(16, window.innerWidth - bubbleW - 22);
                            bubbleY = Math.max(minBubbleY + 72, window.innerHeight - bubbleH - 22);
                            copilot.tourTargetX = bubbleX + bubbleW - 76;
                            copilot.tourTargetY = Math.max(minBubbleY, bubbleY - 72);
                        }
                        if (tail) {
                            tail.className = "astro-bubble-tail-up";
                            const tailLeft = Math.max(18, Math.min(bubbleW - 18, (copilot.x + 32) - bubbleX));
                            tail.style.left = `${tailLeft}px`;
                        }
                    } else {
                        bubbleX = (copilot.x + 32) - (bubbleW / 2);
                        bubbleX = Math.max(16, Math.min(window.innerWidth - bubbleW - 16, bubbleX));

                        if (visualY >= bubbleH + 32 + minBubbleY) {
                            if (visualY > window.innerHeight - 130) {
                                bubbleY = visualY - 48 - bubbleH - 14;
                            } else {
                                bubbleY = visualY - bubbleH - 16;
                            }
                            if (tail) tail.className = "astro-bubble-tail-down";
                        } else {
                            bubbleY = visualY + 72;
                            if (tail) tail.className = "astro-bubble-tail-up";
                        }

                        bubbleY = Math.max(minBubbleY, Math.min(window.innerHeight - bubbleH - 12, bubbleY));

                        if (tail) {
                            const tailLeft = Math.max(18, Math.min(bubbleW - 18, (copilot.x + 32) - bubbleX));
                            tail.style.left = `${tailLeft}px`;
                        }
                    }
                    bubble.style.transform = `translate3d(${bubbleX}px, ${bubbleY}px, 0px)`;
                }
            }
        } else {
            // Docked Speech Bubble Positioning (keeps petStationCat and docked reactToScan cleanly anchored above #simple-cat-dock)
            const bubble = document.getElementById("astro-speech-bubble");
            if (bubble && !bubble.classList.contains("hidden") && dockEl) {
                const dockRect = dockEl.getBoundingClientRect();
                const bubbleW = bubble.offsetWidth || 280;
                const bubbleH = bubble.offsetHeight || 96;
                const anchorX = dockRect.left + Math.min(48, dockRect.width / 2);
                const bubbleX = Math.max(16, Math.min(window.innerWidth - bubbleW - 16, anchorX - (bubbleW / 2)));
                const bubbleY = Math.max(12, Math.min(window.innerHeight - bubbleH - 12, dockRect.top - bubbleH - 14));
                const tail = document.getElementById("astro-bubble-tail");
                if (tail) {
                    tail.className = "astro-bubble-tail-down";
                    tail.style.left = `${Math.max(18, Math.min(bubbleW - 18, anchorX - bubbleX))}px`;
                }
                bubble.style.transform = `translate3d(${bubbleX}px, ${bubbleY}px, 0px)`;
            }
        }

        // Render Particle Canvas & Active Lasers (Optimized: skips work when idle)
        if (fxCtx && fxCanvas) {
            const hasSparks = copilot.sparks.length > 0;
            const hasLaser = copilot.laserActive && copilot.state !== 'docked';
            const hasPatrol = copilot.patrolActive && copilot.state !== 'docked';
            const hasTourBeam = copilot.state === 'tour' && Boolean(copilot.tourTargetEl);

            if (!hasSparks && !hasLaser && !hasPatrol && !hasTourBeam) {
                if (!fxCanvas._isClean) {
                    fxCtx.clearRect(0, 0, fxCanvas.width, fxCanvas.height);
                    fxCanvas._isClean = true;
                }
            } else {
                fxCanvas._isClean = false;
                fxCtx.clearRect(0, 0, fxCanvas.width, fxCanvas.height);

                const visualY = copilot.y + Math.sin(copilot.bobAngle) * 4;
                const catVisorX = copilot.x + 32;
                const catVisorY = visualY + 22;

                // 0. Tour Spotlight Visor Scanner Beam
                if (hasTourBeam) {
                    const spot = document.getElementById("astro-tour-spotlight");
                    if (spot && !spot.classList.contains("hidden")) {
                        const sr = spot.getBoundingClientRect();
                        if (sr.width > 0 && sr.height > 0 && sr.bottom > getHeaderClearance() && sr.top < window.innerHeight) {
                            const targetX = Math.max(sr.left, Math.min(sr.right, catVisorX));
                            const targetY = Math.max(sr.top, Math.min(sr.bottom, catVisorY));
                            fxCtx.save();
                            fxCtx.beginPath();
                            fxCtx.moveTo(catVisorX, catVisorY);
                            fxCtx.lineTo(targetX, targetY);
                            fxCtx.strokeStyle = 'rgba(16, 185, 129, 0.55)';
                            fxCtx.lineWidth = 1.75;
                            fxCtx.setLineDash([5, 5]);
                            fxCtx.shadowColor = '#10b981';
                            fxCtx.shadowBlur = 8;
                            fxCtx.stroke();
                            fxCtx.restore();
                        }
                    }
                }

                // 1. Laser Chase Mode - Active Laser Targeting Line
                if (copilot.laserActive && copilot.state !== 'docked') {
                    fxCtx.save();
                    fxCtx.beginPath();
                    fxCtx.moveTo(catVisorX, catVisorY);
                    fxCtx.lineTo(copilot.mouseX, copilot.mouseY);
                    fxCtx.strokeStyle = 'rgba(6, 182, 212, 0.6)';
                    fxCtx.lineWidth = 2;
                    fxCtx.setLineDash([6, 4]);
                    fxCtx.shadowColor = '#06b6d4';
                    fxCtx.shadowBlur = 8;
                    fxCtx.stroke();
                    fxCtx.restore();
                }

                // 2. Threat Patrol Mini-Game - Dynamic Targeting Line & Firing Laser Beam
                if (copilot.patrolActive && copilot.state !== 'docked') {
                    const target = copilot.patrolThreats.find(t => t.alive);
                    if (target) {
                        const targetX = target.x + 40;
                        const targetY = target.y + 14;
                        const dist = Math.hypot(targetX - catVisorX, targetY - catVisorY);

                        fxCtx.save();
                        if (dist < 110) {
                            fxCtx.beginPath();
                            fxCtx.moveTo(catVisorX, catVisorY);
                            fxCtx.lineTo(targetX, targetY);
                            fxCtx.strokeStyle = '#ef4444';
                            fxCtx.lineWidth = 3;
                            fxCtx.shadowColor = '#f43f5e';
                            fxCtx.shadowBlur = 10;
                            fxCtx.stroke();

                            fxCtx.beginPath();
                            fxCtx.moveTo(catVisorX, catVisorY);
                            fxCtx.lineTo(targetX, targetY);
                            fxCtx.strokeStyle = '#ffffff';
                            fxCtx.lineWidth = 1;
                            fxCtx.stroke();
                        } else {
                            fxCtx.beginPath();
                            fxCtx.moveTo(catVisorX, catVisorY);
                            fxCtx.lineTo(targetX, targetY);
                            fxCtx.strokeStyle = 'rgba(245, 158, 11, 0.45)';
                            fxCtx.lineWidth = 1.5;
                            fxCtx.setLineDash([5, 5]);
                            fxCtx.stroke();
                        }
                        fxCtx.restore();
                    }
                }

                // 3. Render Sparks & Debris (Optimized: Zero per-particle save/restore)
                for (let i = copilot.sparks.length - 1; i >= 0; i--) {
                    const p = copilot.sparks[i];
                    p.x += p.vx;
                    p.y += p.vy;
                    p.alpha -= 0.035;
                    if (p.alpha <= 0) {
                        copilot.sparks.splice(i, 1);
                        continue;
                    }
                    fxCtx.globalAlpha = p.alpha;
                    fxCtx.fillStyle = p.color;
                    fxCtx.fillRect(p.x, p.y, p.size, p.size);
                }
                fxCtx.globalAlpha = 1.0;
            }
        }

        if (copilotLoopActive && !document.hidden) {
            copilotAnimId = requestAnimationFrame(updateCopilotLoop);
        }
    }

    // =========================================================================
    // 7. AUDIO TOGGLE BUTTON (WITH PERSISTENCE)
    // =========================================================================
    function createSoundToggle() {
        if (document.getElementById("audio-toggle-btn") || document.getElementById("sound-toggle-btn")) return;
        
        // Load saved sound preference
        try {
            const saved = localStorage.getItem("orbit_audio_enabled") ?? localStorage.getItem("orbit_sound_enabled");
            if (saved !== null) {
                soundEnabled = (saved === "true");
            }
        } catch (e) {}

        const btn = document.createElement("button");
        btn.id = "audio-toggle-btn";
        btn.setAttribute("data-sound-alias", "sound-toggle-btn");
        btn.className = "text-[11px] font-mono px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-emerald-400 hover:border-emerald-500/40 transition-colors flex items-center gap-1.5 cursor-pointer";
        btn.innerHTML = soundEnabled ? `<span>🔊</span> <span class="audio-label-text">AUDIO: ON</span>` : `<span>🔇</span> <span class="audio-label-text">AUDIO: OFF</span>`;
        btn.title = "Toggle 8-Bit Retro Audio SFX (Hotkey: M)";

        btn.addEventListener("click", () => {
            toggleSound();
        });

        const navActions = document.querySelector("header .max-w-7xl .sm\\:flex") || document.querySelector("header .max-w-6xl .sm\\:flex") || document.querySelector("header nav");
        if (navActions) {
            navActions.prepend(btn);
        }
    }

    // =========================================================================
    // 8. TACTILE AUDIO & SPECULAR CARD SPOTLIGHT
    // =========================================================================
    function bindTactileInteractions() {
        // Subtle micro-click audio on hoverable cards & primary buttons
        document.querySelectorAll("a, button, .pixel-btn, [data-cat-term]").forEach(el => {
            if (el.dataset.catHoverBound) return;
            el.dataset.catHoverBound = "1";
            el.addEventListener("mouseenter", () => {
                playHoverTick();
            });
        });

        initAllScrollIndicators();

        // Specular mouse cursor spotlight on glass cards (rAF throttled)
        const glassCards = document.querySelectorAll(".card-glass, .card-glass-emerald, .card-glass-cyan, .card-glass-amber, .card-glass-purple, .pricing-grid > div");
        glassCards.forEach(card => {
            if (card.dataset.catSpotlightBound) return;
            card.dataset.catSpotlightBound = "1";
            let ticking = false;
            card.addEventListener("mousemove", (e) => {
                if (!ticking) {
                    requestAnimationFrame(() => {
                        const rect = card.getBoundingClientRect();
                        const x = e.clientX - rect.left;
                        const y = e.clientY - rect.top;
                        card.style.setProperty("--mouse-x", `${x}px`);
                        card.style.setProperty("--mouse-y", `${y}px`);
                        ticking = false;
                    });
                    ticking = true;
                }
            }, { passive: true });
        });

        // Helper Chips
        document.querySelectorAll("[data-cat-term]").forEach(el => {
            if (el.dataset.catBound) return;
            el.dataset.catBound = "true";
            el.style.cursor = "pointer";

            if (!el.querySelector(".cat-chip")) {
                const chip = document.createElement("span");
                chip.className = "cat-chip ml-1.5 inline-flex items-center text-[10px] font-mono text-emerald-400 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 px-1.5 py-0.5 rounded transition-all";
                chip.innerHTML = `🐱 explain`;
                el.appendChild(chip);
            }

            el.addEventListener("click", (e) => {
                e.preventDefault();
                e.stopPropagation();
                showSimpleCatDialog(el.dataset.catTerm);
            });
        });
    }

    // =========================================================================
    // 9. INJECT STYLE GUARANTEES
    // =========================================================================
    function injectStyleGuarantees() {
        /* Styles compiled into assets/styles.min.css */
    }

    // =========================================================================
    // 9b. HORIZONTAL SCROLL MASKS & TOUCH ERGONOMICS
    // =========================================================================
    function updateScrollMask(el) {
        if (!el) return;
        const maxScroll = el.scrollWidth - el.clientWidth;
        if (maxScroll <= 2) {
            el.classList.remove("scroll-fade-r", "scroll-fade-l", "scroll-fade-both");
            return;
        }
        const atStart = el.scrollLeft <= 4;
        const atEnd = el.scrollLeft >= maxScroll - 4;
        if (atStart && !atEnd) {
            el.classList.add("scroll-fade-r");
            el.classList.remove("scroll-fade-l", "scroll-fade-both");
        } else if (!atStart && atEnd) {
            el.classList.add("scroll-fade-l");
            el.classList.remove("scroll-fade-r", "scroll-fade-both");
        } else {
            el.classList.add("scroll-fade-both");
            el.classList.remove("scroll-fade-r", "scroll-fade-l");
        }
    }

    function bindScrollIndicator(el) {
        if (!el || el._scrollIndicatorBound) return;
        el._scrollIndicatorBound = true;
        el.addEventListener("scroll", () => updateScrollMask(el), { passive: true });
        const onResize = () => {
            if (!el.isConnected) {
                window.removeEventListener("resize", onResize);
                return;
            }
            updateScrollMask(el);
        };
        window.addEventListener("resize", onResize, { passive: true });
        updateScrollMask(el);
    }

    function initAllScrollIndicators() {
        document.querySelectorAll(".scroll-indicate-x, #cat-quick-chips, [data-scroll-cue]").forEach(bindScrollIndicator);
    }

    // =========================================================================
    // 10. PUBLIC API & LIFECYCLE
    // =========================================================================
    window.SimpleCat = {
        explain: showSimpleCatDialog,
        hide: hideSimpleCatDialog,
        hideDialog: hideSimpleCatDialog, // Alias for cross-engine compatibility with orbit_radar.js
        switchTab: switchTab,
        playBlip: playBlip,
        playChirp: playChirp,
        playPowerUp: playPowerUp,
        playPowerup: playPowerUp,
        playMeow: playMeow,
        playPurr: playPurr,
        playLaser: playLaser,
        playDeflect: playDeflect,
        playAlarm: playAlarm,
        playVictory: playVictory,
        playGameOver: playGameOver,
        playBoing: playBoing,
        playCoin: playCoin,
        playHoverTick: playHoverTick,
        playThruster: playThruster,
        suspendAudio: suspendAudio,
        resumeAudio: resumeAudio,
        toggleSound: toggleSound,
        isSoundEnabled: function() { return soundEnabled; },
        startAnimations: function() {
            startBgAnimation();
            startCopilotAnimation();
        },
        stopAnimations: function() {
            stopBgAnimation();
            stopCopilotAnimation();
        },
        initScrollIndicators: initAllScrollIndicators,
        updateScrollMask: updateScrollMask,
        launchZeroG: launchAstroCatIntoZeroG,
        dock: dockAstroCat,
        laserChase: toggleLaserChase,
        stopLaser: stopLaserChase,
        startTour: startSiteTour,
        prevTourStep: prevTourStep,
        nextTourStep: nextTourStep,
        exitTour: exitSiteTour,
        getTourSteps: resolveActiveTourSteps,
        setVisorMood: setVisorMood,
        reactToScan: reactToScan,
        setScanContext: setScanContext,
        resolveTermKey: resolveTermKey,
        filterTerms: filterDictionaryKeys,
        initInlineDecoder: initInlineDecoder,
        getDeepLinkUrl: getDeepLinkUrl,
        getContextualQuip: getContextualQuip,
        startTreats: startTreatsGame,
        stopTreats: stopTreatsGame,
        toggleTreats: toggleTreatsGame,
        dropTreat: dropCosmicTreat,
        clearActiveModes: clearActiveGameModes,
        recordClip: toggleScreenRecording,
        openRecordStudio: openRecordStudioDialog,
        closeClipModal: closeClipDialog,
        stopRecording: stopScreenRecording,
        createMobileCanvasStream: createMobileCanvasStream,
        resolveClipTelemetry: resolveClipTelemetry,
        buildDefaultXPostText: buildDefaultXPostText,
        exportScorecardPng: exportScorecardPng,
        isMobileOrTouchDevice: isMobileOrTouchDevice,
        patrol: startSpacePatrol,
        startDefense: startArcadeDefenseMode,
        stopDefense: stopArcadeDefenseMode,
        toggleDefense: toggleArcadeDefenseMode,
        ensureDefenseDOM: ensureArcadeDefenseDOM,
        pet: petAstroCat,
        petStation: petStationCat,
        say: showSpeechBubble,
        hideBubble: hideSpeechBubble,
        getPixelCatSVG: getPixelCatSVG,
        getAstroCatSVG: getAstroCatSVG,
        getSpaceStationSVG: getSpaceStationSVG,
        bindHelperChips: bindTactileInteractions,
        initBackground: initArcadeBackground,
        toggleCommandDeck: toggleTouchDrawer
    };

    // Ensure backwards-compatible alias directly on object
    SimpleCat.hideDialog = SimpleCat.hide;

    // Master 0% CPU Idle Governor & Audio Context Lifecycle
    function handleVisibilityOrFocusChange() {
        const vid = document.getElementById("orbit-explainer-video");
        if (document.hidden) {
            suspendAudio();
            stopBgAnimation();
            stopCopilotAnimation();
            if (vid && !vid.paused) {
                try { vid.pause(); } catch (e) {}
            }
        } else {
            if (soundEnabled) resumeAudio();
            startBgAnimation();
            startCopilotAnimation();
        }
    }

    document.addEventListener("visibilitychange", handleVisibilityOrFocusChange);

    // Audio suspension on window blur (clicks outside tab / other monitor)
    window.addEventListener("blur", () => {
        suspendAudio();
    });

    // Audio restoration on window focus
    window.addEventListener("focus", () => {
        if (!document.hidden && soundEnabled) {
            resumeAudio();
        }
    });

    // Pagehide / Pageshow events for mobile browser bfcache handling
    window.addEventListener("pagehide", () => {
        suspendAudio();
        stopBgAnimation();
        stopCopilotAnimation();
    });

    window.addEventListener("pageshow", (e) => {
        if (!document.hidden) {
            if (soundEnabled) resumeAudio();
            startBgAnimation();
            startCopilotAnimation();
        }
    });

    // User interaction unlock for Web Audio policy compliance
    function unlockAudio() {
        if (!soundEnabled) return;
        const ctx = getAudioContext();
        const removeListeners = () => {
            window.removeEventListener("pointerdown", unlockAudio);
            window.removeEventListener("touchstart", unlockAudio);
            window.removeEventListener("keydown", unlockAudio);
        };
        if (ctx && ctx.state === 'suspended') {
            ctx.resume().then(() => {
                if (ctx.state === 'running') removeListeners();
            }).catch(() => {});
        } else if (ctx && ctx.state === 'running') {
            removeListeners();
        }
    };
    window.addEventListener("pointerdown", unlockAudio, { passive: true, once: false });
    window.addEventListener("touchstart", unlockAudio, { passive: true, once: false });
    window.addEventListener("keydown", unlockAudio, { passive: true, once: false });

    function initAll() {
        injectStyleGuarantees();
        initArcadeBackground();
        createAstroCatCopilot();
        createSoundToggle();
        ensureArcadeDefenseDOM();
        updateSoundToggleButtons();
        syncCommandDeckCrtUi();
        bindTactileInteractions();
        initInlineDecoder();
        initAllScrollIndicators();
        resetIdleSleepTimer();

        if (window.location.hash === '#arcadeDefenseMode' || window.location.hash === '#arcadeDefense') {
            startArcadeDefenseMode();
        } else if (!checkDecodeDeepLink() && typeof URLSearchParams !== 'undefined') {
            try {
                const params = new URLSearchParams(window.location.search);
                if (params.get('tour') === '1') {
                    params.delete('tour');
                    const cleanQs = params.toString();
                    const cleanUrl = window.location.pathname + (cleanQs ? '?' + cleanQs : '') + window.location.hash;
                    if (window.history && window.history.replaceState) {
                        window.history.replaceState(null, '', cleanUrl);
                    }
                    setTimeout(() => startSiteTour(), 450);
                }
            } catch (e) {}
        }
    }

    window.addEventListener("hashchange", () => {
        if (window.location.hash === '#arcadeDefenseMode' || window.location.hash === '#arcadeDefense') {
            startArcadeDefenseMode();
        } else {
            if (defenseState.active) {
                stopArcadeDefenseMode();
            }
            checkDecodeDeepLink();
        }
    });

    window.addEventListener("keydown", (e) => {
        if ((e.key === 'm' || e.key === 'M') && !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)) {
            toggleSound();
        }
    });

    if (!window.__simpleCatDelegationBound) {
        window.__simpleCatDelegationBound = true;
        document.addEventListener("click", (e) => {
            const el = e.target && e.target.closest ? e.target.closest("[data-sc-action]") : null;
            if (!el) return;
            const action = el.dataset.scAction;
            const sc = window.SimpleCat;
            if (action === "explain") {
                if (sc) {
                    if (el.dataset.scSfx === "blip" && sc.playBlip) sc.playBlip();
                    else if (el.dataset.scSfx === "powerup" && sc.playPowerUp) sc.playPowerUp();
                    if (sc.explain) sc.explain(el.dataset.scTopic || el.dataset.chip);
                }
            } else if (action === "switch-tab") {
                if (sc && sc.switchTab) sc.switchTab(el.dataset.scTab);
            } else if (action === "toggle-sound") {
                if (sc && sc.toggleSound) sc.toggleSound();
            } else if (action === "start-tour") {
                if (el.dataset.scCloseMobile === "1") {
                    const mb = document.getElementById(el.dataset.scMobileBtn || "mobileMenuBtn");
                    if (mb) mb.click();
                }
                if (sc) {
                    if (el.dataset.scSfx === "powerup" && sc.playPowerUp) sc.playPowerUp();
                    if (sc.startTour) sc.startTour();
                }
            } else if (action === "start-defense") {
                if (sc) {
                    if (el.dataset.scSfx === "powerup" && sc.playPowerUp) sc.playPowerUp();
                    if (sc.startDefense) sc.startDefense();
                }
            } else if (action === "record-clip") {
                if (sc && sc.recordClip) sc.recordClip();
            } else if (action === "play-blip") {
                if (sc && sc.playBlip) sc.playBlip();
            } else if (action === "close-clip-modal") {
                closeClipDialog();
            }
        });

        // Keyboard activation for any non-native role="button" [data-sc-action] or [data-cat-term] elements
        document.addEventListener("keydown", (e) => {
            const el = e.target && e.target.closest ? e.target.closest('[data-sc-action]:not(button):not(a), [data-cat-term]:not(button):not(a)') : null;
            if (!el) return;
            if (e.key === "Enter") {
                e.preventDefault();
                el.click();
            } else if (e.key === " ") {
                e.preventDefault();
            }
        });
        document.addEventListener("keyup", (e) => {
            const el = e.target && e.target.closest ? e.target.closest('[data-sc-action]:not(button):not(a), [data-cat-term]:not(button):not(a)') : null;
            if (!el) return;
            if (e.key === " ") {
                e.preventDefault();
                el.click();
            }
        });
    }

    if (!window.__orbitMobileMenuBound) {
        window.__orbitMobileMenuBound = true;
        document.addEventListener("click", (e) => {
            const btn = e.target && e.target.closest ? e.target.closest('[id$="MobileMenuBtn"][aria-controls]') : null;
            if (!btn) return;
            const menu = document.getElementById(btn.getAttribute("aria-controls"));
            if (!menu) return;
            const isHidden = menu.classList.toggle("hidden");
            btn.setAttribute("aria-expanded", String(!isHidden));
        });
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initAll);
    } else {
        initAll();
    }
})();

