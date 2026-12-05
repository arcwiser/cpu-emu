# Game and application compatibility

This list records observed behavior, not a guarantee for every version of an application. Results
are tied to the current CPUEmu tree on 64-bit Windows. “Starts” means the image reached its UI or
documented probe point under interpreted execution; it does not imply that every feature works.

## Status levels

| Badge | Level | Meaning |
| :---: | --- | --- |
| 🟢 | Supported fixture | Deterministic scoped behavior passes its regression/self-test |
| 🟡 | Starts | Reaches a real UI or documented startup milestone; major features may be absent |
| 🟠 | Bring-up | Advances through meaningful initialization but is blocked before normal use |
| 🔴 | Blocked | Loads or executes partially but cannot reach a useful UI/workload |
| ⚪ | Untested | No current-tree probe with enough evidence to classify |

The levels are deliberately stricter than “the process did not crash.” For games:

```text
loads → creates window → visible window → first frame → input → audio → sustained gameplay → playable
```

Each arrow is a separate milestone. Reports must state the last verified milestone and first
reproducible blocker.

## Compatibility board

| Application | Status | Verified behavior | Important limitations |
| --- | --- | --- | --- |
| `exit42.exe` fixture | Supported | Loads, exits through the Win32/CRT bridge, and returns code 42 | Test fixture only |
| `sum.exe` fixture | Supported | Integer loop, arithmetic, flags, branches, and process return | Test fixture only |
| `hello.exe` fixture | Supported | Imports resolve and console output passes through `GetStdHandle`/`WriteFile` | Test fixture only |
| CPUEmu Paint fixture | 🟢 Supported smoke test | Interactive GDI path starts; `--selftest` draws and reports success | Intended as a compatibility probe, not a full paint program |
| WinAPI Minesweeper (`wesmar/minesweeper` `dda5200`) | 🟡 Starts | x64 build renders a live board; Game → Custom opens its resource-backed modal dialog, initializes all three fields through the guest dialog procedure, and Cancel returns to the board | Gameplay input, win/loss flow, sound, preferences persistence, and the x86 build remain unverified |
| Classic Notepad (`System32\notepad.exe` 10.0.26100.8457) | 🟡 Starts | CPUEmu-owned editor window renders; typing and menus work; file open, Save, and Save As work for tested paths; UTF-8 Unicode text and a 52,138-character document save and reopen exactly | Edited-content Save As, UTF-16/legacy encodings, long interactive sessions, and broader editor behavior remain unverified |
| Modern packaged Notepad 11.2607.14.0 | 🔴 Blocked | Creates and uses a guest-owned WinRT application instance | XAML resource lookup reaches an unimplemented interface method, then requires guest exception unwinding; no window |
| About Windows (`winver.exe`) | 🟡 Starts | Creates and displays the genuine Microsoft version dialog through CPUEmu | Modal dialog probe only; does not exercise a sustained app loop |
| Undertale (Windows, PE32) | 🟡 Starts and renders title; later fault | Fixed-base image loads, all 313 imports resolve, parses `data.win`, creates the `YYGameMakerYY` window, initializes guest-owned DirectInput/Direct3D/DirectSound proxies, and has rendered verified title frames in recorded runs. The latest probe passes GameMaker's former `Reset() Failed: 8876086A` recovery boundary | At commit `75807e3`, the 3-billion aggregate-instruction probe stopped after 1,184,033,751 main-thread instructions with an unmapped access at zero, shortly after OpenAL printed `Error setting sample buffer`. Input, audible output, persistence, and the faulting guest thread remain unverified |
| Discord / Chromium | 🔴 Blocked | Loads the installed x64 image and advances through more than 2.6 million V8 startup instructions | Blocked by guest threads/processes, DLL loading, exceptions, mapped sections, and broader SIMD support |

## Undertale subsystem board

| Subsystem | State | Evidence |
| --- | :---: | --- |
| PE32 image/imports | ✅ | Fixed image at `0x00400000`; 313 imports resolve |
| x86 CRT/TLS/heap | ✅ | Completes runtime initialization without R6016 |
| Files and game data | ✅ | Opens and parses adjacent `data.win`; probes config/save paths |
| Steam startup | ⚠️ | Safe offline failure path; not the current startup blocker |
| Window class/callback | ✅ | Registers `YYGameMakerYY`; interpreted `WM_NCCREATE`/`WM_CREATE` run |
| Visible window | ✅ | Live inspection on 2026-11-19 verified the real UNDERTALE title logo rendered in the CPUEmu-owned window |
| Input discovery | ✅ | Guest-owned DirectInput roots enumerate keyboard/mouse descriptors through interpreted ANSI/Unicode callbacks; XInput safely reports no connected controller |
| Direct3D 9Ex | 🚧 | Adapter/device creation, PE32-safe structure marshaling, texture/surface and vertex/index-buffer proxies, checked staging locks, D3DX decoding, cross-pool uploads, `DrawPrimitive`, `Present`, and field-by-field device `Reset` are adapted; broader shader and explicit swap-chain paths remain |
| Audio | 🚧 | Guest-owned DirectSound device/buffer proxies create, format, lock, upload, play, and service sustained position/lock activity. The latest post-reset run reaches an OpenAL `AL_BUFFER` binding error before a null access; the responsible guest thread and audible output remain unverified |
| Playable | ○ | Requires rendering, input, audio, persistence, and sustained loop |

## Audio status

CPUEmu adapts synchronous `Beep`, `MessageBeep`, `PlaySoundA`, `PlaySoundW`, and the legacy
`sndPlaySoundA/W` aliases. Filename and system-alias playback are supported when Windows accepts
the requested sound. Stopping playback with a null sound name is supported.

Asynchronous, looping, memory-buffer, and resource-backed WinMM playback is refused for now because
the host can retain guest pointers after the call returns. DirectSound devices and buffers use
guest-owned proxies with staged lock copies and playback controls. Persistent DirectSound worker
threads/notifications, WaveOut, WASAPI, Media Foundation, and audio callbacks are not implemented
yet.

The Undertale-specific probe and subsystem roadmap are in [`UNDERTALE.md`](UNDERTALE.md).

## Reporting results

When adding an entry, record the exact application version, Windows version, command line, last
successful milestone, and first reproducible failure. A compatibility probe should produce a
regression test before its workaround is considered supported behavior.

Undertale `1.0.8.0` was re-probed at commit `75807e3` on Windows build `10.0.26200` from the
installation directory with:

```powershell
& 'C:\Users\Admin\Desktop\agents\cpu-emu\build\cpuemu.exe' .\UNDERTALE.exe `
  --limit 3000000000 `
  --log-file 'C:\Users\Admin\Desktop\agents\cpu-emu\undertale-reset-probe.log'
```

The run passed the former GameMaker device-reset failure message, printed
`Error setting sample buffer`, and stopped with an unmapped access at zero after 1,184,033,751
main-thread instructions. The configured limit is aggregate across guest threads, but the older
fault report recorded only the main CPU count and state. Commit `4d29b58` now attributes future
faults to the active guest thread and reports the aggregate count; no additional long probe was run
for this documentation update.

Undertale `1.0.8.0` was re-probed at commit `8b52272` on Windows build `10.0.26200` with:

```powershell
build\cpuemu.exe `
  'C:\Program Files (x86)\Steam\steamapps\common\Undertale\UNDERTALE.exe' `
  --limit 3000000000 -v
```

The guest executed 2,143,462,341 interpreted instructions and exited with code 0 through its
normal CRT shutdown. Verified milestones in that run: PE32 load with all 313 imports, `data.win`
parsing, the `YYGameMakerYY` window with interpreted callbacks, DirectInput enumeration with
disconnected XInput and joystick reports, Direct3D 9Ex device creation with texture, buffer,
surface, and render-target proxies, six presented title frames, minutes of streamed audio through
the DirectSound worker, and a complete graphics/GDI+/window teardown. The interactive title loop
never engaged: the created DirectInput keyboard device was never polled, so key delivery, the
exit trigger, and audible output remain unverified.

An earlier probe at commit `0d8119a` completed ANSI DirectInput keyboard/mouse enumeration
callbacks and four disconnected `XInputGetState` probes before stopping only at the
80,000,000 aggregate-instruction limit.

The basic input/menu result was re-probed at commit `47a1640` with:

```powershell
build\cpuemu.exe C:\Windows\System32\notepad.exe --limit 100000000
```

The CPUEmu-owned window accepted `CPUEmu input test`, changed its title to `*Untitled - Notepad`,
opened a populated File menu, and displayed/cancelled a real Open picker. This is evidence for
basic input, menu routing, and synchronous dialog marshaling only; it does not establish correct
file loading, saving, or full editor compatibility.

File selection and command-line loading were re-probed at commit `e3c3f39` on Windows build
`10.0.26200.0` with classic Notepad file version `10.0.26100.8457`:

```powershell
build\cpuemu.exe C:\Windows\System32\notepad.exe --limit 20000000 -vv -- `
  (Resolve-Path .\CMakeLists.txt).Path
```

The selected path reached `CreateFileW`, and `FindMimeFromData` returned a guest-owned MIME string
without the former unmapped host-pointer fault. At commit `d040900`, field-by-field
`GetFileInformationByHandle` marshaling advanced the probe to file mapping.

The same command was repeated at commit `e0e4f0e`. `CreateFileMappingW` returned opaque guest token
`0x500`; `MapViewOfFile` returned guest address `0x600190000`; Notepad sent the mapped data through
its edit-control path; `UnmapViewOfFile` succeeded; the window title updated; and the process
remained in its message loop. This verifies the read-only command-line file-open pipeline, not the
visual correctness of the resulting text, saving, persistence, or full editor compatibility.

At commit `837f6a5`, `EM_SETHANDLE` stopped forwarding a guest `LocalAlloc` address as a native
`HLOCAL`. The adapter instead copied the guest text into the native control and retained only the
guest handle for a safe `EM_GETHANDLE` copy-back. Repeating the command above and querying the
CPUEmu-owned child Edit with `WM_GETTEXT` returned length 5,010 and the complete `CMakeLists.txt`,
beginning with `cmake_minimum_required(VERSION 3.24)`. This verifies read-only text loading; save,
persistence, and sustained editing remain unverified.

The same commit was probed against a disposable copy at
`%TEMP%\cpuemu-notepad-save-probe.txt`. After `WM_SETTEXT` replaced the Edit contents and
`EM_SETMODIFY` marked it dirty, Notepad's own File → Save command (menu ID 3) persisted exactly
`CPUEmu Notepad persistence probe\r\nsecond line\r\n` (47 characters). The temporary file was
deleted after verification. This establishes Save to an existing file, not Save As, alternate
encodings, or sustained editing.

On 2026-11-14, File → Save As was exercised through the real marshalled common dialog. The filename
field and shell confirmation were completed for a disposable target, and the new file contained
all 5,010 characters of the loaded `CMakeLists.txt`. Both temporary files were deleted after the
probe. This establishes Save As for unchanged loaded content; edited-content Save As, alternate
encodings, and sustained editing remain unverified.

A second 2026-11-14 probe loaded UTF-8 without a BOM containing accented Latin, Greek, CJK, and an
emoji (`café Ω 漢字 😀`). Notepad saved a modified 61-character document as 72 bytes of UTF-8
without a BOM, and reopening it returned all 61 Unicode characters exactly. The probe file was
deleted afterward. UTF-16, legacy code pages, and encoding changes through Save As remain
unverified.

The Edit ownership path was then stressed with 2,048 Unicode lines totaling 52,138 characters.
Notepad saved all characters to the disposable source and reopened the result exactly. Commit
`8192754` extends the Paint regression so `EM_GETHANDLE` must replace an undersized guest buffer and
copy the expanded native text back without exposing a host `HLOCAL`.

WinAPI Minesweeper source revision `dda5200ca256b011a05b1fbe82aa2519ad7ad4b7` was built as x64
Release and probed on Windows `10.0.26200.0` at CPUEmu commit `50a606f` with:

```powershell
build\cpuemu.exe `
  $env:TEMP\cpuemu-minesweeper-probe-19472\src\x64\Release\WinMine.exe `
  --limit 100000000
```

The main board rendered, Game → Custom opened the genuine `ID_DLG_PREF` resource, and its guest
dialog procedure populated Height 9, Width 9, and Mines 10. Cancel returned to the live board;
Alt+F4 then exited guest code 0 after 127,713 instructions. This verifies modal resource loading,
nested interpreter callback entry, and dialog closure only—not full gameplay or sound.
