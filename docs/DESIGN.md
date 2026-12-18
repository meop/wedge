# Design

What a shim does, platform by platform, is in the [README](../README.md). This is why it does it that way, and what has
to stay true.

## Invariants

- A shim stamped by any earlier release keeps running. A path-only stamp is the `SHIM` trailer, byte for byte as it was
  before stamped arguments existed; `SHM2` is written only when there are arguments. The runtime reads the trailer from
  the end of the file first, as every earlier shim has it, then from before the Mach-O code signature.
- On macOS a shim's UUID and signing identifier come from its stamped path alone, so a restamp keeps them whichever
  wedge release stamped it and no two shims share them. A new release still changes the signed bytes.
- A stamp never leaves a half-written shim and can replace a running one: it is written beside the shim and moved over
  it.
- The shim never becomes the target. It stays the process that was started, at the path it was stamped to.
- The target's own view of itself (`/proc/self/exe`, `GetModuleFileName`) stays the real path; only its command line
  names the shim.

## Decisions

- **A child it waits for, not exec** (0.4.0). What knows a program by its process (macOS privacy permissions above all,
  a service manager, a firewall rule) has to keep knowing the shim across upgrades of the target. Windows never had an
  exec.
- **The target runs under the shim's name.** Rust's `exec` gave argv[0] as the target's versioned path, so `ps` and a
  terminal multiplexer saving a session recorded `~/.ghpm/extract/<tool>/<version>/...`, which a later upgrade tidied
  away, leaving a restored pane pointing at nothing. On Windows the shim calls `CreateProcessW` itself, the real path as
  the application and its own first word and raw arguments as the command line.
- **Only a shim named as its target runs it under that name** (0.5.2). ghpm names a pinned install's shim
  `mise@2026.4.11`; run under that name, mise takes itself for a shim of a tool by that name, finds the wedge shim on
  `PATH` and runs it, which runs mise again, each round leaving a waiting shim (106 processes in 5 seconds, measured).
  Such a shim runs the target under the target's path. A login shell's leading `-` still counts as the name.
- **Pointer files, not symlinks or junctions** (0.5.0). Every process reads a pointer file the same; Windows does not
  let an elevated process follow a link a user made. A tool moves all its shims to another version by rewriting one
  file. A pointer names its directory relative to its own (0.5.1) so an install's pointers survive its state directory
  moving. Both the shim and mallet read them, mallet when it looks at a Windows target.
- **A link in `--source-path` is kept as given**, so the shim runs whatever the link names when it runs.
- **macOS identity from the path, signed ad-hoc** (0.6.0). The trailer sits before the signature, which mallet writes as
  the linker does and which covers it, so `codesign -v` accepts the shim. No certificate is involved.
- **Windows termination**: the target is in a kill-on-close job, so a parent that kills the shim kills it; what the
  target starts breaks away and outlives it. Console close waits for the target. The Ctrl+C handler is a handler
  routine, not `SetConsoleCtrlHandler(NULL, TRUE)`, which the target would inherit and so ignore Ctrl+C too.
- **App Execution Aliases** (0.5.3). winget's `pwsh` is an MSIX package whose `pwsh.exe` on `PATH` is an alias Windows
  will not open as a file, so mallet read no PE subsystem and stamped nothing. It reads the alias's reparse data for the
  program it starts and picks the console or GUI template from that. The shim itself already ran an alias as its target.
- **Stamped arguments** exist so one shim can start a program with fixed options first (`pwsh.exe -nol`).
- **`%NAME%` on Windows**, expanded when the shim runs, so one machine-wide shim runs each user's own copy of a tool.
- **Dependencies are `libc` on unix and `windows-sys` on Windows.** Hand-declared FFI was fine for one call, not for
  `CreateProcessW` and job objects, nor for `sigaction` and `prctl`.
- **Small, static binaries.** The release profile is `opt-level = "z"`, LTO, `panic = "abort"`; Linux is musl and
  Windows `+crt-static`: fully static on every platform.
- **macOS x86_64 is no longer built** (0.5.4); releases are Linux and Windows on x86_64 and arm64, and macOS arm64.

## Limits

- A batch file is not a target. An alias whose program is gone is not stamped.
- The stamped path must be UTF-8 and an argument cannot hold NUL.
- Signals sent to the shim alone are passed on only on unix (HUP, TERM, USR1, USR2). On macOS killing the shim does not
  end the target; on Linux it does (`PR_SET_PDEATHSIG`).
- A new wedge release changes a macOS shim's signed bytes, so what macOS keys on the signature's hashes may see a
  restamped shim as new.
