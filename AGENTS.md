# AGENTS.md

Read `docs/DESIGN.md` before changing the trailer format, the macOS identity and signing, how the target is started,
pointer files, or what stamping replaces.

## After every code change

```sh
cargo build --release
cargo test
cargo fmt
dprint fmt
cargo clippy -- -D warnings
```

## Cross-compile

All targets build natively — no cross-compilation tooling required.

```sh
cargo build --release --target aarch64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
cargo build --release --target aarch64-apple-darwin
cargo build --release --target aarch64-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc
```

Add a target with `rustup target add <target>` before building for it.

CI uses `ubuntu-latest`, `macos-latest` and `windows-latest` for the native x64/Apple Silicon jobs. Linux ARM64 uses
`ubuntu-26.04-arm`, and Windows ARM64 uses `windows-11-arm`, because these architectures have no standard floating
latest label. Linux releases remain statically linked against musl, so the runner does not establish a glibc runtime
requirement.

## Publishing

Releases follow the `git` skill: the version bump goes in the commit with the change, CI tags and publishes a version
that has no tag yet, a stable version from `main` and a pre-release version only from its `rc-<version>` branch.

CI runs `cargo test` for every release target, each on a runner of its own platform and architecture. Publish signs
`SHA256SUMS`, creates a GPG-signed tag `v<version>` and publishes the archives to a public GitHub release.

ghpm and goup take wedge's latest release, through golie, checked against the release's signed checksums when it is
fetched. A new release reaches them at `ghpm pull` and `goup refresh`, and reaches a shim when it is stamped again
(`ghpm renew`, `goup install --reinstall`).

## Conventions

- All three binaries compile on every platform; only Windows releases package `wedge-gui` (the `#![cfg_attr(windows,
  windows_subsystem = "windows")]` attribute is a no-op on Unix)
- `%NAME%` is expanded on Windows only, when the shim runs; mallet expands it too, but only to read the PE subsystem
