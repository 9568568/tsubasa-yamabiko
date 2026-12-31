## Summary

<!-- Briefly describe what this PR changes, why it is needed, and link any related issue(s). -->

## Affected Areas

- [ ] **Apple** (`packages/TsubasaCore`, `packages/YamabikoShared`, `ios/`, `macos/`)
- [ ] **Android** (`android/tsubasa-core`, `android/app`)
- [ ] **Windows** (`windows/crates/tsubasa-core`, `windows/crates/yamabiko-daemon`, `windows/crates/yamabiko-app`, `windows/installer/`)
- [ ] **Linux Server & Tooling** (`third_party/tsubasa`, `scripts/install-node.sh`, `scripts/update-rules.py`)
- [ ] **Documentation & GitHub Config** (`README*.md`, `CHANGELOG.md`, `docs/`, `.github/`)

## Verification

<!-- Check the verification suites you ran and paste any relevant notes below. -->

- [ ] `cd third_party/tsubasa && go test -count=1 ./...`
- [ ] `cd packages/TsubasaCore && swift run -c release TsubasaVerify`
- [ ] `cd macos && swift build`
- [ ] `cd android && ./gradlew :tsubasa-core:test :app:testDebugUnitTest`
- [ ] `cd windows && cargo test --locked -p tsubasa-core && cargo test --locked -p yamabiko-daemon && cargo check --locked --workspace`
- [ ] `bash -n scripts/install-node.sh && python3 -m py_compile scripts/update-rules.py`

## License, Privacy & Hygiene Checklist

- [ ] I confirm this contribution is licensed under the repository's **PolyForm Noncommercial License 1.0.0** (`LICENSE`), preserving the verbatim upstream notice in `NOTICE` (`Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`).
- [ ] No secrets, PSKs, Mesh owner/join keys, certificates, personal IPs, Team IDs, or personal identifiers are included.
- [ ] No license-incompatible third-party binaries or datasets (e.g., GPL/AGPL/LGPL WinDivert binaries or CC-BY-SA GeoIP feeds) are bundled; any new compatible third-party notice is recorded in `THIRD_PARTY_NOTICES.md`.
- [ ] Relevant bilingual docs (`README.md`, `README.zh-CN.md`, `docs/`) and `CHANGELOG.md` are updated where user-facing behavior changed.
