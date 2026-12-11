# Security policy

This policy covers both the `modelfs` binary and the recovery plane shipped alongside it (systemd units under `scripts/nas/` and the restore, drill, and alarm wrappers they install; modeled in [docs/threat-model.md](docs/threat-model.md), boundary B8).

## Supported versions

Current release: `v0.29.0` (tag `v0.29.0`, matching `.version = "0.29.0"` in [build.zig.zon](build.zig.zon), printed by `modelfs version`).

Fixes land on `main` only; older lines receive no backports. Remediate deployments by upgrading to the current tag. Fixes affecting a released line are recorded in [CHANGELOG.md](CHANGELOG.md) with affected and fixed versions and shipped as the next `v<version>` per [CONTRIBUTING.md](CONTRIBUTING.md).

Unpatched hardening gaps on older lines:
* **Pre-`v0.14.1` (including `v0.1.0`):** lack peer request-line and `Content-Length` validation, cluster-id bound, and secret-handling hardening (`## [0.15.0]`, `## [0.14.1]` in [CHANGELOG.md](CHANGELOG.md)).
* **`v0.14.1`--`v0.26.x`:** additionally lack the 32-byte PSK floor (`proto.min_psk_bytes` in `src/proto.zig`, `error.PskTooShort` in `loadPsk` in `src/main.zig`) and `modelfs pull`/`modelfs update` fetch deadlines (`fetchWithTimeout` in `src/httpfetch.zig`), under `## [0.27.0]`.
* **`v0.27.0`:** additionally lacks `## [0.28.0]` hardening -- handover knob validation (`checkKnobs` / `error.BadKnob` in `src/handover.zig`), `config` PSK-source refusal, `modelfs update --check`/`--reload` refusal, widened static-ELF verifier (`assert_static_elf` in `scripts/lib.sh`), hardened-ELF check before self-update replace (`verifyHardenedElf` in `src/elf_check.zig`, `error.UnverifiedElf` in `replaceVerifiedPath` in `src/update.zig`), first-request-only pull/update bearer tokens (`fetchNoRedirectLeak` in `src/httpfetch.zig`), `modelfs pins` cache-dir export (`cmdPins` in `src/main.zig`) with non-UTF-8 JSON string escaping (`jsonStringBytes` in `src/main.zig`), measured drill-record alarm (`scripts/check_drill_log.sh`), and finite NAS `TimeoutStartSec` bounds on all shipped oneshots (`scripts/nas/*.service`, pinned by `scripts/test_nas_unit_policy.sh`), cache-root 0700 tightening (`Store.ensureLayout`/`tightenCacheDir` in `src/store.zig`), `modelfs pull` LFS SHA-256 verification before rename (`listedSha256`/`fetchOne` in `src/hf.zig`), https-to-http redirect refusal (`fetchNoRedirectLeak`/`HttpRedirectLocationInvalid` in `src/httpfetch.zig`), and exclusive self-update staging (`O_EXCL|O_NOFOLLOW` in `replaceVerifiedPath` in `src/update.zig`). Not credited with those controls until upgraded to `v0.28.0`; full post-`v0.27.0` controls list in [docs/threat-model.md](docs/threat-model.md).
* **`v0.27.0`--`v0.29.0`:** additionally lacks `[Unreleased]` hardening recorded in [CHANGELOG.md](CHANGELOG.md) -- lease-learned dial refusal of link-local/metadata/non-unicast ranges (`isLeaseDialableHost` in `src/sys.zig`, `pushPath` in `src/discover.zig`), origin intermediate-symlink refusal (`originIntermediatesOk` in `src/store.zig`), `modelfs pull` rerun LFS SHA-256 verification before skipping (`presentMatchesListed` in `src/hf.zig`), fail-closed `fchmod`/`mkdirAll` mode enforcement (`writeFileFull` in `src/sys.zig`, `tightenCacheDir` in `src/store.zig`), and `update --reload` timeout leaving `update.req` for daemon consumers (`cmdReload` in `src/main.zig`). Not credited with those controls until the next `v<version>` tag ships them; build from the fixed `main` commit hash meanwhile.

For builds from intermediate revisions rather than tags, pin the commit hash so you know what is running and can rebuild from a fixed revision.

## Reporting a vulnerability

Do not open a public issue for potentially exploitable bugs, and never post exploit details or credentials publicly. Email `maci.stgn@gmail.com` for private reports (GitHub private vulnerability reporting is not enabled on this repository).

Include:
* Commit hash built from (`modelfs version` prints the declared version for tags; `main` builds require the hash).
* Minimal reproduction: mount flags, peer request or lease file, observed vs expected behavior.
* Impact assessment: origin exposure, peer spoofing, cache poisoning, cross-tenant read, or denial of read.

## What happens next

Maintainers triage privately, land fixes on `main`, and note them under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md) with reporter credit unless declined, naming affected and fixed versions when a released line is impacted.
