#!/usr/bin/env python3
"""Emit or verify the CycloneDX inventory of declared third-party inputs.

Reads the dev dependency group in pyproject.toml, uv.lock,
.deps/fuse3-arm64/SHA256SUMS, the vendored libfuse3 static source's
SHA256SUMS, the SHA-pinned `uses:` in .github/workflows and
.github/actions, the ZIG_TARBALL_SHA256 toolchain pin and the default
apt snapshot date in scripts/lib.sh and scripts/install_libfuse3_dev.sh,
the uv version CI installs in .github/actions/setup-gate-tooling and the
Python pin in .python-version, and build.zig.zon.
No network. Stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable

# Sibling module (this directory is sys.path[0] when the script runs): the
# capitalized-usage parser shared with run_benchmarks_and_plots.py.
import cli_parser


class _Args(argparse.Namespace):
    """The three mode flags, with the types argparse erases on its own.

    Every attribute of a bare Namespace is Any, so reading one is an
    unchecked expression; declaring the flags here gives the checks the
    type store_true already assigns them.
    """

    write: bool
    check: bool
    self_test: bool


_SHA1_HEX_LEN = 40
_SHA256_HEX_LEN = 64
_HASH = re.compile(r"sha256:([0-9a-f]{64})")
_HEX64 = re.compile(r"[0-9a-f]{64}")
# Line-anchored, same as scripts/check.sh. An unanchored `\.version` also
# matches `.minimum_zig_version` (it ends in `.version`).
_ZON_STRING = re.compile(r'^\s*\.([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]+)"', re.MULTILINE)
_EXACT = re.compile(r"^([A-Za-z0-9_.-]+)==([^\\\s,;]+)$")
_PEP503_PUNCT = re.compile(r"[-_.]+")
_ACTION = re.compile(
    r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)"
    r"@([0-9a-f]{40}|[0-9a-f]{64})$"
)
_LOCK_REL = "uv.lock"
_BOUNDS_REL = "pyproject.toml"
_LIB_REL = "scripts/lib.sh"
# The compiler artifact's digest, defined once beside the scripts that
# verify the download. Line-anchored and exactly 64 hex chars, so a
# truncated or reflowed constant fails generation instead of emitting a
# hash no consumer can match.
_ZIG_TARBALL = re.compile(r'^ZIG_TARBALL_SHA256="([0-9a-f]{64})"$', re.MULTILINE)
_ZIG_AARCH64_TARBALL = re.compile(r'^ZIG_AARCH64_TARBALL_SHA256="([0-9a-f]{64})"$', re.MULTILINE)
# The CI libfuse3 headers come from apt at a pinned snapshot date, not the
# live archive: install_libfuse3_dev.sh's default is part of the recorded
# input (a contributor's MF_APT_SNAPSHOT_DATE override is local-only and
# never shipped). Line-anchored like the Zig pin.
_APT_INSTALLER_REL = "scripts/install_libfuse3_dev.sh"
# FUSE_DEV_VERSION in the same installer is the package version the snapshot
# resolves to; the apt component carries it as version/purl (what vuln
# scanners match on) and the snapshot date as a CycloneDX property.
_FUSE_DEV_VERSION = re.compile(r'^FUSE_DEV_VERSION="([^"]+)"$', re.MULTILINE)
_APT_SNAPSHOT = re.compile(
    r'^APT_SNAPSHOT_DATE="\$\{MF_APT_SNAPSHOT_DATE-([0-9]{8}T[0-9]{6}Z)\}"$',
    re.MULTILINE,
)
# CI installs uv at an exact version through setup-uv's `version` input
# (pyproject.toml's [tool.uv] required-version is only a floor, so it
# names a range, not the bytes CI runs). Indented and quoted like the
# action input, so a ranged or reflowed pin fails generation instead of
# inventoring a version nobody runs.
_SETUP_UV_ACTION_REL = ".github/actions/setup-gate-tooling/action.yml"
_UV_VERSION = re.compile(r'^\s+version: "([0-9]+\.[0-9]+\.[0-9]+)"$', re.MULTILINE)
_PYTHON_VERSION_REL = ".python-version"
_PYTHON_VERSION = re.compile(r"^([0-9]+\.[0-9]+\.[0-9]+)$")
# Vendored-tree provenance docs are inputs too: a refresh that rewrites the
# arm64 README's URLs or the static README's tarball digest without touching
# SHA256SUMS would otherwise edit the story the inventory tells unchecked.
_ARM64_DEB_DIR = ".deps/fuse3-arm64"
_ARM64_README_FILES = ("NOTICE", "copyright", "README.md")
# The static-build input: libfuse3 source vendored under .deps/, whose
# SHA256SUMS covers every file (README.md in that directory says so).
_DEPS_DIR = ".deps"
_VENDORED_GLOB = "libfuse3-*"
_VENDORED_NAME = "libfuse3"
_VENDORED_VERSION = re.compile(r"^libfuse3-(\d+\.\d+\.\d+)$")
_VENDORED_UPSTREAM = "libfuse/libfuse"
_SUMS_NAME = "SHA256SUMS"

# SPDX for every PyPI, deb, vendored source, GitHub Action, and toolchain
# name this inventory emits. A new lock package, vendored .deb, vendored
# source directory, or uses: pin without an entry fails generation instead of
# shipping an unlicensed component. PyPI ids are License-Expression from the
# pinned wheel METADATA (pathspec: the Trove classifier; it has no
# License-Expression). Deb ids follow .deps/fuse3-arm64/NOTICE and
# copyright. The vendored source id follows the license texts shipped beside
# it (LGPL2.txt for lib/, GPL2.txt for the rest of the tree).
# Action ids are LICENSE at the pinned commit. zig is MIT (ziglang/zig),
# uv is MIT (astral-sh/uv), CPython is PSF-2.0.
_SPDX: dict[str, str] = {
    "ast-serialize": "MIT",
    "librt": "MIT",
    "mypy": "MIT",
    "mypy-extensions": "MIT",
    "pathspec": "MPL-2.0",
    "ruff": "MIT",
    "typing-extensions": "PSF-2.0",
    "libfuse3": "GPL-2.0-only AND LGPL-2.1-or-later",
    "libfuse3-3": "LGPL-2.1-or-later",
    "libfuse3-dev": "GPL-2.0-only AND LGPL-2.1-or-later",
    "actions/attest": "MIT",
    "actions/checkout": "MIT",
    "actions/download-artifact": "MIT",
    "actions/upload-artifact": "MIT",
    "astral-sh/setup-uv": "MIT",
    "mlugg/setup-zig": "MIT",
    "zig": "MIT",
    "uv": "MIT",
    "python": "PSF-2.0",
    "libfuse3-dev (apt noble, snapshot)": "GPL-2.0-only AND LGPL-2.1-or-later",
}


@dataclass(slots=True)
class LockedPackage:
    name: str
    version: str
    hashes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class PinnedAction:
    name: str
    digest: str


@dataclass(slots=True)
class VendoredSource:
    name: str
    version: str
    digests: list[str] = field(default_factory=list)


def project_root() -> Path:
    """Directory holding build.zig.zon, found by walking up from this file."""
    here = Path(__file__).resolve()
    for d in here.parents:
        if (d / "build.zig.zon").is_file():
            return d
    sys.exit(f"cannot find build.zig.zon above {here}")


def zon_string(text: str, field: str) -> str:
    """Quoted string field in build.zig.zon, matched as a whole identifier."""
    for match in _ZON_STRING.finditer(text):
        # typeshed types a str pattern's group() as `str | Any`, so comparing
        # one against a str comes back `bool | Any`. The pattern's groups are
        # literal strs; name the capture so the comparison is the bool it is.
        name: str = match.group(1)
        if name == field:
            return match.group(2)
    sys.exit(f"no .{field} in build.zig.zon")


def zig_tarball_sha256(root: Path) -> str:
    """The digest pinning the Zig tarball the tree builds with.

    minimum_zig_version names a version, not the bytes behind it. This is
    the recorded digest of the official tarball, so the zig component
    carries an integrity value like every other one in the inventory.
    """
    text = (root / _LIB_REL).read_text(encoding="utf-8")
    match = _ZIG_TARBALL.search(text)
    if match is None:
        sys.exit(f"no ZIG_TARBALL_SHA256 in {_LIB_REL}")
    # Same shape as zon_string: typeshed types a pattern's group() as
    # `str | Any`, so the capture is named before it is returned.
    digest: str = match.group(1)
    return digest


def zig_aarch64_tarball_sha256(root: Path) -> str:
    """The digest pinning the aarch64 Zig tarball the native gate builds with.

    The native aarch64 CI job installs zig-aarch64-linux-*, not the
    x86_64 tarball ZIG_TARBALL_SHA256 names, so that artifact needs its
    own pin in the same lib.sh block; the zig component carries both
    hashes (one per shipped toolchain tarball) so a minimum_zig_version
    bump that updates only one fails --check instead of shipping the
    other unverified.
    """
    text = (root / _LIB_REL).read_text(encoding="utf-8")
    match = _ZIG_AARCH64_TARBALL.search(text)
    if match is None:
        sys.exit(f"no ZIG_AARCH64_TARBALL_SHA256 in {_LIB_REL}")
    digest: str = match.group(1)
    return digest


def fuse_dev_version(root: Path) -> str:
    """The libfuse3-dev version the apt snapshot resolves to, from the installer.

    check.sh already gates installer/vendored parity for this pin; the
    inventory carries it as the apt component's version so scanners can
    match libfuse3-dev@<version> instead of a snapshot timestamp.
    """
    text = (root / _APT_INSTALLER_REL).read_text(encoding="utf-8")
    match = _FUSE_DEV_VERSION.search(text)
    if match is None:
        sys.exit(f"no FUSE_DEV_VERSION in {_APT_INSTALLER_REL}")
    version: str = match.group(1)
    return version


def apt_snapshot_date(root: Path) -> str:
    """The pinned apt snapshot the CI libfuse3-dev install resolves against.

    fuse_dev_version names the package version; this date names the archive
    it resolves from, so two CI runs a month apart install the same headers.
    The MF_APT_SNAPSHOT_DATE override may empty it locally for contributors;
    the recorded default is what CI ships, so only the default is inventoried.
    """
    text = (root / _APT_INSTALLER_REL).read_text(encoding="utf-8")
    match = _APT_SNAPSHOT.search(text)
    if match is None:
        sys.exit(f"no pinned APT_SNAPSHOT_DATE default in {_APT_INSTALLER_REL}")
    digest: str = match.group(1)
    return digest


def uv_version(root: Path) -> str:
    """The exact uv version CI installs, from setup-uv's `version` input.

    pyproject.toml's [tool.uv] required-version is a floor every clone
    must meet, not a pin, so it cannot name the bytes CI runs; the
    setup-uv input in .github/actions/setup-gate-tooling is the exact
    pin. Exactly one quoted `version:` line must match: zero or two
    would leave the inventoried version ambiguous.
    """
    text = (root / _SETUP_UV_ACTION_REL).read_text(encoding="utf-8")
    found: list[str] = _UV_VERSION.findall(text)
    if len(found) != 1:
        sys.exit(f"expected one pinned uv version in {_SETUP_UV_ACTION_REL}, found {found}")
    return found[0]


def python_version(root: Path) -> str:
    """The exact CPython patch the gate venv runs, from .python-version.

    check.sh already refuses a venv on any other patch; inventoried
    here so a scanner sees the interpreter the gate tooling ran under,
    beside the zig and uv toolchains it ran alongside.
    """
    text = (root / _PYTHON_VERSION_REL).read_text(encoding="utf-8").strip()
    match = _PYTHON_VERSION.fullmatch(text)
    if match is None:
        sys.exit(f"{_PYTHON_VERSION_REL} must pin an exact patch (X.Y.Z), got {text!r}")
    version: str = match.group(1)
    return version


def _pep503(name: str) -> str:
    return _PEP503_PUNCT.sub("-", name).lower()


def _toml(text: str, source: str) -> dict[str, object]:
    try:
        doc: dict[str, object] = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        sys.exit(f"{source}: {exc}")
    return doc


def _table(value: object, where: str) -> dict[str, object]:
    if not isinstance(value, dict):
        sys.exit(f"{where} is not a table")
    return cast("dict[str, object]", value)


def _array(value: object, where: str) -> list[object]:
    if not isinstance(value, list):
        sys.exit(f"{where} is not an array")
    return cast("list[object]", value)


def _string(value: object, where: str) -> str:
    if not isinstance(value, str):
        sys.exit(f"{where} is not a string")
    return value


def parse_lock(text: str) -> list[LockedPackage]:
    """Every [[package]] in uv.lock with the sha256 of each sdist and wheel."""
    doc = _toml(text, _LOCK_REL)
    packages: list[LockedPackage] = []
    for entry in _array(doc.get("package", []), f"{_LOCK_REL} package"):
        pkg = _table(entry, f"{_LOCK_REL} package")
        name = _string(pkg.get("name"), f"{_LOCK_REL} package name")
        version = _string(pkg.get("version"), f"{name} version in {_LOCK_REL}")
        source = _table(pkg.get("source"), f"{name} source in {_LOCK_REL}")
        if set(source) != {"registry"}:
            sys.exit(f"{name} in {_LOCK_REL} is not from a package registry")
        locked = LockedPackage(name=name, version=version)
        artifacts = _array(pkg.get("wheels", []), f"{name} wheels in {_LOCK_REL}")
        if "sdist" in pkg:
            artifacts = [pkg["sdist"], *artifacts]
        for artifact in artifacts:
            where = f"{name}=={version} artifact hash in {_LOCK_REL}"
            digest = _string(_table(artifact, where).get("hash"), where)
            hashed = _HASH.fullmatch(digest)
            if hashed is None:
                sys.exit(f"unrecognized hash for {name}=={version} in {_LOCK_REL}: {digest}")
            locked.hashes.append(hashed.group(1))
        packages.append(locked)
    return packages


def parse_bounds(text: str) -> list[str]:
    """The requirement strings of the dev dependency group in pyproject.toml."""
    doc = _toml(text, _BOUNDS_REL)
    groups = _table(doc.get("dependency-groups"), f"{_BOUNDS_REL} [dependency-groups]")
    where = f"{_BOUNDS_REL} dev group"
    specs = [_string(spec, where) for spec in _array(groups.get("dev"), where)]
    if not specs:
        sys.exit(f"{where} lists no packages")
    return specs


def require_exact_pins(specs: list[str], packages: list[LockedPackage]) -> None:
    """Each dev group entry must be name==version and match the lock, not a range."""
    if not packages:
        sys.exit(f"{_LOCK_REL} lists no packages")
    locked = {_pep503(pkg.name): pkg.version for pkg in packages}
    for spec in specs:
        exact = _EXACT.match(spec.strip())
        if exact is None:
            sys.exit(f"{_BOUNDS_REL} must pin exactly (name==version), not {spec!r}")
        name, ver = exact.group(1), exact.group(2)
        got = locked.get(_pep503(name))
        if got is None:
            sys.exit(f"{name} is in {_BOUNDS_REL} but missing from the lock")
        if got != ver:
            sys.exit(f"{name}=={ver} in {_BOUNDS_REL} does not match lock {got}")


def parse_sha256sums(text: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or _HEX64.fullmatch(digest) is None or "/" in name or name in {".", ".."}:
            sys.exit(f"malformed SHA256SUMS line: {line}")
        if name in seen:
            sys.exit(f"duplicate SHA256SUMS entry: {name}")
        seen.add(name)
        entries.append((name, digest))
    if not entries:
        sys.exit("SHA256SUMS has no entries")
    return entries


def parse_tree_sums(text: str, source: str) -> list[tuple[str, str]]:
    """SHA256SUMS of a vendored source tree: `./`-prefixed relative paths."""

    def bad_line(name: str) -> bool:
        parts = Path(name).parts
        return not name or name.startswith("/") or ".." in parts or name == _SUMS_NAME

    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        name = name.removeprefix("./")
        if not sep or _HEX64.fullmatch(digest) is None or bad_line(name):
            sys.exit(f"malformed SHA256SUMS line in {source}: {line}")
        if name in seen:
            sys.exit(f"duplicate SHA256SUMS entry in {source}: {name}")
        seen.add(name)
        entries.append((name, digest))
    if not entries:
        sys.exit(f"{source} has no entries")
    return entries


def vendored_sources(root: Path) -> list[VendoredSource]:
    """Vendored libfuse3 source trees, one per `.deps/libfuse3-<version>`.

    This is the third-party code `-Dfuse-static` compiles into the shipped
    binaries, so the inventory names it and carries its file digests. A tree
    whose SHA256SUMS does not cover every file on disk fails instead of
    describing only part of what ships.
    """
    deps = root / _DEPS_DIR
    if not deps.is_dir():
        sys.exit(f"missing {_DEPS_DIR}")
    found: list[VendoredSource] = []
    for path in sorted(deps.glob(_VENDORED_GLOB)):
        match = _VENDORED_VERSION.fullmatch(path.name)
        if not path.is_dir() or match is None:
            sys.exit(f"{_DEPS_DIR}/{path.name} is not a libfuse3-<version> source tree")
        source = f"{_DEPS_DIR}/{path.name}/{_SUMS_NAME}"
        listed = parse_tree_sums((path / _SUMS_NAME).read_text(encoding="utf-8"), source)
        on_disk = {f.relative_to(path).as_posix() for f in path.rglob("*") if f.is_file()}
        missing = sorted((on_disk - {_SUMS_NAME}) - {name for name, _ in listed})
        if missing:
            sys.exit(
                f"{source} does not list {missing}; regenerate per "
                f"{_DEPS_DIR}/{path.name}/README.md"
            )
        for name, _ in listed:
            if not (path / name).is_file():
                sys.exit(f"{source} lists {name}, which is missing from the tree")
        found.append(
            VendoredSource(
                name=_VENDORED_NAME,
                version=match.group(1),
                digests=[digest for _, digest in listed],
            )
        )
    if not found:
        sys.exit(f"no {_VENDORED_GLOB} source tree under {_DEPS_DIR}")
    versions = {src.version for src in found}
    if len(versions) > 1:
        sys.exit(f"two {_VENDORED_NAME} source versions vendored: {sorted(versions)}")
    return found


def vendored_purl(version: str) -> str:
    """Upstream tag the tree was vendored from, as a github purl version."""
    return f"pkg:github/{_VENDORED_UPSTREAM}@fuse-{version}"


def parse_actions(text: str, source: str) -> list[PinnedAction]:
    """Every `uses:` in a workflow file; a moving tag is a hard error."""
    found: list[PinnedAction] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- "):
            stripped = stripped[2:].lstrip()
        if not stripped.startswith("uses:"):
            continue
        spec = stripped.removeprefix("uses:").strip().split("#", 1)[0].strip()
        if spec.startswith("./"):
            continue
        action = _ACTION.match(spec)
        if action is None:
            sys.exit(
                f"{source}: unpinned or unsupported uses: {spec!r} "
                "(need owner/repo@<40- or 64-char commit sha>)"
            )
        name, digest = action.group(1), action.group(2)
        key = f"{name}@{digest}"
        if key in seen:
            continue
        seen.add(key)
        found.append(PinnedAction(name=name, digest=digest))
    return found


def load_actions(root: Path) -> list[PinnedAction]:
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        sys.exit("missing .github/workflows")
    files = sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml"))
    if not files:
        sys.exit("no GitHub Actions workflow files")
    # A composite action pins third-party actions too, and a job that runs
    # `uses: ./...` executes exactly what that file pins. Skip the local
    # reference itself (parse_actions drops it) and read the file behind it,
    # so moving a step into .github/actions does not drop it from the record.
    action_dir = root / ".github" / "actions"
    files += sorted(action_dir.glob("*/action.yml")) + sorted(action_dir.glob("*/action.yaml"))
    actions: list[PinnedAction] = []
    seen: set[str] = set()
    for path in files:
        for action in parse_actions(path.read_text(encoding="utf-8"), path.as_posix()):
            key = f"{action.name}@{action.digest}"
            if key in seen:
                continue
            seen.add(key)
            actions.append(action)
    if not actions:
        sys.exit("no GitHub Actions uses: pins in .github/workflows and .github/actions")
    return actions


def deb_purl(filename: str) -> tuple[str, str, str]:
    stem = filename.removesuffix(".deb")
    arch_at = stem.rfind("_")
    rest_at = stem.rfind("_", 0, arch_at)
    if arch_at < 0 or rest_at < 0:
        sys.exit(f"cannot parse deb filename {filename}")
    name = stem[:rest_at]
    version = stem[rest_at + 1 : arch_at]
    arch = stem[arch_at + 1 :]
    return name, version, f"pkg:deb/ubuntu/{name}@{version}?arch={arch}"


def github_purl(name: str, digest: str) -> str:
    parts = name.split("/")
    owner, repo, *rest = parts
    purl = f"pkg:github/{owner}/{repo}@{digest}"
    if rest:
        purl += "#" + "/".join(rest)
    return purl


def hashes_cdx(digests: list[str]) -> list[dict[str, str]]:
    # One component, every wheel/sdist digest from the lock: scanners match any.
    # dict.fromkeys is typed `dict[str, Any | None]` (the value arm is
    # `Any | None` because the key may be absent); only the keys are read, so
    # the value type is declared as the None the function actually inserts.
    unique: dict[str, None] = dict.fromkeys(digests)
    return [{"alg": "SHA-256", "content": digest} for digest in unique]


def commit_hashes(digest: str) -> list[dict[str, str]]:
    """GitHub Actions pins: 40-char SHA-1 or 64-char SHA-256 commit id."""
    if len(digest) == _SHA256_HEX_LEN:
        return [{"alg": "SHA-256", "content": digest}]
    if len(digest) == _SHA1_HEX_LEN:
        return [{"alg": "SHA-1", "content": digest}]
    sys.exit(f"unsupported commit digest length {len(digest)}")


def licenses_cdx(name: str, *, required: bool) -> list[dict[str, object]]:
    spdx = _SPDX.get(name)
    if spdx is None:
        if required:
            sys.exit(
                f"{name} has no SPDX entry; add it to _SPDX in scripts/sbom.py "
                "(PyPI: License-Expression on the pinned wheel METADATA)"
            )
        return []
    if " " in spdx:
        return [{"expression": spdx}]
    return [{"license": {"id": spdx}}]


def _deb_components(
    root: Path, deb_dir: Path, debs: list[tuple[str, str]]
) -> list[dict[str, object]]:
    """Vendored arm64 .deb components, plus the apt-snapshot component.

    NOTICE/copyright/README in the arm64 tree are provenance: fold their
    digests into the libfuse3-dev component so a rewrite of the recorded
    URLs/grants fails --check until regenerated. README.md is hashed but
    not in SHA256SUMS, so extend coverage here, not in the digest gate.
    Duplicate deb names (same package, two arches) stay distinct.
    """
    hashes_by_file: dict[str, str] = {}
    for fname in _ARM64_README_FILES:
        fpath = deb_dir / fname
        if not fpath.is_file():
            sys.exit(f"{_ARM64_DEB_DIR}/{fname} is missing; it cannot be inventoried")
        hashes_by_file[fname] = hashlib.sha256(fpath.read_bytes()).hexdigest()
    provenance = [hashes_by_file[f] for f in _ARM64_README_FILES]
    seen: dict[str, str] = {}
    out: list[dict[str, object]] = []
    for filename, digest in debs:
        if not filename.endswith(".deb"):
            sys.exit(f"SHA256SUMS entry {filename} is not a .deb")
        if not (deb_dir / filename).is_file():
            sys.exit(f"{filename} is listed in SHA256SUMS but missing")
        name, ver, purl = deb_purl(filename)
        purl = purl.split("?", 1)[0]
        component_name = name
        if name in seen:
            ver = f"{ver} ({filename})"
            purl = f"{purl}#{filename}"
            component_name = f"{name} ({filename})"
        seen[name] = filename
        hashes = [digest, *provenance] if name == "libfuse3-dev" else [digest]
        spdx_name = component_name if component_name in _SPDX else name
        out.append(
            {
                "type": "library",
                "name": component_name,
                "version": ver,
                "purl": purl,
                "hashes": hashes_cdx(hashes),
                "licenses": licenses_cdx(spdx_name, required=True),
                "scope": "required",
            }
        )
    apt_name = "libfuse3-dev (apt noble, snapshot)"
    snapshot = apt_snapshot_date(root)
    dev_version = fuse_dev_version(root)
    installer = (root / _APT_INSTALLER_REL).read_bytes()
    out.append(
        {
            "type": "library",
            "name": apt_name,
            "version": dev_version,
            "purl": f"pkg:deb/ubuntu/libfuse3-dev@{dev_version}?arch=amd64",
            "hashes": hashes_cdx([hashlib.sha256(installer).hexdigest()]),
            "licenses": licenses_cdx(apt_name, required=True),
            "properties": [{"name": "ubuntu:snapshot-date", "value": snapshot}],
            "scope": "excluded",
        }
    )
    return out


def build_bom(root: Path) -> dict[str, object]:
    zon_text = (root / "build.zig.zon").read_text(encoding="utf-8")
    version = zon_string(zon_text, "version")
    min_zig = zon_string(zon_text, "minimum_zig_version")
    packages = parse_lock((root / _LOCK_REL).read_text(encoding="utf-8"))
    require_exact_pins(parse_bounds((root / _BOUNDS_REL).read_text(encoding="utf-8")), packages)
    deb_dir = root / ".deps" / "fuse3-arm64"
    debs = parse_sha256sums((deb_dir / "SHA256SUMS").read_text(encoding="utf-8"))
    vendored = vendored_sources(root)
    actions = load_actions(root)
    components: list[dict[str, object]] = []
    for pkg in packages:
        if not pkg.hashes:
            sys.exit(f"{pkg.name}=={pkg.version} has no sha256 in the lock")
        licenses = licenses_cdx(pkg.name, required=True)
        components.append(
            {
                "type": "library",
                "name": pkg.name,
                "version": pkg.version,
                "purl": f"pkg:pypi/{pkg.name.lower()}@{pkg.version}",
                "hashes": hashes_cdx(pkg.hashes),
                "licenses": licenses,
                "scope": "excluded",
            }
        )
    components.extend(_deb_components(root, deb_dir, debs))
    components.extend(
        {
            "type": "library",
            "name": action.name,
            "version": action.digest,
            "purl": github_purl(action.name, action.digest),
            "hashes": commit_hashes(action.digest),
            "licenses": licenses_cdx(action.name, required=True),
            "scope": "excluded",
        }
        for action in actions
    )
    components.extend(
        {
            "type": "library",
            "name": src.name,
            "version": src.version,
            "purl": vendored_purl(src.version),
            "hashes": hashes_cdx(src.digests),
            "licenses": licenses_cdx(src.name, required=True),
            "scope": "required",
        }
        for src in vendored
    )
    uv_ver = uv_version(root)
    py_version = python_version(root)
    components.extend(
        (
            {
                "type": "application",
                "name": "zig",
                "version": min_zig,
                "purl": f"pkg:github/ziglang/zig@{min_zig}",
                "hashes": hashes_cdx(
                    [
                        zig_tarball_sha256(root),
                        zig_aarch64_tarball_sha256(root),
                    ]
                ),
                "licenses": licenses_cdx("zig", required=True),
                "scope": "excluded",
            },
            {
                "type": "application",
                "name": "uv",
                "version": uv_ver,
                "purl": f"pkg:github/astral-sh/uv@{uv_ver}",
                "licenses": licenses_cdx("uv", required=True),
                "scope": "excluded",
            },
            {
                "type": "application",
                "name": "python",
                "version": py_version,
                "purl": f"pkg:generic/python@{py_version}",
                "licenses": licenses_cdx("python", required=True),
                "scope": "excluded",
            },
        )
    )
    components.sort(key=lambda c: str(c["purl"]))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "modelfs",
                "version": version,
                "licenses": [{"license": {"id": "GPL-3.0-or-later"}}],
            }
        },
        "components": components,
    }


def dumps(bom: dict[str, object]) -> str:
    return json.dumps(bom, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _must_exit(thunk: Callable[[], object], needle: str) -> None:
    try:
        thunk()
    except SystemExit as exc:
        text = str(exc)
        if needle not in text:
            sys.exit(f"self-test failed: {needle!r} not in {text!r}")
        return
    sys.exit(f"self-test failed: {needle!r} did not SystemExit")


def _lock_entry(name: str, version: str, artifacts: str) -> str:
    return (
        f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
        f'source = {{ registry = "https://pypi.org/simple" }}\n{artifacts}\n'
    )


def _self_test_lock() -> None:
    digest = "sha256:" + ("a" * _SHA256_HEX_LEN)
    pkgs = parse_lock(
        _lock_entry(
            "foo",
            "1.2.3",
            f'sdist = {{ url = "u", hash = "{digest}" }}\n'
            f'wheels = [{{ url = "w", hash = "sha256:{"b" * _SHA256_HEX_LEN}" }}]',
        )
    )
    if (
        [p.name for p in pkgs] != ["foo"]
        or pkgs[0].version != "1.2.3"
        or pkgs[0].hashes != ["a" * _SHA256_HEX_LEN, "b" * _SHA256_HEX_LEN]
    ):
        sys.exit("self-test failed: parse_lock dropped a hashed artifact")
    _must_exit(
        lambda: parse_lock(
            '[[package]]\nname = "foo"\nversion = "1"\nsource = { git = "https://x" }\n'
        ),
        "not from a package registry",
    )
    _must_exit(
        lambda: parse_lock(
            _lock_entry("foo", "1.0", f'wheels = [{{ url = "w", hash = "sha512:{"d" * 128}" }}]')
        ),
        "unrecognized hash",
    )
    _must_exit(lambda: parse_lock("[[package]\n"), _LOCK_REL)


def _self_test_bounds() -> None:
    pin = LockedPackage(name="mypy", version="2.3.1", hashes=["ab"])
    specs = parse_bounds('[dependency-groups]\ndev = ["mypy==2.3.1"]\n')
    if specs != ["mypy==2.3.1"]:
        sys.exit(f"self-test failed: parse_bounds got {specs}")
    _must_exit(lambda: parse_bounds("[dependency-groups]\ndev = []\n"), "lists no packages")
    _must_exit(lambda: parse_bounds("[tool.uv]\n"), "is not a table")
    _must_exit(lambda: parse_bounds("[dependency-groups]\ndev = [1]\n"), "is not a string")
    require_exact_pins(["mypy==2.3.1"], [pin])
    require_exact_pins(["Mypy==2.3.1"], [pin])
    _must_exit(lambda: require_exact_pins(["mypy>=2.1,<3"], [pin]), "must pin exactly")
    _must_exit(lambda: require_exact_pins(["mypy==2.0.0"], [pin]), "does not match lock")
    _must_exit(
        lambda: require_exact_pins(
            ["mypy==2.3.1"], [LockedPackage(name="ruff", version="1", hashes=["a"])]
        ),
        "missing from the lock",
    )
    _must_exit(lambda: require_exact_pins(["mypy==2.3.1"], []), "lists no packages")


def _self_test_zon() -> None:
    text = (
        ".{\n    .name = .modelfs,\n"
        '    .minimum_zig_version = "0.16.0",\n'
        '    .version = "0.1.0",\n}\n'
    )
    if zon_string(text, "version") != "0.1.0":
        sys.exit("self-test failed: zon_string confused .minimum_zig_version for .version")
    if zon_string(text, "minimum_zig_version") != "0.16.0":
        sys.exit("self-test failed: zon_string missed .minimum_zig_version")
    _must_exit(
        lambda: zon_string('.{\n    .version = "0.1.0",\n}\n', "minimum_zig_version"),
        "no .minimum_zig_version",
    )


def _self_test_zig_tarball(root: Path) -> None:
    digest = "d" * _SHA256_HEX_LEN
    scratch = root / ".scratch"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        scripts_dir = Path(tmp) / "scripts"
        scripts_dir.mkdir()
        text = scripts_dir / "lib.sh"
        text.write_text(f'ZIG_TARBALL_SHA256="{digest}"\n', encoding="utf-8")
        if zig_tarball_sha256(Path(tmp)) != digest:
            sys.exit("self-test failed: zig_tarball_sha256")
        for bad in (
            f'ZIG_TARBALL_SHA256="{digest[:-1]}"\n',
            f'ZIG_TARBALL_SHA256="{digest.upper()}"\n',
            f'  ZIG_TARBALL_SHA256="{digest}"\n',
            f'ZIG_TARBALL_SHA256 = "{digest}"\n',
            "# no constant here\n",
        ):
            text.write_text(bad, encoding="utf-8")
            _must_exit(lambda: zig_tarball_sha256(Path(tmp)), "no ZIG_TARBALL_SHA256")
        # The aarch64 tarball the native gate installs is pinned the same
        # way: a missing or malformed digest fails generation, so a
        # minimum_zig_version bump cannot leave it stale unchecked.
        digest64 = "e" * _SHA256_HEX_LEN
        text.write_text(
            f'ZIG_TARBALL_SHA256="{digest}"\nZIG_AARCH64_TARBALL_SHA256="{digest64}"\n',
            encoding="utf-8",
        )
        if zig_aarch64_tarball_sha256(Path(tmp)) != digest64:
            sys.exit("self-test failed: zig_aarch64_tarball_sha256")
        if zig_tarball_sha256(Path(tmp)) != digest:
            sys.exit("self-test failed: zig_tarball_sha256 read the aarch64 pin")
        for bad in (
            f'ZIG_AARCH64_TARBALL_SHA256="{digest64[:-1]}"\n',
            f'ZIG_AARCH64_TARBALL_SHA256="{digest64.upper()}"\n',
            f'  ZIG_AARCH64_TARBALL_SHA256="{digest64}"\n',
            "# no constant here\n",
        ):
            text.write_text(bad, encoding="utf-8")
            _must_exit(
                lambda: zig_aarch64_tarball_sha256(Path(tmp)),
                "no ZIG_AARCH64_TARBALL_SHA256",
            )


def _self_test_sums() -> None:
    digest = "a" * _SHA256_HEX_LEN
    line = f"{digest}  libfuse3-3_1_arm64.deb\n"
    got = parse_sha256sums(f"# comment\n{line}")
    if got != [("libfuse3-3_1_arm64.deb", digest)]:
        sys.exit(f"self-test failed: parse_sha256sums {got}")
    _must_exit(
        lambda: parse_sha256sums(("A" * _SHA256_HEX_LEN) + "  foo.deb\n"),
        "malformed SHA256SUMS line",
    )
    _must_exit(lambda: parse_sha256sums("short  foo.deb\n"), "malformed SHA256SUMS line")
    _must_exit(
        lambda: parse_sha256sums(digest + " ../escape.deb\n"),
        "malformed SHA256SUMS line",
    )
    _must_exit(lambda: parse_sha256sums(line + line), "duplicate SHA256SUMS entry")
    _must_exit(lambda: parse_sha256sums("# none\n"), "SHA256SUMS has no entries")


def _self_test_vendored(root: Path) -> None:
    digest = "b" * _SHA256_HEX_LEN
    line = f"{digest}  ./lib/fuse.c\n"
    got = parse_tree_sums(f"# comment\n{line}", "x")
    if got != [("lib/fuse.c", digest)]:
        sys.exit(f"self-test failed: parse_tree_sums {got}")
    _must_exit(
        lambda: parse_tree_sums(digest + "  ../escape.c\n", "x"),
        "malformed SHA256SUMS line in x",
    )
    _must_exit(
        lambda: parse_tree_sums(digest + "  /abs.c\n", "x"),
        "malformed SHA256SUMS line in x",
    )
    _must_exit(
        lambda: parse_tree_sums(digest + "  ./SHA256SUMS\n", "x"),
        "malformed SHA256SUMS line in x",
    )
    _must_exit(lambda: parse_tree_sums(line + line, "x"), "duplicate SHA256SUMS entry in x")
    _must_exit(lambda: parse_tree_sums("# none\n", "x"), "x has no entries")
    if vendored_purl("3.16.2") != "pkg:github/libfuse/libfuse@fuse-3.16.2":
        sys.exit("self-test failed: vendored_purl")
    # The repo's own tree, so the real vendored source is exercised end to end.
    for src in vendored_sources(root):
        if src.name != _VENDORED_NAME or not src.digests:
            sys.exit(f"self-test failed: vendored_sources {src}")
    scratch = root / ".scratch"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        fake = Path(tmp)
        tree = fake / _DEPS_DIR / "libfuse3-9.9.9"
        (tree / "lib").mkdir(parents=True)
        (tree / "lib" / "fuse.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
        (tree / _SUMS_NAME).write_text(
            f"{digest}  ./lib/fuse.c\n" + f"{'c' * _SHA256_HEX_LEN}  ./lib/extra.c\n",
            encoding="utf-8",
        )
        _must_exit(lambda: vendored_sources(fake), "which is missing from the tree")
        (tree / "lib" / "extra.c").write_text("/* listed */\n", encoding="utf-8")
        (tree / "lib" / "unlisted.c").write_text("/* added after the sums */\n", encoding="utf-8")
        _must_exit(lambda: vendored_sources(fake), "does not list")
        (tree / "lib" / "unlisted.c").unlink()
        found = vendored_sources(fake)
        if len(found) != 1 or found[0].version != "9.9.9":
            sys.exit(f"self-test failed: vendored_sources {found}")
        if vendored_purl(found[0].version) != "pkg:github/libfuse/libfuse@fuse-9.9.9":
            sys.exit("self-test failed: vendored_purl for a test version")
    _must_exit(lambda: vendored_sources(scratch / "no-such-deps"), "missing .deps")


def _self_test_actions() -> None:
    sha = "f" * _SHA1_HEX_LEN
    got = parse_actions(
        f"      - uses: actions/checkout@{sha} # v5\n"
        f"      - uses: actions/checkout@{sha} # duplicate\n"
        "      # uses: ignored/comment@v1\n",
        "ci.yml",
    )
    if len(got) != 1 or got[0].name != "actions/checkout" or got[0].digest != sha:
        sys.exit("self-test failed: parse_actions pin/dedup")
    _must_exit(
        lambda: parse_actions("      - uses: actions/checkout@v5\n", "ci.yml"),
        "unpinned or unsupported uses:",
    )
    _must_exit(
        lambda: parse_actions("      - uses: docker://ubuntu:24.04\n", "ci.yml"),
        "unpinned or unsupported uses:",
    )
    _must_exit(
        lambda: parse_actions("      - uses:\n          actions/checkout@v5\n", "ci.yml"),
        "unpinned or unsupported uses:",
    )
    local = parse_actions("      - uses: ./local-action\n", "ci.yml")
    if local:
        sys.exit("self-test failed: in-tree uses: ./ should be skipped")
    purl = github_purl("actions/checkout", sha)
    if purl != f"pkg:github/actions/checkout@{sha}":
        sys.exit(f"self-test failed: github_purl {purl}")
    sha1 = commit_hashes(sha)
    if sha1 != [{"alg": "SHA-1", "content": sha}]:
        sys.exit(f"self-test failed: commit_hashes sha1 {sha1}")
    sha256 = "b" * _SHA256_HEX_LEN
    hashed = commit_hashes(sha256)
    if hashed != [{"alg": "SHA-256", "content": sha256}]:
        sys.exit(f"self-test failed: commit_hashes sha256 {hashed}")
    _must_exit(lambda: commit_hashes("abc"), "unsupported commit digest length")


def _self_test_load_actions(root: Path) -> None:
    """A composite action's pins reach the record; a local `uses:` does not."""
    scratch = root / ".scratch"
    scratch.mkdir(exist_ok=True)
    sha_a, sha_b = "a" * _SHA1_HEX_LEN, "b" * _SHA1_HEX_LEN
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        fake = Path(tmp)
        (fake / ".github" / "workflows").mkdir(parents=True)
        (fake / ".github" / "workflows" / "ci.yml").write_text(
            "    steps:\n"
            "      - uses: ./.github/actions/checkout-zig\n"
            f"      - uses: actions/checkout@{sha_a}\n",
            encoding="utf-8",
        )
        composite = fake / ".github" / "actions" / "checkout-zig"
        composite.mkdir(parents=True)
        (composite / "action.yml").write_text(
            f"    steps:\n"
            f"      - uses: actions/checkout@{sha_a}\n"
            f"      - uses: astral-sh/setup-uv@{sha_b}\n",
            encoding="utf-8",
        )
        found = [(a.name, a.digest) for a in load_actions(fake)]
        if found != [("actions/checkout", sha_a), ("astral-sh/setup-uv", sha_b)]:
            sys.exit(f"self-test failed: load_actions {found}")


def _self_test_spdx() -> None:
    mit = licenses_cdx("mypy", required=True)
    if mit != [{"license": {"id": "MIT"}}]:
        sys.exit(f"self-test failed: mypy SPDX {mit}")
    mixed = licenses_cdx("libfuse3-dev", required=True)
    if mixed != [{"expression": "GPL-2.0-only AND LGPL-2.1-or-later"}]:
        sys.exit(f"self-test failed: libfuse3-dev SPDX {mixed}")
    checkout = licenses_cdx("actions/checkout", required=True)
    if checkout != [{"license": {"id": "MIT"}}]:
        sys.exit(f"self-test failed: actions/checkout SPDX {checkout}")
    if licenses_cdx("nobody/not-an-action", required=False) != []:
        sys.exit("self-test failed: unknown action SPDX should be omitted")
    _must_exit(lambda: licenses_cdx("not-a-real-package", required=True), "has no SPDX entry")
    _must_exit(lambda: licenses_cdx("nobody/not-an-action", required=True), "has no SPDX entry")


def _bom_by_name(bom: dict[str, object]) -> dict[str, dict[str, object]]:
    raw_components = bom["components"]
    if not isinstance(raw_components, list):
        sys.exit("self-test failed: BOM components is not a list")
    by_name: dict[str, dict[str, object]] = {}
    for raw in raw_components:
        if not isinstance(raw, dict):
            sys.exit("self-test failed: BOM component is not an object")
        name = raw.get("name")
        if not isinstance(name, str):
            sys.exit("self-test failed: BOM component missing name")
        by_name[name] = raw
    return by_name


def _self_test_apt_snapshot(root: Path) -> None:
    date = apt_snapshot_date(root)
    stamp_len = _SHA256_HEX_LEN // 4
    if len(date) != stamp_len or date[8] != "T" or not date.endswith("Z"):
        sys.exit(f"self-test failed: apt_snapshot_date {date!r}")
    scratch = root / ".scratch"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        fake = Path(tmp)
        scripts_dir = fake / "scripts"
        scripts_dir.mkdir()
        text = scripts_dir / "install_libfuse3_dev.sh"
        text.write_text(
            'APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE-20260101T000000Z}"\n',
            encoding="utf-8",
        )
        if apt_snapshot_date(fake) != "20260101T000000Z":
            sys.exit("self-test failed: apt_snapshot_date parse")
        text.write_text(
            'FUSE_DEV_VERSION="3.14.0-5build1"\n'
            'APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE-20260101T000000Z}"\n',
            encoding="utf-8",
        )
        if fuse_dev_version(fake) != "3.14.0-5build1":
            sys.exit("self-test failed: fuse_dev_version parse")
        text.write_text("FUSE_DEV_VERSION=\n", encoding="utf-8")
        _must_exit(lambda: fuse_dev_version(fake), "no FUSE_DEV_VERSION")
        text.write_text(
            'APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE-20260101T000000Z}"\n',
            encoding="utf-8",
        )
        for bad in (
            'APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE-}"\n',
            'APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE:-20260101T000000Z}"\n',
            'APT_SNAPSHOT_DATE="20260101T000000Z"\n',
            'APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE-20260101}"\n',
            '  APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE-20260101T000000Z}"\n',
        ):
            text.write_text(bad, encoding="utf-8")
            _must_exit(lambda: apt_snapshot_date(fake), "no pinned APT_SNAPSHOT_DATE")


def _self_test_bom_apt_pins(root: Path, by_name: dict[str, dict[str, object]]) -> None:
    apt = by_name.get("libfuse3-dev (apt noble, snapshot)")
    if apt is None:
        sys.exit("self-test failed: BOM missing the apt snapshot component")
    dev_version = fuse_dev_version(root)
    if apt.get("version") != dev_version:
        sys.exit("self-test failed: apt component version is not FUSE_DEV_VERSION")
    if apt.get("purl") != f"pkg:deb/ubuntu/libfuse3-dev@{dev_version}?arch=amd64":
        sys.exit("self-test failed: apt purl does not carry FUSE_DEV_VERSION")
    props = apt.get("properties")
    if props != [{"name": "ubuntu:snapshot-date", "value": apt_snapshot_date(root)}]:
        sys.exit("self-test failed: apt component does not carry the snapshot date")
    installer_hash = hashlib.sha256((root / _APT_INSTALLER_REL).read_bytes()).hexdigest()
    if apt.get("hashes") != hashes_cdx([installer_hash]):
        sys.exit("self-test failed: apt component hash is not the installer digest")
    debdev = by_name.get("libfuse3-dev")
    deb_hashes = debdev.get("hashes") if debdev is not None else None
    want_hashes = len(_ARM64_README_FILES)
    # The hashes value is a list[object] by construction (see
    # _deb_components); _array narrows it the same way _table/_array narrow
    # the lock parse, so no ignore is needed to call len().
    if deb_hashes is None or len(_array(deb_hashes, "libfuse3-dev hashes")) < want_hashes:
        sys.exit("self-test failed: libfuse3-dev deb missing README/NOTICE digests")


def _self_test_toolchain_pins(root: Path) -> None:
    # Real tree: both pins parse and are exact patches.
    if uv_version(root) != "0.12.13":
        sys.exit(f"self-test failed: uv_version {uv_version(root)!r}")
    if python_version(root) != "3.12.16":
        sys.exit(f"self-test failed: python_version {python_version(root)!r}")
    scratch = root / ".scratch"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        fake = Path(tmp)
        action = fake / _SETUP_UV_ACTION_REL
        action.parent.mkdir(parents=True)
        action.write_text('        version: "0.12.13"\n', encoding="utf-8")
        if uv_version(fake) != "0.12.13":
            sys.exit("self-test failed: uv_version parse")
        for bad in (
            '        version: ">=0.12.13"\n',
            "        version: 0.12.13\n",
            '        version: "0.12"\n',
            "        # no uv pin here\n",
            '        version: "0.12.13"\n        version: "0.12.14"\n',
        ):
            action.write_text(bad, encoding="utf-8")
            _must_exit(lambda: uv_version(fake), "pinned uv version")
        pin = fake / _PYTHON_VERSION_REL
        pin.write_text("3.12.16\n", encoding="utf-8")
        if python_version(fake) != "3.12.16":
            sys.exit("self-test failed: python_version parse")
        for bad in ("3.12\n", "3.12.x\n", "\n", "3.12.16\n3.13.0\n"):
            pin.write_text(bad, encoding="utf-8")
            _must_exit(lambda: python_version(fake), "must pin an exact patch")


def _self_test_bom_toolchain_pins(root: Path, by_name: dict[str, dict[str, object]]) -> None:
    uv = by_name.get("uv")
    if uv is None or uv.get("version") != uv_version(root):
        sys.exit("self-test failed: BOM missing uv from setup-gate-tooling")
    if "licenses" not in uv:
        sys.exit("self-test failed: uv component has no licenses")
    py = by_name.get("python")
    if py is None or py.get("version") != python_version(root):
        sys.exit("self-test failed: BOM missing python from .python-version")
    if "licenses" not in py:
        sys.exit("self-test failed: python component has no licenses")


def _self_test_bom_pins(root: Path, wanted: set[str]) -> None:
    by_name = _bom_by_name(build_bom(root))
    min_zig = zon_string(
        (root / "build.zig.zon").read_text(encoding="utf-8"),
        "minimum_zig_version",
    )
    zig = by_name.get("zig")
    if zig is None or zig.get("version") != min_zig:
        sys.exit("self-test failed: BOM missing zig from minimum_zig_version")
    if "licenses" not in zig:
        sys.exit("self-test failed: zig component has no licenses")
    tarball = zig_tarball_sha256(root)
    if zig.get("hashes") != hashes_cdx([tarball, zig_aarch64_tarball_sha256(root)]):
        sys.exit("self-test failed: zig component does not carry ZIG_TARBALL_SHA256")
    _self_test_bom_apt_pins(root, by_name)
    _self_test_bom_toolchain_pins(root, by_name)
    vendored = by_name.get(_VENDORED_NAME)
    versions = {src.version for src in vendored_sources(root)}
    if vendored is None or vendored.get("version") not in versions:
        sys.exit("self-test failed: BOM missing the vendored libfuse3 source")
    if vendored.get("scope") != "required":
        sys.exit("self-test failed: vendored libfuse3 source must be a required component")
    for name in wanted:
        entry = by_name.get(name)
        if entry is None:
            sys.exit(f"self-test failed: BOM missing {name}")
        if "hashes" not in entry or "licenses" not in entry:
            sys.exit(f"self-test failed: {name} missing hashes or licenses")


def _self_test_repo(root: Path) -> None:
    packages = parse_lock((root / _LOCK_REL).read_text(encoding="utf-8"))
    names = {pkg.name for pkg in packages}
    for required in ("mypy", "ruff"):
        if required not in names:
            sys.exit(f"self-test failed: lock missing {required}")
    for pkg in packages:
        if pkg.name not in _SPDX:
            sys.exit(f"self-test failed: {_LOCK_REL} package {pkg.name} has no _SPDX entry")
    actions = load_actions(root)
    wanted = {"actions/checkout", "mlugg/setup-zig", "astral-sh/setup-uv"}
    got = {action.name for action in actions}
    missing = wanted - got
    if missing:
        sys.exit(f"self-test failed: workflow missing uses: {sorted(missing)}")
    _self_test_bom_pins(root, wanted)


def self_test(root: Path) -> None:
    _self_test_lock()
    _self_test_bounds()
    _self_test_zon()
    _self_test_zig_tarball(root)
    _self_test_apt_snapshot(root)
    _self_test_toolchain_pins(root)
    _self_test_sums()
    _self_test_vendored(root)
    _self_test_actions()
    _self_test_load_actions(root)
    _self_test_spdx()
    _self_test_repo(root)
    print("ok: sbom self-test")


def main(argv: list[str]) -> int:
    parser = cli_parser.Parser(
        description=(
            "Generate or verify sbom.cdx.json from the in-tree lock, SHA256SUMS, "
            "vendored source, and CI workflows."
        ),
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--write",
        action="store_true",
        help="overwrite sbom.cdx.json at the project root",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help=(
            "exit 1 if sbom.cdx.json does not match the lock, SHA256SUMS, "
            "vendored source, workflows, and the Zig toolchain pin"
        ),
    )
    mode.add_argument(
        "--self-test",
        action="store_true",
        help=("run parser tests (lock, bounds, workflow pins, SPDX, toolchain pin); no file write"),
    )
    args = parser.parse_args(argv[1:], namespace=_Args())
    root = project_root()
    if args.self_test:
        self_test(root)
        return 0
    path = root / "sbom.cdx.json"
    text = dumps(build_bom(root))
    if args.write:
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path}")
        return 0
    if not path.is_file():
        print(
            f"{path} is missing; generate with: .venv/bin/python3 scripts/sbom.py --write",
            file=sys.stderr,
        )
        return 1
    got = path.read_text(encoding="utf-8")
    if got != text:
        print(
            f"{path} is out of date; regenerate with: .venv/bin/python3 scripts/sbom.py --write",
            file=sys.stderr,
        )
        return 1
    print(
        f"ok: {path} matches lock, SHA256SUMS, vendored source, workflows, "
        "apt snapshot, and the Zig toolchain pin"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
