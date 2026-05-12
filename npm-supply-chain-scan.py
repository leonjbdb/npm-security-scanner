#!/usr/bin/env python3
"""Deep scan for npm supply-chain IOCs + packages published <N days ago.

How to run:

# No flags:
#     Scans the current working directory.
#     Loads the default live StepSecurity IOC source.
#     Checks known compromised package versions.
#     Checks npm publish dates for packages newer than 3 days.
#     Logs checked folders, discovered projects, package files, and hit sources.
#
# --root <path>:
#     Scans <path> instead of the current working directory.
#
# --smart:
#     Smart whole-machine scan.
#     Scans user workspaces and global npm locations while pruning system,
#     cache, build, dependency, and media-heavy folders. Uses node_modules
#     folders, git roots, workspace files, and common JS config files as signals
#     to discover likely project folders, then parses only known package files
#     and project-scoped node_modules metadata.
#
# --all:
#     Thorough whole-machine scan.
#     Walks from filesystem roots and uses the same project signals as --smart,
#     while pruning obvious OS, cache, generated, dependency, and temp folders.
#     This is slower and intended when coverage matters more than runtime.
#
# --iocs <url-or-path>:
#     Uses a StepSecurity-style advisory URL or a local IOC file.
#     Supported local formats are TSV and Markdown tables.
#
# --days <n>:
#     Flags packages published in the last <n> days.
#     Default is 3.
#
# --since <YYYY-MM-DD>:
#     Flags packages published on or after the given UTC date.
#     Overrides --days.
#
# --skip-freshness:
#     IOC-only scan.
#     Skips npm registry publish-date lookups.
#
# --no-network:
#     True offline mode.
#     Requires --iocs to point at a local file and skips freshness checks.
#
# --warn-unknown:
#     Prints packages whose publish dates could not be checked,
#     but does not fail the process because of those unknowns.
#
# --quiet:
#     Significantly less verbose output.
#     Keeps the same scan logic and final result sections.
#
# --workers <n>:
#     Sets the number of parallel npm registry lookup workers.
#     Default is 24.
#
# --skip-node-modules:
#     Skips installed node_modules/**/package.json checks.
#     By default, node_modules is scanned per discovered project.
#
# Flags can be combined. For example:
#     python3 npm-supply-chain-scan.py --all
#     python3 npm-supply-chain-scan.py --smart
#     python3 npm-supply-chain-scan.py --iocs ./data.md --no-network
#     python3 npm-supply-chain-scan.py --skip-freshness
#     python3 npm-supply-chain-scan.py --root /path/to/repos --days 7
#     python3 npm-supply-chain-scan.py --since 2026-05-09 --warn-unknown

Walks common npm ecosystem package files under
the target root, enumerates every (name, version, project) install (incl.
transitive deps), then:

  1. Matches against an IOC list loaded through a source adapter. The default
     source is the StepSecurity Mini Shai-Hulud blog. Override via --iocs
     URL_OR_PATH. Custom URLs must use StepSecurity-style advisory HTML.
     Local files (.tsv or Markdown tables) are also accepted.
  2. Queries the npm registry for the publish date of every unique (name,
     version) and flags any newer than `--days` (default 3), or any published
     on/after `--since YYYY-MM-DD`.

Output is plain text. Exit code 1 if any IOC, freshness hit, or unknown
publish date is found. Use --warn-unknown to exit 0 even when publish dates
could not be resolved.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from threading import Lock
from typing import Callable

REGISTRY = "https://registry.npmjs.org"
NAME_RE = re.compile(r'"((?:@[^/"]+/)?[a-zA-Z0-9][a-zA-Z0-9._\-]*)@([0-9][^"]*)"')
SEMVERISH_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
LOCKFILE_NAMES = {
    "bun.lock",
    "bun.lockb",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
}
MANIFEST_NAMES = {
    "bower.json",
    "component.json",
    "jsr.json",
    "package.json",
}
PROJECT_SIGNAL_FILES = LOCKFILE_NAMES | MANIFEST_NAMES | {
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    "deno.json",
    "deno.jsonc",
    "eslint.config.js",
    "eslint.config.mjs",
    "eslint.config.cjs",
    "jspm.json",
    "lerna.json",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "npmrc",
    "nx.json",
    "pnpm-workspace.yaml",
    "rush.json",
    "tsconfig.json",
    "turbo.json",
    "vite.config.js",
    "vite.config.mjs",
    "vite.config.ts",
    "webpack.config.js",
    "webpack.config.mjs",
    "webpack.config.ts",
}
PROJECT_SIGNAL_DIRS = {
    ".git",
    ".yarn",
    "node_modules",
}
SKIP_DIRS = {
    ".cache",
    ".git",
    ".hg",
    ".next",
    ".pnpm-store",
    ".svn",
    ".turbo",
    ".venv",
    "Applications",
    "Caches",
    "Library",
    "Movies",
    "Music",
    "Pictures",
    "System",
    "Volumes",
    "__pycache__",
    "build",
    "coverage",
    "DerivedData",
    "dist",
    "node_modules",
    "target",
    "tmp",
    "vendor",
}
SKIP_DIRS_NORMALIZED = {name.casefold() for name in SKIP_DIRS}
THOROUGH_SKIP_DIRS = {
    "$Recycle.Bin",
    ".android",
    ".bundle",
    ".cargo",
    ".cache",
    ".DocumentRevisions-V100",
    ".DS_Store",
    ".expo",
    ".fseventsd",
    ".gradle",
    ".git",
    ".hg",
    ".m2",
    ".mypy_cache",
    ".next",
    ".nvm",
    ".npm",
    ".nuxt",
    ".output",
    ".pnpm-store",
    ".pytest_cache",
    ".ruff_cache",
    ".rustup",
    ".Spotlight-V100",
    ".svn",
    ".terraform",
    ".TemporaryItems",
    ".Trash",
    ".Trashes",
    ".turbo",
    ".tox",
    ".venv",
    ".vscode-test",
    "Applications",
    "bower_components",
    "bin",
    "Boot",
    "build",
    "Cache",
    "Caches",
    "cdrom",
    "cores",
    "coverage",
    "DerivedData",
    "dev",
    "dist",
    "etc",
    "Gradle",
    "Library",
    "lost+found",
    "media",
    "mnt",
    "MSOCache",
    "Music",
    "Network",
    "node_modules",
    "obj",
    "out",
    "PerfLogs",
    "Pictures",
    "Pods",
    "private",
    "proc",
    "ProgramData",
    "Program Files",
    "Program Files (x86)",
    "__pycache__",
    "Recovery",
    "run",
    "sbin",
    "snap",
    "sys",
    "System",
    "System Volume Information",
    "target",
    "Temp",
    "tmp",
    "usr",
    "vendor",
    "Volumes",
    "Windows",
}
THOROUGH_SKIP_DIRS_NORMALIZED = {name.casefold() for name in THOROUGH_SKIP_DIRS}
PROJECT_SIGNAL_FILES_NORMALIZED = {name.casefold() for name in PROJECT_SIGNAL_FILES}
PROJECT_SIGNAL_DIRS_NORMALIZED = {name.casefold() for name in PROJECT_SIGNAL_DIRS}

DEFAULT_IOC_URL = (
    "https://www.stepsecurity.io/blog/"
    "mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem"
)
# Advisory HTML rows look like:
#   <tr><td><code>@scope/name</code></td><td>1.2.3, 1.2.4</td></tr>
ADVISORY_ROW_RE = re.compile(
    r"<td>\s*<code>\s*([^<\s][^<]*?)\s*</code>\s*</td>\s*"
    r"<td>\s*([0-9][^<]*?)\s*</td>",
    re.IGNORECASE | re.DOTALL,
)
MARKDOWN_TABLE_ROW_RE = re.compile(r"^\|\s*(.+?)\s*\|\s*(.+?)\s*\|\s*$")
IocLoader = Callable[[str], dict[str, set[str]]]


@dataclass(frozen=True)
class Install:
    name: str
    version: str
    project: str          # project root (dir of top-level lockfile)
    lockfile: str         # relative path to lockfile containing the entry
    source_path: str      # absolute path to package file containing the entry
    locked: bool = True   # false for manifest-only dependency ranges/specs


@dataclass(frozen=True)
class PublishLookup:
    published_at: datetime | None = None
    error: str | None = None


@dataclass(frozen=True)
class GroupedInstall:
    name: str
    version: str
    projects: tuple[str, ...]
    lockfiles: tuple[str, ...]


@dataclass(frozen=True)
class ProjectFinding:
    name: str
    version: str
    extra: str


@dataclass(frozen=True)
class ProjectIocFinding:
    name: str
    version: str
    sources: tuple[str, ...]


@dataclass(frozen=True)
class ScanDiscovery:
    installs: list[Install]
    checked_dirs: tuple[str, ...]
    inaccessible_dirs: tuple[str, ...]
    package_files: tuple[str, ...]
    projects: tuple[str, ...]


@dataclass(frozen=True)
class SmartRoots:
    roots: list[Path]
    inaccessible_dirs: tuple[str, ...]


def _parse_ioc_rows(rows: list[tuple[str, str]]) -> dict[str, set[str]]:
    iocs: dict[str, set[str]] = {}
    for name, versions in rows:
        name = _clean_ioc_cell(name)
        if (
            not name
            or name == "Package"
            or name.endswith(" (PyPI)")
        ):
            continue  # PyPI not in npm lockfiles
        vs = {_clean_ioc_cell(v) for v in versions.split(",") if _clean_ioc_cell(v)}
        if vs:
            iocs.setdefault(name, set()).update(vs)
    return iocs


def group_installs(installs: list[Install]) -> list[GroupedInstall]:
    grouped: dict[tuple[str, str], dict[str, set[str]]] = {}
    for inst in installs:
        key = (inst.name, inst.version)
        bucket = grouped.setdefault(key, {"projects": set(), "lockfiles": set()})
        bucket["projects"].add(inst.project)
        bucket["lockfiles"].add(inst.lockfile)
    return [
        GroupedInstall(
            name=name,
            version=version,
            projects=tuple(sorted(values["projects"])),
            lockfiles=tuple(sorted(values["lockfiles"])),
        )
        for (name, version), values in sorted(grouped.items())
    ]


def group_findings_by_project(
    grouped: list[GroupedInstall],
    extra_for: Callable[[GroupedInstall], str],
) -> dict[str, list[ProjectFinding]]:
    by_project: dict[str, list[ProjectFinding]] = {}
    for item in grouped:
        extra = extra_for(item)
        for project in item.projects:
            by_project.setdefault(project, []).append(
                ProjectFinding(item.name, item.version, extra)
            )
    for findings in by_project.values():
        findings.sort(key=lambda finding: (finding.name, finding.version))
    return dict(sorted(by_project.items()))


def group_ioc_hits_by_project(installs: list[Install]) -> dict[str, list[ProjectIocFinding]]:
    grouped: dict[str, dict[tuple[str, str], set[str]]] = {}
    for inst in installs:
        project_bucket = grouped.setdefault(inst.project, {})
        project_bucket.setdefault((inst.name, inst.version), set()).add(inst.lockfile)

    by_project: dict[str, list[ProjectIocFinding]] = {}
    for project, findings in grouped.items():
        by_project[project] = [
            ProjectIocFinding(name, version, tuple(sorted(sources)))
            for (name, version), sources in sorted(findings.items())
        ]
    return dict(sorted(by_project.items()))


def _clean_ioc_cell(value: str) -> str:
    value = value.strip()
    if value.startswith("`") and value.endswith("`"):
        value = value[1:-1]
    return value.strip()


def load_iocs_from_tsv_path(src: str) -> dict[str, set[str]]:
    path = Path(src)
    rows: list[tuple[str, str]] = []
    for line in path.read_text().splitlines()[1:]:
        if not line.strip() or "\t" not in line:
            continue
        name, versions = line.split("\t", 1)
        rows.append((name, versions))
    return _parse_ioc_rows(rows)


def load_iocs_from_markdown_path(src: str) -> dict[str, set[str]]:
    path = Path(src)
    rows: list[tuple[str, str]] = []
    for line in path.read_text().splitlines():
        m = MARKDOWN_TABLE_ROW_RE.match(line.strip())
        if not m:
            continue
        package, versions = m.groups()
        if set(package.strip()) <= {"-"}:
            continue
        rows.append((package, versions))
    return _parse_ioc_rows(rows)


def _http_get(url: str, timeout: int = 30) -> str:
    """GET with urllib; fall back to curl on SSL/CA failure (common on macOS
    framework Python installs)."""
    req = urllib.request.Request(
        url, headers={"User-Agent": "npm-supply-chain-scan/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="replace")
    except (TimeoutError, OSError, urllib.error.URLError, ssl.SSLError) as e:
        try:
            out = subprocess.run(
                ["curl", "-sSL", "--max-time", str(timeout),
                 "-H", "User-Agent: npm-supply-chain-scan/1.0", url],
                check=True, capture_output=True, timeout=timeout + 5,
            )
            return out.stdout.decode("utf-8", errors="replace")
        except (subprocess.CalledProcessError, FileNotFoundError,
                subprocess.TimeoutExpired, TimeoutError, OSError) as ce:
            raise RuntimeError(f"fetch failed for {url}: {e}; curl: {ce}") from ce


def load_iocs_from_stepsecurity_url(url: str) -> dict[str, set[str]]:
    html = _http_get(url)
    rows = [(m.group(1), m.group(2)) for m in ADVISORY_ROW_RE.finditer(html)]
    if not rows:
        raise RuntimeError(
            f"No IOC rows extracted from {url}. Advisory HTML format may have "
            "changed; try --iocs <local.tsv|local.md>."
        )
    return _parse_ioc_rows(rows)


IOC_LOADERS: dict[str, IocLoader] = {
    "stepsecurity-html": load_iocs_from_stepsecurity_url,
    "markdown-table": load_iocs_from_markdown_path,
    "tsv": load_iocs_from_tsv_path,
}


def detect_ioc_source_type(src: str) -> str:
    if src.startswith(("http://", "https://")):
        return "stepsecurity-html"
    suffix = Path(src).suffix.lower()
    if suffix in {".md", ".markdown"}:
        return "markdown-table"
    return "tsv"


def load_iocs(src: str) -> dict[str, set[str]]:
    source_type = detect_ioc_source_type(src)
    return IOC_LOADERS[source_type](src)


def is_relative_to_path(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def add_existing(candidates: list[Path], *paths: Path) -> None:
    for path in paths:
        try:
            resolved = path.expanduser().resolve()
        except OSError:
            continue
        if resolved.exists():
            candidates.append(resolved)


def display_path(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root)) or "."
    except ValueError:
        try:
            return os.path.relpath(path, root)
        except ValueError:
            return str(path)


def iter_readable_dirs(path: Path, inaccessible_dirs: set[str]):
    try:
        yield from path.iterdir()
    except OSError as e:
        inaccessible_dirs.add(str(Path(e.filename or path)))
        return


def add_common_workspace_dirs(candidates: list[Path], base: Path) -> None:
    add_existing(
        candidates,
        base / "dev",
        base / "Dev",
        base / "Development",
        base / "Developer",
        base / "Code",
        base / "GitHub",
        base / "git",
        base / "Projects",
        base / "repos",
        base / "Repositories",
        base / "src",
        base / "Sites",
        base / "www",
        base / "workspace",
        base / "workspaces",
    )


def smart_scan_roots() -> SmartRoots:
    candidates: list[Path] = []
    inaccessible_dirs: set[str] = set()
    home = Path.home()
    add_common_workspace_dirs(candidates, home)
    add_existing(candidates,
        Path.cwd(),
        home / ".npm-global",
        home / ".nvm",
        home / ".local" / "share" / "pnpm" / "global",
        home / ".yarn",
        Path("/usr/local/lib/node_modules"),
        Path("/usr/lib/node_modules"),
        Path("/usr/lib/nodejs"),
        Path("/opt/homebrew/lib/node_modules"),
        Path("/opt/local/lib/node_modules"),
    )

    system = platform.system()
    if system == "Windows":
        appdata = os.environ.get("APPDATA")
        localappdata = os.environ.get("LOCALAPPDATA")
        program_files = os.environ.get("ProgramFiles")
        program_files_x86 = os.environ.get("ProgramFiles(x86)")
        if appdata:
            add_existing(candidates, Path(appdata) / "npm" / "node_modules")
        if localappdata:
            add_existing(candidates, Path(localappdata) / "Yarn" / "Data" / "global" / "node_modules")
        if program_files:
            add_existing(candidates, Path(program_files) / "nodejs" / "node_modules")
        if program_files_x86:
            add_existing(candidates, Path(program_files_x86) / "nodejs" / "node_modules")
        users = Path("C:/Users")
        if users.exists():
            for child in iter_readable_dirs(users, inaccessible_dirs):
                if child.name.startswith(".") or child.name in {"All Users", "Default", "Default User", "Public"}:
                    continue
                add_existing(
                    candidates,
                    child / "AppData" / "Roaming" / "npm" / "node_modules",
                    child / "AppData" / "Local" / "Yarn" / "Data" / "global" / "node_modules",
                )
                add_common_workspace_dirs(candidates, child)
    else:
        for users_root in (Path("/Users"), Path("/home")):
            if users_root.exists():
                for child in iter_readable_dirs(users_root, inaccessible_dirs):
                    if child.name.startswith(".") or child.name == "Shared":
                        continue
                    add_common_workspace_dirs(candidates, child)
                    add_existing(
                        candidates,
                        child / ".npm-global",
                        child / ".nvm",
                        child / ".local" / "share" / "pnpm" / "global",
                        child / ".yarn",
                    )

        add_existing(
            candidates,
            Path("/srv"),
            Path("/var/www"),
            Path("/workspace"),
            Path("/workspaces"),
        )

    roots: list[Path] = []
    seen: set[Path] = set()
    for candidate in sorted(candidates):
        if any(candidate == root or is_relative_to_path(candidate, root) for root in roots):
            continue
        if candidate not in seen:
            roots.append(candidate)
            seen.add(candidate)
    return SmartRoots(roots=roots, inaccessible_dirs=tuple(sorted(inaccessible_dirs)))


def thorough_scan_roots() -> SmartRoots:
    candidates: list[Path] = []
    inaccessible_dirs: set[str] = set()
    system = platform.system()
    home = Path.home()
    if system == "Windows":
        for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
            root = Path(f"{letter}:/")
            if root.exists():
                candidates.append(root.resolve())
        appdata = os.environ.get("APPDATA")
        localappdata = os.environ.get("LOCALAPPDATA")
        program_files = os.environ.get("ProgramFiles")
        program_files_x86 = os.environ.get("ProgramFiles(x86)")
        if appdata:
            add_existing(candidates, Path(appdata) / "npm" / "node_modules")
        if localappdata:
            add_existing(candidates, Path(localappdata) / "Yarn" / "Data" / "global" / "node_modules")
        if program_files:
            add_existing(candidates, Path(program_files) / "nodejs" / "node_modules")
        if program_files_x86:
            add_existing(candidates, Path(program_files_x86) / "nodejs" / "node_modules")
    else:
        candidates.append(Path("/"))
        add_existing(candidates,
            home / ".npm-global",
            home / ".nvm",
            home / ".local" / "share" / "pnpm" / "global",
            home / ".yarn",
            Path("/usr/local/lib/node_modules"),
            Path("/usr/lib/node_modules"),
            Path("/usr/lib/nodejs"),
            Path("/opt/homebrew/lib/node_modules"),
            Path("/opt/local/lib/node_modules"),
        )

    roots: list[Path] = []
    seen: set[Path] = set()
    for candidate in sorted(candidates):
        if any(candidate == root or is_relative_to_path(candidate, root) for root in roots):
            continue
        if candidate not in seen:
            roots.append(candidate)
            seen.add(candidate)
    return SmartRoots(roots=roots, inaccessible_dirs=tuple(sorted(inaccessible_dirs)))


def parse_bun_lock(path: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    try:
        if path.suffix == ".lockb":
            return out
        text = path.read_text(errors="replace")
    except OSError:
        return out
    for m in NAME_RE.finditer(text):
        name, ver = m.group(1), m.group(2)
        # bun.lock lines look like:  "name": ["name@ver", "", {...}, "sha..."],
        # filter sha-style noise:
        if ver.startswith("sha") or "/" in ver:
            continue
        out.append((name, ver))
    return out


def parse_manifest(path: Path) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    locked: list[tuple[str, str]] = []
    specs: list[tuple[str, str]] = []
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return locked, specs

    own_name = data.get("name")
    own_version = data.get("version")
    if isinstance(own_name, str) and isinstance(own_version, str):
        locked.append((own_name, own_version))

    dependency_fields = (
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
        "bundleDependencies",
        "bundledDependencies",
        "resolutions",
        "overrides",
    )
    for field in dependency_fields:
        deps = data.get(field) or {}
        if not isinstance(deps, dict):
            continue
        for name, version in deps.items():
            if isinstance(name, str) and isinstance(version, str):
                specs.append((name, version))
    return locked, specs


def exact_manifest_spec_pair(name: str, spec: str) -> tuple[str, str] | None:
    spec = spec.strip()
    if SEMVERISH_RE.match(spec):
        return name, spec
    if not spec.startswith("npm:"):
        return None

    target = spec[4:]
    if "@" not in target:
        return None
    package_name, version = target.rsplit("@", 1)
    if not package_name or not SEMVERISH_RE.match(version):
        return None
    return package_name, version


def parse_npm_lock(path: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return out
    pkgs = data.get("packages") or {}
    for key, meta in pkgs.items():
        if not key or not isinstance(meta, dict):
            continue
        ver = meta.get("version")
        if not ver:
            continue
        # derive name: take substring after last "node_modules/"
        if "node_modules/" in key:
            name = key.rsplit("node_modules/", 1)[1]
        else:
            name = meta.get("name") or key
        out.append((name, ver))
    # legacy v1 lockfile: walk "dependencies"
    if "dependencies" in data and not pkgs:
        def walk(deps: dict):
            for n, d in deps.items():
                if isinstance(d, dict) and "version" in d:
                    out.append((n, d["version"]))
                    if "dependencies" in d:
                        walk(d["dependencies"])
        walk(data["dependencies"])
    return out


def parse_pnpm_lock(path: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return out

    # pnpm package keys vary by version:
    #   /name@1.2.3:
    #   /@scope/name@1.2.3:
    #   name@1.2.3:
    #   '@scope/name@1.2.3(peer@1.0.0)':
    # Only collect keys in the packages/snapshots sections, not dependency
    # declarations that have the same "name: version" shape.
    section = None
    package_key_rx = re.compile(r"^\s{2}['\"]?(.+?)['\"]?:\s*$")

    def key_to_pair(raw_key: str) -> tuple[str, str] | None:
        key = raw_key.strip().strip("'\"")
        if key.startswith("/"):
            key = key[1:]
        if not key or key.startswith((".", "link:", "file:")):
            return None
        key = key.split("(", 1)[0]
        key = key.split("_", 1)[0]
        if "@" not in key:
            return None
        name, version = key.rsplit("@", 1)
        if not name or not version or not version[0].isdigit():
            return None
        return name, version

    for line in text.splitlines():
        if line and not line[:1].isspace():
            top = line.rstrip(":")
            section = top if top in {"packages", "snapshots"} else None
            continue
        if section not in {"packages", "snapshots"}:
            continue
        m = package_key_rx.match(line)
        if not m:
            continue
        pair = key_to_pair(m.group(1))
        if pair:
            out.append(pair)
    return out


def parse_yarn_lock(path: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return out
    # Each block starts: "name@range", "name@range":\n  version "1.2.3"
    blocks = re.split(r"\n(?=\S)", text)
    ver_rx = re.compile(r'^\s+version\s+"([^"]+)"', re.MULTILINE)

    def selector_to_name(selector: str) -> str | None:
        selector = selector.strip().strip('"').strip("'")
        if not selector:
            return None
        if selector.startswith("npm:"):
            selector = selector[4:]
        if selector.startswith("@"):
            parts = selector.split("@")
            if len(parts) >= 3:
                return "@".join(parts[:2])
            return None
        return selector.split("@", 1)[0]

    for blk in blocks:
        v = ver_rx.search(blk)
        if not v:
            continue
        header = blk.splitlines()[0].rstrip(":")
        selectors = [s.strip() for s in header.split(",")]
        for selector in selectors:
            name = selector_to_name(selector)
            if name:
                out.append((name, v.group(1)))
    return out


def collect_package_file(
    path: Path,
    kind: str,
    root: Path,
    installs: list[Install],
    package_files: set[str],
    projects: set[str],
    project_paths: dict[str, Path],
) -> None:
    project = str(path.parent.resolve())
    projects.add(project)
    project_paths[project] = path.parent
    rel = display_path(path, root)
    package_files.add(rel)
    if kind in {"bun.lock", "bun.lockb"}:
        pairs = parse_bun_lock(path)
    elif kind == "package-lock.json":
        pairs = parse_npm_lock(path)
    elif kind == "npm-shrinkwrap.json":
        pairs = parse_npm_lock(path)
    elif kind == "pnpm-lock.yaml":
        pairs = parse_pnpm_lock(path)
    elif kind == "yarn.lock":
        pairs = parse_yarn_lock(path)
    else:
        locked_pairs, spec_pairs = parse_manifest(path)
        for n, v in locked_pairs:
            installs.append(Install(n, v, project, rel, str(path), locked=True))
        for n, v in spec_pairs:
            installs.append(Install(n, v, project, rel, str(path), locked=False))
            exact_pair = exact_manifest_spec_pair(n, v)
            if exact_pair:
                exact_name, exact_version = exact_pair
                installs.append(Install(exact_name, exact_version, project, rel, str(path), locked=True))
        return
    for n, v in pairs:
        installs.append(Install(n, v, project, rel, str(path), locked=True))


def has_project_signal(dirnames: list[str], filenames: list[str]) -> bool:
    normalized_dirs = {name.casefold() for name in dirnames}
    if normalized_dirs.intersection(PROJECT_SIGNAL_DIRS_NORMALIZED):
        return True
    for filename in filenames:
        normalized = filename.casefold()
        if normalized in PROJECT_SIGNAL_FILES_NORMALIZED:
            return True
        if (
            normalized.startswith(("vite.config.", "webpack.config.", "rollup.config."))
            or normalized.startswith(("next.config.", "nuxt.config.", "svelte.config."))
            or normalized.startswith(("astro.config.", "remix.config."))
            or normalized.startswith(("eslint.config.", "postcss.config.", "tailwind.config."))
        ):
            return True
    return False


def discover_installs(
    root: Path,
    scan_node_modules: bool = True,
    use_project_signals: bool = False,
    quiet: bool = False,
    skip_dirs: set[str] | None = None,
) -> ScanDiscovery:
    installs: list[Install] = []
    checked_dirs: set[str] = set()
    inaccessible_dirs: set[str] = set()
    package_files: set[str] = set()
    projects: set[str] = set()
    project_paths: dict[str, Path] = {}
    package_sources: list[tuple[Path, str]] = []
    discovered_project_dirs: set[Path] = set()
    node_module_project_paths: dict[str, Path] = {}

    def record_walk_error(error: OSError) -> None:
        inaccessible_dirs.add(str(Path(error.filename or root)))

    normalized_skip_dirs = skip_dirs or SKIP_DIRS_NORMALIZED
    checked_count = 0

    for dirpath, dirnames, filenames in os.walk(root, onerror=record_walk_error):
        current_dir = Path(dirpath)
        checked_dir = display_path(current_dir, root)
        checked_count += 1
        checked_dirs.add(checked_dir)
        known_package_files = [
            fn for fn in filenames
            if fn in LOCKFILE_NAMES or fn in MANIFEST_NAMES
        ]
        has_confirmed_project = (
            bool(known_package_files)
            or any(d.casefold() == "node_modules" for d in dirnames)
        )
        has_signal = use_project_signals and has_project_signal(dirnames, filenames)
        if not quiet and (
            checked_count == 1
            or has_confirmed_project
            or has_signal
            or checked_count % 1000 == 0
        ):
            print(f"    checking folder: {checked_dir}", flush=True)
        # skip node_modules at non-project-root depth — we still scan top-level
        # node_modules of each project via the lockfile itself (canonical), so
        # exclude all node_modules subtrees from the lockfile walk.
        if has_signal:
            discovered_project_dirs.add(current_dir)
        dirnames[:] = [d for d in dirnames if d.casefold() not in normalized_skip_dirs]
        for fn in known_package_files:
            package_sources.append((current_dir / fn, fn))
    for project_dir in discovered_project_dirs:
        has_node_modules = (project_dir / "node_modules").is_dir()
        for fn in LOCKFILE_NAMES | MANIFEST_NAMES:
            candidate = project_dir / fn
            if candidate.is_file():
                package_sources.append((candidate, fn))
        if has_node_modules:
            project = str(project_dir.resolve())
            node_module_project_paths.setdefault(project, project_dir)
    seen_sources: set[Path] = set()
    for path, kind in package_sources:
        resolved = path.resolve()
        if resolved in seen_sources:
            continue
        seen_sources.add(resolved)
        collect_package_file(path, kind, root, installs, package_files, projects, project_paths)

    # If a package file is found in one folder, inspect its sibling folders too.
    # This catches adjacent projects in a workspace without needing a broad brute-force walk.
    sibling_sources: list[tuple[Path, str]] = []
    seen_parents: set[Path] = set()
    for project_path in list(project_paths.values()):
        parent = project_path.parent
        if parent in seen_parents:
            continue
        seen_parents.add(parent)
        try:
            siblings = list(parent.iterdir())
        except OSError as e:
            inaccessible_dirs.add(str(Path(e.filename or parent)))
            continue
        for sibling in siblings:
            if not sibling.is_dir() or sibling.name.casefold() in normalized_skip_dirs:
                continue
            for fn in LOCKFILE_NAMES | MANIFEST_NAMES:
                candidate = sibling / fn
                if candidate.is_file():
                    sibling_sources.append((candidate, fn))
            if use_project_signals and (sibling / "node_modules").is_dir():
                project = str(sibling.resolve())
                node_module_project_paths.setdefault(project, sibling)
    for path, kind in sibling_sources:
        resolved = path.resolve()
        if resolved in seen_sources:
            continue
        seen_sources.add(resolved)
        if not quiet:
            print(f"    checking adjacent project: {path.parent}", flush=True)
        collect_package_file(path, kind, root, installs, package_files, projects, project_paths)
    project_paths.update(node_module_project_paths)
    if not scan_node_modules:
        return ScanDiscovery(
            installs=installs,
            checked_dirs=tuple(sorted(checked_dirs)),
            inaccessible_dirs=tuple(sorted(inaccessible_dirs)),
            package_files=tuple(sorted(package_files)),
            projects=tuple(sorted(projects)),
        )

    # Also walk installed node_modules/*/package.json per discovered project.
    # This avoids a second full workspace walk while still catching installed
    # packages when lockfiles are stale or absent.
    for project, project_path in sorted(project_paths.items()):
        node_modules = project_path / "node_modules"
        if not node_modules.is_dir():
            continue
        if not quiet:
            print(f"    checking node_modules for project: {project}", flush=True)
        for dirpath, dirnames, filenames in os.walk(node_modules, onerror=record_walk_error):
            checked_dir = display_path(Path(dirpath), root)
            checked_dirs.add(checked_dir)
            dirnames[:] = [
                d for d in dirnames
                if d.casefold() not in SKIP_DIRS_NORMALIZED
                and d.casefold() not in {"node_modules", ".bin"}
            ]
            if "package.json" not in filenames:
                continue
            p = Path(dirpath) / "package.json"
            try:
                data = json.loads(p.read_text())
            except Exception:
                continue
            n = data.get("name")
            v = data.get("version")
            if not n or not v:
                continue
            rel = display_path(p, root)
            package_files.add(rel)
            projects.add(project)
            installs.append(Install(n, v, project, rel, str(p), locked=True))
    return ScanDiscovery(
        installs=installs,
        checked_dirs=tuple(sorted(checked_dirs)),
        inaccessible_dirs=tuple(sorted(inaccessible_dirs)),
        package_files=tuple(sorted(package_files)),
        projects=tuple(sorted(projects)),
    )


def fetch_publish_date(
    name: str,
    version: str,
    cache: dict[str, dict | None],
    errors: dict[str, str],
    cache_lock: Lock,
) -> PublishLookup:
    with cache_lock:
        have_meta = name in cache

    if not have_meta:
        url = f"{REGISTRY}/{urllib.request.quote(name, safe='@/')}"
        try:
            parsed = json.loads(_http_get(url, timeout=15))
            if not isinstance(parsed, dict):
                raise ValueError(f"unexpected registry response type: {type(parsed).__name__}")
            error = None
        except (RuntimeError, json.JSONDecodeError, TimeoutError, OSError, ValueError) as e:
            parsed = None
            error = str(e)
        with cache_lock:
            if name not in cache or (cache[name] is None and parsed is not None):
                cache[name] = parsed
                if error and name not in errors:
                    errors[name] = error
                elif parsed is not None:
                    errors.pop(name, None)

    with cache_lock:
        meta = cache.get(name)
        error = errors.get(name)

    if not meta:
        return PublishLookup(error=error or "package metadata unavailable")
    if not isinstance(meta, dict):
        return PublishLookup(error=f"unexpected metadata for {name}: {type(meta).__name__}")
    t = (meta.get("time") or {}).get(version)
    if not t:
        return PublishLookup(error=f"publish date missing for {name}@{version}")
    try:
        return PublishLookup(
            published_at=datetime.fromisoformat(t.replace("Z", "+00:00"))
        )
    except ValueError:
        return PublishLookup(error=f"invalid publish date for {name}@{version}: {t}")


def parse_cutoff(value: str) -> datetime:
    parsed_date = date.fromisoformat(value)
    return datetime.combine(parsed_date, time.min, timezone.utc)


def format_age(published_at: datetime, now: datetime) -> str:
    age = now - published_at
    total_hours = max(0, int(age.total_seconds() // 3600))
    days = total_hours // 24
    hours = total_hours % 24
    return f"{total_hours}h ({days}d {hours}h)"


def project_title(project: str, scan_roots: list[Path]) -> str:
    project_path = Path(project)
    if project_path.is_absolute():
        return str(project_path)
    for root in scan_roots:
        candidate = root / project
        if candidate.exists():
            return str(candidate)
    return project


def path_has_recent_os_timestamp(
    path: Path,
    cutoff: datetime,
    *,
    include_modified: bool = True,
    include_created: bool = True,
) -> bool:
    try:
        stat_result = path.stat()
    except OSError:
        return True

    timestamps = []
    if include_modified:
        timestamps.append(stat_result.st_mtime)
    if include_created:
        birthtime = getattr(stat_result, "st_birthtime", None)
        if birthtime is not None:
            timestamps.append(birthtime)
        elif platform.system() == "Windows":
            # On Windows, st_ctime is creation time. On Unix it is metadata-change
            # time, so do not use it as a creation timestamp there.
            timestamps.append(stat_result.st_ctime)

    return any(
        datetime.fromtimestamp(timestamp, timezone.utc) >= cutoff
        for timestamp in timestamps
    )


def install_has_recent_local_evidence(inst: Install, cutoff: datetime) -> bool:
    if path_has_recent_os_timestamp(Path(inst.source_path), cutoff):
        return True
    return path_has_recent_os_timestamp(
        Path(inst.project),
        cutoff,
        include_modified=False,
        include_created=True,
    )


def merge_discoveries(discoveries: list[ScanDiscovery]) -> ScanDiscovery:
    installs: list[Install] = []
    checked_dirs: set[str] = set()
    inaccessible_dirs: set[str] = set()
    package_files: set[str] = set()
    projects: set[str] = set()
    for discovery in discoveries:
        installs.extend(discovery.installs)
        checked_dirs.update(discovery.checked_dirs)
        inaccessible_dirs.update(discovery.inaccessible_dirs)
        package_files.update(discovery.package_files)
        projects.update(discovery.projects)
    return ScanDiscovery(
        installs=installs,
        checked_dirs=tuple(sorted(checked_dirs)),
        inaccessible_dirs=tuple(sorted(inaccessible_dirs)),
        package_files=tuple(sorted(package_files)),
        projects=tuple(sorted(projects)),
    )


def summary_filename_flags(argv: list[str]) -> str:
    if not argv:
        return "no-flags"
    normalized = "-".join(argv)
    normalized = re.sub(r"[^A-Za-z0-9._=-]+", "-", normalized).strip("-")
    return normalized[:120] or "no-flags"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".",
                    help="directory to scan (default: current working directory)")
    ap.add_argument("--all", action="store_true",
                    help="thorough whole-machine scan from filesystem roots")
    ap.add_argument("--smart", action="store_true",
                    help="smart whole-machine scan of likely npm project roots")
    ap.add_argument("--iocs", default=DEFAULT_IOC_URL,
                    help="URL of advisory page or path to local TSV/Markdown "
                         "(default: StepSecurity Mini Shai-Hulud blog)")
    ap.add_argument("--days", type=int, default=3,
                    help="flag packages newer than N days (default 3)")
    ap.add_argument("--since",
                    help="flag packages published on/after YYYY-MM-DD UTC "
                         "(overrides --days)")
    ap.add_argument("--workers", type=int, default=24)
    ap.add_argument("--skip-freshness", action="store_true",
                    help="skip npm registry publish-date lookups")
    ap.add_argument("--no-network", action="store_true",
                    help="offline mode; requires local --iocs and skips freshness")
    ap.add_argument("--warn-unknown", action="store_true",
                    help="print unresolved publish dates but do not fail on them")
    ap.add_argument("--quiet", action="store_true",
                    help="less verbose output; keep summary and findings")
    ap.add_argument("--skip-node-modules", action="store_true",
                    help="skip node_modules/**/package.json checks")
    args = ap.parse_args()

    if args.all and args.smart:
        print("Use either --all or --smart, not both.", file=sys.stderr)
        return 2
    root_arg_used = any(arg == "--root" or arg.startswith("--root=") for arg in sys.argv[1:])
    if (args.all or args.smart) and root_arg_used:
        print("--root is ignored with --all/--smart. Use only one scan scope.", file=sys.stderr)
        return 2
    root = Path(args.root).resolve()
    scan_mode = "all" if args.all else "smart" if args.smart else "root"
    if args.all:
        selected_roots = thorough_scan_roots()
        scan_skip_dirs = THOROUGH_SKIP_DIRS_NORMALIZED
    elif args.smart:
        selected_roots = smart_scan_roots()
        scan_skip_dirs = SKIP_DIRS_NORMALIZED
    else:
        selected_roots = SmartRoots(roots=[root], inaccessible_dirs=())
        scan_skip_dirs = SKIP_DIRS_NORMALIZED
    scan_roots = selected_roots.roots
    if scan_mode in {"all", "smart"} and not scan_roots:
        print(f"--{scan_mode} found no roots to scan.", file=sys.stderr)
        return 2
    skip_freshness = args.skip_freshness or args.no_network
    if args.days < 0:
        print("--days must be >= 0", file=sys.stderr)
        return 2
    if args.no_network and args.iocs.startswith(("http://", "https://")):
        print("--no-network requires --iocs to be a local file.", file=sys.stderr)
        return 2
    if args.since:
        try:
            freshness_cutoff = parse_cutoff(args.since)
        except ValueError:
            print(f"Invalid --since date: {args.since}. Use YYYY-MM-DD.", file=sys.stderr)
            return 2
        freshness_label = f"on/after {args.since} UTC"
    else:
        freshness_cutoff = datetime.now(timezone.utc) - timedelta(days=args.days)
        freshness_label = f"in the last {args.days} days"

    iocs = load_iocs(args.iocs)
    root_label = (
        "thorough --all scan" if args.all
        else "smart --smart scan" if args.smart
        else str(root)
    )
    print(f"[*] Root:    {root_label}")
    if args.all or args.smart:
        print(f"[*] {'Thorough' if args.all else 'Smart'} scan roots: {len(scan_roots)}")
        if not args.quiet:
            for scan_root in scan_roots:
                print(f"    {scan_root}")
    print(f"[*] IOC src: {args.iocs}")
    print(f"[*] IOC list: {len(iocs)} npm packages")
    print(f"[*] Freshness cutoff: {freshness_label}")
    print("[*] Discovering lockfiles and package records...", flush=True)
    discoveries: list[ScanDiscovery] = []
    for index, scan_root in enumerate(scan_roots, start=1):
        if args.quiet and (args.all or args.smart):
            print(f"[*] Scanning root {index}/{len(scan_roots)}", flush=True)
        else:
            print(f"[*] Scanning root: {scan_root}", flush=True)
        discoveries.append(
            discover_installs(
                scan_root,
                scan_node_modules=not args.skip_node_modules,
                use_project_signals=args.all or args.smart,
                quiet=args.quiet,
                skip_dirs=scan_skip_dirs,
            )
        )
    discovery = merge_discoveries(discoveries)
    if selected_roots.inaccessible_dirs:
        discovery = merge_discoveries([
            discovery,
            ScanDiscovery(
                installs=[],
                checked_dirs=(),
                inaccessible_dirs=selected_roots.inaccessible_dirs,
                package_files=(),
                projects=(),
            ),
        ])
    installs = discovery.installs
    locked_installs = [inst for inst in installs if inst.locked]
    print(f"[*] Dirs checked: {len(discovery.checked_dirs)}")
    print(f"[*] Inaccessible dirs: {len(discovery.inaccessible_dirs)}")
    print(f"[*] Projects found: {len(discovery.projects)}")
    print(f"[*] Package files checked: {len(discovery.package_files)}")
    print(f"[*] Scanned {len(installs)} install records")
    print(f"[*] Locked install records: {len(locked_installs)}")
    unique = {(i.name, i.version) for i in locked_installs}
    registry_unique = {
        (name, version)
        for name, version in unique
        if SEMVERISH_RE.match(version)
    }
    non_registry_unique = unique - registry_unique
    print(f"[*] Unique (name, version) pairs: {len(unique)}")
    print(f"[*] Registry freshness candidates: {len(registry_unique)}")
    print(f"[*] Non-registry/specifier pairs: {len(non_registry_unique)}")

    if not args.quiet:
        print()
        print("=" * 72)
        print("FOLDERS CHECKED")
        print("=" * 72)
        if not discovery.checked_dirs:
            print("None.")
        else:
            for checked_dir in discovery.checked_dirs:
                print(f"  {checked_dir}")

    print()
    print("=" * 72)
    print("PROJECTS FOUND")
    print("=" * 72)
    if not discovery.projects:
        print("None.")
    else:
        for project in discovery.projects:
            print(f"  {project}")

    if not args.quiet:
        print()
        print("=" * 72)
        print("PACKAGE FILES CHECKED")
        print("=" * 72)
        if not discovery.package_files:
            print("None.")
        else:
            for package_file in discovery.package_files:
                print(f"  {package_file}")

    # ---- IOC check ----
    ioc_hits: list[Install] = []
    for inst in locked_installs:
        if inst.name in iocs and inst.version in iocs[inst.name]:
            ioc_hits.append(inst)
    grouped_ioc_hits = group_installs(ioc_hits)
    ioc_hits_by_project = group_ioc_hits_by_project(ioc_hits)

    print()
    print("=" * 72)
    print("IOC MATCHES (compromised packages)")
    print("=" * 72)
    if not grouped_ioc_hits:
        print("None.")
    else:
        for project, findings in ioc_hits_by_project.items():
            print(project_title(project, scan_roots))
            for finding in findings:
                print(f"  [HIT] {finding.name}@{finding.version}")
                for source in finding.sources:
                    print(f"        source:  {source}")
        print()
        print("REMEDIATION")
        print("  Assume secrets accessible to the install environment are compromised.")
        print("  Rotate npm tokens, GitHub tokens, CI secrets, and cloud credentials.")
        print("  Inspect workflow files, package scripts, and recent release automation.")

    # ---- Freshness check ----
    fresh_hits: dict[tuple[str, str], list[Install]] = {}
    grouped_fresh_hits: list[GroupedInstall] = []
    unknown_publish_dates: dict[tuple[str, str], str] = {}
    unknown_recent_installs_by_nv: dict[tuple[str, str], list[Install]] = {}
    grouped_unknowns: list[GroupedInstall] = []
    if not skip_freshness:
        print()
        print("=" * 72)
        print(f"FRESHNESS CHECK (npm publish date >= {freshness_cutoff.isoformat()})")
        print("=" * 72)
        cache: dict[str, dict | None] = {}
        errors: dict[str, str] = {}
        cache_lock = Lock()
        results: dict[tuple[str, str], PublishLookup] = {}

        def task(nv):
            return nv, fetch_publish_date(nv[0], nv[1], cache, errors, cache_lock)

        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = {ex.submit(task, nv): nv for nv in registry_unique}
            done = 0
            for f in as_completed(futs):
                nv = futs[f]
                try:
                    nv, lookup = f.result()
                except Exception as e:
                    lookup = PublishLookup(error=f"registry worker failed for {nv[0]}@{nv[1]}: {e}")
                results[nv] = lookup
                done += 1
                if done % 100 == 0:
                    print(f"    ...{done}/{len(registry_unique)} resolved", file=sys.stderr)

        installs_by_nv: dict[tuple[str, str], list[Install]] = {}
        for inst in locked_installs:
            installs_by_nv.setdefault((inst.name, inst.version), []).append(inst)

        for nv, lookup in results.items():
            if lookup.error:
                recent_unknown_installs = [
                    inst
                    for inst in installs_by_nv[nv]
                    if install_has_recent_local_evidence(inst, freshness_cutoff)
                ]
                if recent_unknown_installs:
                    unknown_publish_dates[nv] = lookup.error
                    unknown_recent_installs_by_nv[nv] = recent_unknown_installs
                continue
            dt = lookup.published_at
            if dt and dt >= freshness_cutoff:
                fresh_hits[nv] = installs_by_nv[nv]

        if fresh_hits:
            grouped_fresh_hits = group_installs(
                [inst for insts in fresh_hits.values() for inst in insts]
            )
            if not args.quiet:
                print(f"{len(fresh_hits)} package(version) pairs published "
                      f"{freshness_label}:\n")
                for h in grouped_fresh_hits:
                    dt = results[(h.name, h.version)].published_at
                    print(f"  [NEW] {h.name}@{h.version}  published={dt.isoformat()}")
                    for project in h.projects:
                        print(f"        locked in project: {project}")
                    for lockfile in h.lockfiles:
                        print(f"        package file:      {lockfile}")
        elif not args.quiet:
            print(f"No packages published {freshness_label}.")

        if unknown_publish_dates:
            unknown_installs = [
                inst
                for insts in unknown_recent_installs_by_nv.values()
                for inst in insts
            ]
            grouped_unknowns = group_installs(unknown_installs)
    summary_created_at = datetime.now().astimezone()
    summary_created_label = summary_created_at.strftime("%Y-%m-%d %H:%M")
    summary_filename_timestamp = summary_created_at.strftime("%Y-%m_%d-%H-%M")
    summary_flags = summary_filename_flags(sys.argv[1:])
    summary_path = Path.cwd() / (
        f"{summary_filename_timestamp}_npm-security-scan-summary_{summary_flags}.txt"
    )
    summary_lines: list[str] = []

    def emit_summary(line: str = "") -> None:
        print(line)
        summary_lines.append(line)

    if discovery.inaccessible_dirs:
        emit_summary()
        emit_summary("=" * 72)
        emit_summary("INACCESSIBLE DIRECTORIES")
        emit_summary("=" * 72)
        for path in discovery.inaccessible_dirs:
            emit_summary(f"  {path}")
    if grouped_fresh_hits:
        now = datetime.now(timezone.utc)
        emit_summary()
        emit_summary("=" * 72)
        emit_summary("FRESH PACKAGES")
        emit_summary("=" * 72)
        fresh_by_project = group_findings_by_project(
            grouped_fresh_hits,
            lambda h: format_age(results[(h.name, h.version)].published_at, now),
        )
        for project, findings in fresh_by_project.items():
            emit_summary(project_title(project, scan_roots))
            for finding in findings:
                emit_summary(f"  {finding.name}, {finding.version}, {finding.extra}")
    if grouped_unknowns:
        emit_summary()
        emit_summary("=" * 72)
        emit_summary("UNKNOWN PUBLISH DATES")
        emit_summary("=" * 72)
        unknown_by_project = group_findings_by_project(
            grouped_unknowns,
            lambda h: "",
        )
        for project, findings in unknown_by_project.items():
            emit_summary(project_title(project, scan_roots))
            for finding in findings:
                emit_summary(f"  {finding.name}, {finding.version}")
    emit_summary()
    emit_summary("=" * 72)
    emit_summary("PROJECT FOLDERS CHECKED")
    emit_summary("=" * 72)
    if not discovery.projects:
        emit_summary("None.")
    else:
        for project in discovery.projects:
            emit_summary(project_title(project, scan_roots))
    emit_summary()
    emit_summary("=" * 72)
    emit_summary("COMPROMISED PACKAGES CHECKED AGAINST")
    emit_summary("=" * 72)
    if not iocs:
        emit_summary("None.")
    else:
        for name in sorted(iocs):
            versions = ", ".join(sorted(iocs[name]))
            emit_summary(f"  {name}, {versions}")
    emit_summary()
    emit_summary("=" * 72)
    emit_summary("SUMMARY")
    emit_summary("=" * 72)
    emit_summary(f"  Created:            {summary_created_label}")
    emit_summary(f"  Root:               {root_label}")
    emit_summary(f"  IOC source:         {args.iocs}")
    emit_summary(f"  Projects checked:   {len(discovery.projects)}")
    emit_summary("  Security status:    "
                 f"{'COMPROMISED PACKAGE MATCHES FOUND - ACTION REQUIRED' if grouped_ioc_hits else 'No IOC matches found'}")
    emit_summary(f"  Compromised projects: {len(ioc_hits_by_project)}")
    emit_summary(f"  IOC hits:           {len(ioc_hits)}")
    emit_summary(f"  Fresh ({freshness_label}) pkgs: "
                 f"{len(fresh_hits) if not skip_freshness else 'skipped'}")
    emit_summary(f"  Unknown publish dates: "
                 f"{len(unknown_publish_dates) if not skip_freshness else 'skipped'}")
    emit_summary(f"  Inaccessible dirs:     {len(discovery.inaccessible_dirs)}")
    if grouped_ioc_hits:
        emit_summary()
        emit_summary("=" * 72)
        emit_summary("SECURITY ALERT")
        emit_summary("=" * 72)
        emit_summary("Contact CERT or your security team.")
        emit_summary("If you are working independantly, search online about how to take mandatory steps.")
        emit_summary("Please also read: https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem#am-i-affected")
        emit_summary()
        emit_summary("IOC MATCHES")
        for project, findings in ioc_hits_by_project.items():
            emit_summary(project_title(project, scan_roots))
            for finding in findings:
                emit_summary(f"  [HIT] {finding.name}@{finding.version}")
                for source in finding.sources:
                    emit_summary(f"        source:  {source}")

    def report_section(lines: list[str], title: str) -> list[str]:
        for index in range(1, len(lines) - 1):
            if lines[index] == title and lines[index - 1] == "=" * 72 and lines[index + 1] == "=" * 72:
                start = index - 1
                if start > 0 and lines[start - 1] == "":
                    start -= 1
                end = len(lines)
                for next_index in range(index + 2, len(lines) - 1):
                    if (
                        lines[next_index] == "=" * 72
                        and next_index + 2 < len(lines)
                        and lines[next_index + 2] == "=" * 72
                    ):
                        end = next_index - 1 if lines[next_index - 1] == "" else next_index
                        break
                section = lines[start:end]
                while section and section[0] == "":
                    section = section[1:]
                while section and section[-1] == "":
                    section = section[:-1]
                return section
        return []

    report_order = [
        "SUMMARY",
        "SECURITY ALERT",
        "INACCESSIBLE DIRECTORIES",
        "FRESH PACKAGES",
        "UNKNOWN PUBLISH DATES",
        "COMPROMISED PACKAGES CHECKED AGAINST",
        "PROJECT FOLDERS CHECKED",
    ]
    report_lines: list[str] = []
    for title in report_order:
        section = report_section(summary_lines, title)
        if section:
            if report_lines:
                report_lines.append("")
            report_lines.extend(section)

    summary_path.write_text("\n".join(report_lines) + "\n", encoding="utf-8")
    print()
    print(f"[*] Summary file: {summary_path}")

    has_failing_unknowns = bool(unknown_publish_dates and not args.warn_unknown)
    return 0 if not grouped_ioc_hits and not fresh_hits and not has_failing_unknowns else 1


if __name__ == "__main__":
    sys.exit(main())
