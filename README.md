# npm Security Scanner

Emergency-oriented scanner for npm supply-chain incidents.

It scans npm lockfiles and installed package metadata, checks exact known-compromised package versions from an IOC source, and optionally flags packages published recently.

The script is intended to run on macOS, Linux, and Windows with Python 3.

The final output includes project folders checked, the `COMPROMISED PACKAGES CHECKED AGAINST` IOC list used for matching, and a final `SUMMARY` block. Each run also writes a timestamped summary file in the current working directory named like `YYYY-MM_DD-HH-MM_npm-security-scan-summary_flags.txt`.

## Disclaimer - Agentic coding

This code was written quickly using agentic models for incident-response triage and has not had proper human code review.

## Usage

Run from the folder you want to scan:

```bash
python3 npm-supply-chain-scan.py
```

Scan a specific folder:

```bash
python3 npm-supply-chain-scan.py --root /path/to/repos
```

Thorough-scan the machine:

```bash
python3 npm-supply-chain-scan.py --all
```

`--all` walks from filesystem roots and prunes obvious OS, cache, build, temp, package-store, and dependency folders. This is the coverage-first mode and can be slow. External drives under skipped OS mount folders such as `/Volumes` are not scanned unless you pass them directly with `--root`.

Smart-scan likely npm project locations across the machine:

```bash
python3 npm-supply-chain-scan.py --smart
```

`--smart` uses platform-aware roots. On macOS/Linux it scans common user workspaces and global npm module paths. On Windows it scans common user workspaces plus npm/Yarn/global Node locations. Both `--all` and `--smart` use known package/workspace files, `node_modules` folders, git roots, and common JS config files as signals to discover likely project folders, then parse only known package files and project-scoped `node_modules` package metadata.

Directories that exist but cannot be read are listed in the final summary under `INACCESSIBLE DIRECTORIES`.

Use a local IOC file:

```bash
python3 npm-supply-chain-scan.py --iocs ./data.md
```

Run offline with a local IOC file:

```bash
python3 npm-supply-chain-scan.py --iocs ./data.md --no-network
```

Skip npm publish-date checks:

```bash
python3 npm-supply-chain-scan.py --skip-freshness
```

Skip installed `node_modules` checks:

```bash
python3 npm-supply-chain-scan.py --skip-node-modules
```

Use less verbose output while keeping the same results:

```bash
python3 npm-supply-chain-scan.py --quiet
python3 npm-supply-chain-scan.py --all --quiet
python3 npm-supply-chain-scan.py --smart --quiet
```

Scope flags are exclusive: use one of `--root`, `--all`, or `--smart`. Other flags such as `--quiet`, `--days`, `--since`, `--skip-freshness`, `--skip-node-modules`, `--warn-unknown`, and `--workers` can be combined with either `--all` or `--smart` where their behavior applies.

Check packages published since a specific UTC date:

```bash
python3 npm-supply-chain-scan.py --since 2026-05-09
```

## What It Checks

- `bun.lock`
- `bun.lockb` is detected, but not parsed because it is binary
- `npm-shrinkwrap.json`
- `package-lock.json`
- `pnpm-lock.yaml`
- `yarn.lock`
- `package.json`
- `bower.json`
- `component.json`
- `jsr.json`
- `<project>/node_modules/**/package.json` unless `--skip-node-modules` is used

Manifest dependency ranges are recorded as package-file evidence, but exact IOC and freshness checks only use locked or installed package versions.

Freshness checks only query npm for semver-like versions. Specifiers such as `workspace:*`, `file:`, `link:`, and git URLs are counted separately and skipped for npm publish-date lookup.

If npm publish date lookup is unknown, the scanner checks local filesystem timestamps before reporting it. Unknown packages are only reported for install records whose package evidence file was created or modified inside the configured freshness window, or whose project folder was created inside that window. Creation time is used where Python exposes it on the current OS/filesystem; file modification time is always used.

## IOC Sources

Default source:

- StepSecurity Mini Shai-Hulud advisory page

Supported custom sources:

- StepSecurity-style advisory HTML URL
- local TSV file
- local Markdown table

## Pentest Harness (`scanner-pentest.py`)

Companion script for testing the scanner end-to-end. Plants realistic-looking compromised-npm projects at randomized, evasive-but-plausible paths (Desktop, Downloads, `~/Library/Application Support`, `~/.config`, `~/.local/share`, `~/.cursor/projects`, `~/.vscode/projects`, cloud-storage mirrors, media dirs, deep nested monorepo layouts under `products/`, `modules/`, `vendor/`, `/Users/Shared`, `/tmp`, etc.), runs the scanner against the machine, parses its output, and prints a coverage report.

Run end-to-end:

```bash
python3 scanner-pentest.py run                          # default: 30 fixtures, --all, auto-cleanup
python3 scanner-pentest.py run --count 50 --modes smart all
python3 scanner-pentest.py run --seed 1337 --keep       # reproducible, leave fixtures on disk
```

The report breaks down per-mode timing, discovery by placement bucket, IOC pair coverage (matched / expected), per-fixture detail (`OK`/`PARTIAL`/`FOUND/0HIT`/`MISS`), fully missed fixtures, partial detections, and any IOC hits NOT from the harness (these flag real on-disk compromises). A copy is always written to `~/scanner-pentest-report-<timestamp>.txt`.

Other subcommands: `setup` (plant only), `list` (show planted), `verify` (scan currently-planted fixtures), `cleanup` (ledger-driven removal with safety checks).

### Install safety

Every fixture references real compromised package names + versions. Multiple layers prevent any accidental `npm/pnpm/yarn/bun install` from reaching the real registry:

- `package.json` `preinstall` script exits non-zero before any dep is fetched
- `engines.node` set to an impossible range + `engine-strict=true` in `.npmrc`
- `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `bunfig.toml` all pin the registry to `http://127.0.0.1:1/` (closed loopback)
- `.github/workflows/ci.yml` is a manual-dispatch no-op (no `npm ci` step)
- A visible `INSTALL_BLOCKED.md` sits at every fixture root

### Cleanup safety

Each fixture writes a `.pentest-fixture` marker with a unique id, recorded in `~/.npm-pentest-ledger.json`. Cleanup only removes paths whose marker file's id matches the ledger entry, and refuses anything outside `~`, `/tmp`, `/private/tmp`, `/var/tmp`, `/Users/Shared`.

## Exit Codes

- `0`: no IOC hits, no fresh packages, and no failing unknown publish dates
- `1`: IOC hit, fresh package, or unknown publish date in strict mode
- `2`: invalid arguments, such as `--no-network` with a URL IOC source

Use `--warn-unknown` to exit 0 even when publish dates could not be resolved.

## Important Notes

This is an incident-response scanner, not a complete vulnerability scanner.

No IOC hits means only:

> No known compromised package versions from the configured IOC source were found in the parsed package files.

If an IOC hit is found, assume secrets accessible to the install environment are compromised. Rotate npm tokens, GitHub tokens, CI secrets, cloud credentials, and inspect release automation.
