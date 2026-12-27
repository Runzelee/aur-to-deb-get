# aur-to-deb-get

**Automated cross-distribution software metadata sync engine** that extracts vendor-provided native `.deb` packages tracked by the Arch User Repository (AUR), verifies them in offline Ubuntu 24.04 containers, and continuously publishes a `deb-get` external repository and declarative JSON/TOML catalog via GitHub Actions.

## Using the External `deb-get` Repository (Ubuntu 24.04 LTS `amd64`)

Add the external repository with priority `50` (lower priority than `99-local.d`, never overriding official `01-main` packages):

```bash
echo 'https://raw.githubusercontent.com/Runzelee/aur-to-deb-get/main/repository' \
  | sudo tee /etc/deb-get/50-aur-to-deb-get.repo

deb-get update
deb-get list
deb-get install <package-name>
deb-get upgrade
```

> **Notice**: Only packages that pass automated L1 strong-checksum verification, L3 Ubuntu 24.04 APT resolution, and L4/L5 isolated clean-install/upgrade/purge verification are published to `repository/`. Every generated package file enforces a `post_download()` strong cryptographic digest check before `apt` installation.

## Automated Daily Pipeline (GitHub Actions)

The repository runs `.github/workflows/auto-sync.yml` daily (and via `workflow_dispatch`):

1. **Upstream Sync**: Fetches GPG-verified Ubuntu 24.04 (`noble`/`noble-updates`/`noble-security`) indices, latest official `deb-get` `01-main/manifest`, and latest AUR metadata + `.SRCINFO` files via the official read-only Git mirror.
2. **Drift-Guarded Auto-Upgrade**: Checks all admitted packages in `catalog/`. If an upstream release changes without `pkgbase`, domain, GitHub repo, package name, or architecture drift, it automatically verifies L1 + L3 + L5/L4 in offline Docker containers and publishes the new version. Any drift or failure leaves the last verified version untouched and records the anomaly in `reports/quarantine.json`.
3. **Guarded Auto-Onboarding**: Gradually onboards new high-popularity GitHub Releases packages with strong checksums, clean lowercase Debian package names, zero `deb-get`/Ubuntu overlap, no unreviewed systemd services, and passing L1 + L3 + L4 verification.
4. **Pre-Publish Audit**: Regenerates `repository/manifest`, `repository/packages/*`, and `repository/index.json`, then runs `aur-to-deb-get validate-repo` (`LC_ALL=C` manifest order, zero `01-main` override, strict single-quoted template grammar, `bash -n`) before committing to `main`.

## Baseline Full-AUR Survey (2026-12-26)

| Metric | Measured Result |
|---|---:|
| Total AUR package bases / active (maintained, not out-of-date) | 123,661 / 104,700 |
| Active package bases referencing `x86_64/any` HTTP(S) `.deb` | **3,562** (3,863 entries / 3,756 unique URLs) |
| Valid HTTPS `.deb` headers parsed via `dpkg-deb -f` | **3,262** (93.28% HTTPS reachability; **97.00%** on GitHub Releases) |
| Potential new unique `amd64`/`all` packages (excluding `deb-get` 992 & Ubuntu 24.04 90,409) | **2,532** valid non-empty package names |
| Passed offline Ubuntu 24.04 `apt-get -s install` simulation | **2,226 / 2,532 (87.91%)** |
| Golden tier (GitHub Releases + strong checksum + APT simulation passed) | **1,443** unique package names |

## Local Development

```bash
python3 -m pip install -e ".[dev]"
pytest -v
```

### Key CLI Subcommands

- `aur-to-deb-get auto-sync`: Full unattended sync, upgrade, onboarding, repo rebuild, and audit.
- `aur-to-deb-get verify-package`: Run L1 -> L3 -> L4/L5 verification (`--backend container|kvm`).
- `aur-to-deb-get validate-repo`: Audit generated `repository/` integrity and Bash safety.
- `aur-to-deb-get stats` / `export-toml` / `generate-repo` / `export-json`: Offline SQLite/TOML workflows.

## Documentation

- [Architecture and Security Model](docs/ARCHITECTURE.md)
- [Development Roadmap](docs/ROADMAP.md)
- [License and Third-Party Scope](LICENSE)
