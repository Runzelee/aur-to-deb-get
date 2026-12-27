# aur-to-deb-get

**Automated cross-distribution software metadata sync engine** that extracts vendor-provided native `.deb` packages tracked by the Arch User Repository (AUR) and exports declarative TOML/JSON catalogs and `deb-get` external repositories for Ubuntu and Debian users.

## Baseline Full-AUR Survey (2026-12-26)

Before formal project kickoff, a zero-omission scan of all **123,661** AUR package bases (`131,669` packages) was executed against Ubuntu 24.04 LTS `amd64`:

| Metric | Measured Result |
|---|---:|
| Total AUR package bases / active (maintained, not out-of-date) | 123,661 / 104,700 |
| Active package bases referencing `x86_64/any` HTTP(S) `.deb` | **3,562** (3,863 entries / 3,756 unique URLs) |
| Valid HTTPS `.deb` headers parsed via `dpkg-deb -f` | **3,262** (93.28% HTTPS reachability; **97.00%** on GitHub Releases) |
| Potential new unique `amd64`/`all` packages (excluding `deb-get` 992 & Ubuntu 24.04 90,409) | **2,532** valid non-empty package names |
| Passed offline Ubuntu 24.04 `apt-get -s install` simulation | **2,226 / 2,532 (87.91%)** |
| Golden tier (GitHub Releases + strong checksum + APT simulation passed) | **1,443** unique package names |
| Median / mean commits in last 12 months (APT-passing new packages) | **3.0 / yr** / 10.48 / yr |

## Core Principles

1. **No repackaging**: Version 1 strictly targets vendor-native `.deb` binaries and GitHub Releases `.deb` assets.
2. **No binary hosting**: Only metadata and upstream HTTPS links are synced; clients download directly from upstream and verify strong hashes.
3. **Never execute `PKGBUILD`**: Only `.SRCINFO` files and `.deb` control metadata are statically parsed.
4. **Deterministic pipeline**: Routine sync, extraction, verification, and generation require no LLM involvement.
5. **Native APT/dpkg compatibility**: Never alter native APT behavior or override official `deb-get` (`01-main`) definitions.
6. **Client-agnostic intermediate format**: Core catalog state lives in SQLite and declarative TOML; client formats (`deb-get`, JSON API, etc.) are pure exporters.

## Quick Start

### Install for Development

```bash
python3 -m pip install -e ".[dev]"
pytest
```

### CLI Examples

```bash
# Inspect SQLite scan database and policy tier summary
aur-to-deb-get stats --db /path/to/aur_fullscan.sqlite --policies ./policies

# Export golden-tier candidates (GitHub Releases + strong checksum + APT passed) to TOML
aur-to-deb-get export-toml \
  --db /path/to/aur_fullscan.sqlite \
  --policies ./policies \
  --out ./out/catalog \
  --tier golden \
  --limit 50

# Generate a deb-get external repository (with strict post_download strong-hash checks)
aur-to-deb-get generate-repo \
  --catalog ./out/catalog \
  --out ./out/repository \
  --repo-url "https://raw.githubusercontent.com/<org>/aur-to-deb-get/main/repository" \
  --debget-manifest /path/to/deb-get/01-main/manifest

# Run pre-publish safety, manifest ordering, and override-guard validation
aur-to-deb-get validate-repo \
  --repo ./out/repository \
  --debget-manifest /path/to/deb-get/01-main/manifest

# Run L1 (full digest + static audit) -> L3 (offline APT) -> L4 (clean install & purge)
aur-to-deb-get verify-package \
  --toml ./out/catalog/example.toml \
  --ubuntu-lists /path/to/ubuntu_lists \
  --noble-list /path/to/noble.list \
  --backend container \
  --update-toml

# Optional: download Ubuntu 24.04 minimal cloud image and run L5 upgrade inside KVM VM
aur-to-deb-get fetch-cloud-image --out-dir ./data/images
aur-to-deb-get verify-package \
  --toml ./out/catalog/example.toml \
  --ubuntu-lists /path/to/ubuntu_lists \
  --noble-list /path/to/noble.list \
  --backend kvm \
  --cloud-image ./data/images/ubuntu-24.04-minimal-cloudimg-amd64.img \
  --prior-deb /path/to/example_old.deb \
  --update-toml
```

## Documentation

- [Architecture and Security Model](docs/ARCHITECTURE.md)
- [Development Roadmap](docs/ROADMAP.md)
- [License and Third-Party Scope](LICENSE)
