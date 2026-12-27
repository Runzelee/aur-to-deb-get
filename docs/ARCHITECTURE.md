# Architecture and Security Model

## 1. Six-Stage Conversion Pipeline

```text
AUR Metadata & Git Mirror
        |
        v
  [1] sync       Full/incremental sync of packages-meta-ext-v1 and .SRCINFO into SQLite
        |
        v
  [2] extract    Pure static .SRCINFO parsing (never execute PKGBUILD) for .deb sources & hashes
        |
        v
  [3] inspect    HTTP Range header probing, ar/dpkg-deb control parsing, normalization & deduplication
        |
        v
  [4] verify     Tiered verification (L0-L6) + declarative policy guardrails
        |
        v
  [5] generate   Export declarative TOML catalog into deb-get external repos, JSON APIs, etc.
        |
        v
  [6] publish    Pre-publish audit (manifest sorting/integrity, 01-main override guard, shell safety)
```

## 2. Client-Agnostic Declarative TOML Schema

Core package records are persisted as deterministic TOML files (`catalog/<package>.toml`) independent of `deb-get`'s Bash format:

```toml
schema_version = 1

[package]
name = "linuxqq"
raw_name = "linuxqq"
architecture = "amd64"
version = "3.2.36-55723"
pretty_name = "QQ"
summary = "QQ for Linux"
website = "https://im.qq.com/linuxqq/"

[source]
provider = "aur"
pkgbase = "linuxqq"
aur_version = "3.2.36-1"
commit_hash = "009f8feff5813e98b2448ade719e55a485f79310"
type = "deb"
url = "https://dldir1v6.qq.com/qqfile/qq/QQNT/Linux/QQ_3.2.36_amd64_01.deb"
domain = "dldir1v6.qq.com"
is_github_release = false
github_repo = ""

[checksum]
algorithm = "sha256"
value = "0123456789abcdef..."
strength = "strong"

[upstream]
vendor = "Tencent"
channel = "stable"
policy_id = "tencent_qq"
commits_1y = 23
popularity = 1.578734
num_votes = 114
pkgbase_cluster_size = 1

[verification]
ubuntu_2404 = "apt_simulated_passed"
ubuntu_2604 = "pending"
level = "L3"
verified_at = "2026-12-26T14:59:06Z"
```

## 3. Edge Cases Enforced from Full-AUR Empirical Findings

The 2026-12-26 full scan (123,661 package bases) uncovered real-world hazards directly codified into `inspect` and `verify`:

1. **Strict Debian package name validation**:
   - Full scan found `70` entries with uppercase characters, `7` with illegal characters (non-ASCII or underscores), and `1` empty `Package:` field.
   - Only lowercase names matching `^[a-z0-9][a-z0-9+.-]+$` may enter publication; uppercase `raw_name` entries are explicitly tracked.
2. **Multi-pkgbase duplicate cluster locking**:
   - Full scan found `225` clusters where multiple AUR package bases map to the same Debian `Package` (e.g., `mongodb-org-server` has 9 bases, `zcode` 8, `wps-office` 4).
   - A single Debian package name must bind to exactly one primary `pkgbase` and release channel; variants are never auto-merged.
3. **`.deb` control `Version` as source of truth**:
   - `512` entries showed divergence between `.deb` `Version` and AUR `pkgver`; exported `VERSION_PUBLISHED` always comes from `.deb` control metadata.
4. **High-frequency unstable channel isolation**:
   - Automated nightly/autobuild packages reached 200 to 2,737 commits/year; default stable policies exclude unstable keywords and high-churn packages above the configured commit cap.
5. **Explicit blocklist overrides**:
   - `policies/overrides/blocklist.toml` blocks third-party Wine wrappers (e.g. `com.qq.wecom.spark`), overly generic names (e.g. `github`), and broken/gated hosts.

## 4. `deb-get` External Repository Security Model

Because `deb-get` loads package definitions via Bash `source`, `generate/deb_get.py` enforces strict zero-trust code generation:

- **Fixed data-only template**: Emits only `DEFVER`, `ARCHS_SUPPORTED`, `CODENAMES_SUPPORTED`, `PRETTY_NAME`, `WEBSITE`, `SUMMARY`, `URL`, `VERSION_PUBLISHED`, plus a fixed `post_download()` hash verifier.
- **Single-quoted literal escaping**: Control characters and newlines (`\x00-\x1f`, `\x7f`) are rejected or sanitized; every value is emitted as a single-quoted literal so Bash performs zero variable or command expansion.
- **Mandatory HTTPS and strong hashes**: Only `https://` URLs and strong algorithms (`sha512`, `b2`, `sha384`, `sha256`, `sha224`) with exact hex lengths are accepted.
- **Main repository override guard**: `publish/validator.py` verifies no generated package overrides an enabled entry in `deb-get` `01-main/manifest`.

## 5. Tiered Verification Levels (L0-L6)

| Level | Scope | Status |
|---|---|---|
| L0 | URL scheme, `.SRCINFO` syntax, package name & checksum format | Implemented (`extract` / `verify/policy.py`) |
| L1 | Full HTTPS download, strong digest check, `!<arch>\n`, `dpkg-deb` script/unit audit | Implemented (`verify/l1_artifact.py`) |
| L2 | Vendor identity, allowed domains/repos, cluster & blocklist policies | Implemented (`verify/policy.py`) |
| L3 | Offline Ubuntu 24.04 container `apt-get -s` & SHA-256 verified offline dep bundler | Implemented (`verify/l3_apt.py`) |
| L4 | Ephemeral offline container or sandboxed QEMU/KVM clean install & `purge` | Implemented (`verify/l4_runner.py`) |
| L5 | Prior-version to target-version upgrade & `purge` in isolated container or KVM VM | Implemented (`verify/l4_runner.py`, `verify/pipeline.py`) |
| L6 | GUI startup and service residue checks | Planned for v0.5+ |
