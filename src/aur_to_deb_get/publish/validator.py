"""Pre-publish validator auditing manifest integrity, override safety, and Bash syntax."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess

from ..generate.deb_get import CHECKSUM_TOOLS
from ..models import VALID_DEB_PACKAGE_RE

ALLOWED_VAR_KEYS = {
    "DEFVER",
    "ARCHS_SUPPORTED",
    "CODENAMES_SUPPORTED",
    "PRETTY_NAME",
    "WEBSITE",
    "SUMMARY",
    "URL",
    "VERSION_PUBLISHED",
}

VAR_ASSIGN_RE = re.compile(r"^([A-Z_]+)='((?:[^']|'\\'')*)'$")
POST_DL_HEADER = "post_download() {"
POST_DL_LOCAL = "    local actual"
POST_DL_TOOL_RE = re.compile(
    r'^    actual=\$\((' + "|".join(CHECKSUM_TOOLS.values()) + r') < "\$\{CACHE_DIR\}/\$\{FILE\}"\) \|\| return 1$'
)
POST_DL_CMP_RE = re.compile(r'^    \[\[ "\$\{actual%% \*\}" == "([0-9a-f]{56,128})" \]\] \|\| return 1$')


@dataclass(frozen=True)
class ValidationReport:
    """Outcome of a pre-publish repository safety and integrity audit."""

    passed: bool
    checked_packages: int
    errors: tuple[str, ...]


def validate_definition_file(path: Path) -> list[str]:
    """Strictly verify that a generated deb-get definition matches the hardened template."""
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    if len(lines) < 13:
        return [f"{path.name}: definition has fewer lines than expected ({len(lines)})"]

    seen_keys: dict[str, str] = {}
    idx = 0
    while idx < len(lines) and lines[idx] != POST_DL_HEADER:
        m = VAR_ASSIGN_RE.fullmatch(lines[idx])
        if not m:
            errors.append(f"{path.name}: line {idx + 1} violates strict single-quoted assignment grammar")
            return errors
        key, val = m.group(1), m.group(2)
        if key not in ALLOWED_VAR_KEYS:
            errors.append(f"{path.name}: unexpected variable {key!r}")
        if key in seen_keys:
            errors.append(f"{path.name}: duplicate variable {key!r}")
        seen_keys[key] = val
        idx += 1

    missing_keys = ALLOWED_VAR_KEYS - set(seen_keys.keys())
    if missing_keys:
        errors.append(f"{path.name}: missing required fields {sorted(missing_keys)}")
    if not seen_keys.get("URL", "").startswith("https://"):
        errors.append(f"{path.name}: URL must start with https://")

    tail = lines[idx:]
    if len(tail) != 5:
        errors.append(f"{path.name}: post_download block must have exactly 5 lines, got {len(tail)}")
        return errors
    if tail[0] != POST_DL_HEADER or tail[1] != POST_DL_LOCAL or tail[4] != "}":
        errors.append(f"{path.name}: malformed post_download wrapper")
    if not POST_DL_TOOL_RE.fullmatch(tail[2]):
        errors.append(f"{path.name}: disallowed checksum command in post_download")
    if not POST_DL_CMP_RE.fullmatch(tail[3]):
        errors.append(f"{path.name}: invalid hash comparison in post_download")

    return errors


def validate_deb_get_repository(
    repo_dir: Path | str,
    *,
    debget_main_enabled: set[str] | None = None,
    run_bash_syntax_check: bool = True,
) -> ValidationReport:
    """Audit manifest formatting, file coverage, 01-main non-override, and template safety."""
    root = Path(repo_dir)
    manifest_path = root / "manifest"
    pkg_dir = root / "packages"
    errors: list[str] = []

    if not manifest_path.is_file():
        return ValidationReport(passed=False, checked_packages=0, errors=("missing manifest file",))
    if not pkg_dir.is_dir():
        return ValidationReport(passed=False, checked_packages=0, errors=("missing packages/ directory",))

    lines = manifest_path.read_text(encoding="utf-8").splitlines()
    if not lines:
        return ValidationReport(passed=False, checked_packages=0, errors=("manifest is empty",))

    header_url = lines[0].strip()
    if not header_url.startswith("https://") or " " in header_url:
        errors.append(f"manifest first line must be an https:// URL, got {header_url!r}")

    entries: list[str] = []
    main_enabled = debget_main_enabled or set()

    for line_no, raw in enumerate(lines[1:], start=2):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if "://" in s or "/" in s or "\\" in s:
            errors.append(f"manifest line {line_no}: unsafe non-relative entry {s!r}")
            continue
        if not VALID_DEB_PACKAGE_RE.fullmatch(s):
            errors.append(f"manifest line {line_no}: invalid Debian package name {s!r}")
            continue
        if s in main_enabled:
            errors.append(f"manifest line {line_no}: forbidden override of deb-get 01-main entry {s!r}")
        entries.append(s)

    if len(entries) != len(set(entries)):
        errors.append("manifest contains duplicate entries")
    if entries != sorted(entries):
        errors.append("manifest entries are not sorted in LC_ALL=C ASCII order")

    disk_files = sorted(p.name for p in pkg_dir.iterdir() if p.is_file())
    entry_set = set(entries)
    disk_set = set(disk_files)

    for missing in sorted(entry_set - disk_set):
        errors.append(f"manifest entry missing file under packages/: {missing}")
    for extra in sorted(disk_set - entry_set):
        errors.append(f"orphan file under packages/ not listed in manifest: {extra}")

    checked = 0
    for name in entries:
        fpath = pkg_dir / name
        if not fpath.is_file():
            continue
        checked += 1
        errors.extend(validate_definition_file(fpath))
        if run_bash_syntax_check:
            proc = subprocess.run(["bash", "-n", str(fpath)], capture_output=True, text=True)
            if proc.returncode != 0:
                errors.append(f"{name}: bash -n syntax check failed: {proc.stderr.strip()}")

    return ValidationReport(passed=(len(errors) == 0), checked_packages=checked, errors=tuple(errors))
