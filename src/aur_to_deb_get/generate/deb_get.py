"""Hardened deb-get external repository generator with strict Bash injection defenses."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

from ..models import VALID_DEB_PACKAGE_RE, PackageRecord

# Allowed strong checksum algorithms mapped to standard GNU coreutils verifiers
CHECKSUM_TOOLS: dict[str, str] = {
    "sha512": "sha512sum",
    "b2": "b2sum",
    "sha384": "sha384sum",
    "sha256": "sha256sum",
    "sha224": "sha224sum",
}

CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class DebGetExportReport:
    """Result summary for a deb-get external repository generation run."""

    repo_url: str
    output_dir: Path
    exported_packages: tuple[str, ...]
    skipped_packages: tuple[tuple[str, str], ...]


def _bash_single_quote(value: str, *, field_name: str, allow_empty: bool = False) -> str:
    """Format a value as a strict single-quoted Bash literal with zero expansion."""
    if CONTROL_CHAR_RE.search(value):
        raise ValueError(f"field {field_name!r} contains disallowed control characters")
    if not allow_empty and not value:
        raise ValueError(f"field {field_name!r} cannot be empty")
    escaped = value.replace("'", "'\\''")
    return f"'{escaped}'"


def _sanitize_text_field(value: str, *, fallback: str, max_len: int = 240) -> str:
    """Normalize display metadata into a clean single-line string without control chars."""
    cleaned = CONTROL_CHAR_RE.sub(" ", value or "")
    cleaned = " ".join(cleaned.split())[:max_len]
    return cleaned or fallback


def render_deb_get_definition(
    record: PackageRecord,
    *,
    codenames: tuple[str, ...] = ("noble",),
) -> str:
    """Render a single hardened deb-get package definition file from a PackageRecord."""
    errors = record.validate()
    if errors:
        raise ValueError(f"cannot render invalid record {record.name!r}: {'; '.join(errors)}")
    if not VALID_DEB_PACKAGE_RE.fullmatch(record.name):
        raise ValueError(f"illegal package filename: {record.name!r}")
    if not record.checksum.is_valid_strong():
        raise ValueError(
            f"strong valid checksum required for {record.name!r}, got {record.checksum.algorithm!r}"
        )

    algo = record.checksum.algorithm.lower()
    tool = CHECKSUM_TOOLS.get(algo)
    if not tool:
        raise ValueError(f"unsupported checksum tool for algorithm {algo!r}")

    pretty = _sanitize_text_field(record.pretty_name, fallback=record.name, max_len=120)
    summary = _sanitize_text_field(record.summary, fallback=pretty, max_len=240)
    website = record.website.strip() if record.website.strip().startswith(("https://", "http://")) else ""
    if not website:
        website = f"https://{record.source.domain}"

    codenames_str = " ".join(codenames)
    # Both 'amd64' and 'all' packages verified on Ubuntu amd64 target host arch 'amd64'
    archs_str = "amd64"

    lines = [
        f"DEFVER={_bash_single_quote('1', field_name='DEFVER')}",
        f"ARCHS_SUPPORTED={_bash_single_quote(archs_str, field_name='ARCHS_SUPPORTED')}",
        f"CODENAMES_SUPPORTED={_bash_single_quote(codenames_str, field_name='CODENAMES_SUPPORTED')}",
        f"PRETTY_NAME={_bash_single_quote(pretty, field_name='PRETTY_NAME')}",
        f"WEBSITE={_bash_single_quote(website, field_name='WEBSITE')}",
        f"SUMMARY={_bash_single_quote(summary, field_name='SUMMARY')}",
        f"URL={_bash_single_quote(record.source.url, field_name='URL')}",
        f"VERSION_PUBLISHED={_bash_single_quote(record.version, field_name='VERSION_PUBLISHED')}",
        "post_download() {",
        "    local actual",
        f'    actual=$({tool} < "${{CACHE_DIR}}/${{FILE}}") || return 1',
        f'    [[ "${{actual%% *}}" == "{record.checksum.value}" ]] || return 1',
        "}",
        "",
    ]
    return "\n".join(lines)


def load_debget_manifest_names(manifest_path: Path | str) -> tuple[set[str], set[str]]:
    """Parse an official deb-get manifest into (enabled_names, retired_names)."""
    lines = Path(manifest_path).read_text(encoding="utf-8").splitlines()
    enabled: set[str] = set()
    retired: set[str] = set()
    for line in lines[1:]:
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            name = s[1:].strip()
            if name:
                retired.add(name)
        else:
            enabled.add(s)
    return enabled, retired


def export_deb_get_repository(
    records: list[PackageRecord],
    output_dir: Path | str,
    repo_url: str,
    *,
    debget_main_enabled: set[str] | None = None,
    codenames: tuple[str, ...] = ("noble",),
) -> DebGetExportReport:
    """Write a complete deb-get external repository (manifest + packages/) to output_dir."""
    clean_url = repo_url.strip().rstrip("/")
    if not clean_url.startswith("https://") or CONTROL_CHAR_RE.search(clean_url) or " " in clean_url:
        raise ValueError(f"repo_url must be a clean https:// URL, got {repo_url!r}")

    out = Path(output_dir)
    pkg_dir = out / "packages"
    pkg_dir.mkdir(parents=True, exist_ok=True)

    # Clean stale definition files before regenerating to keep manifest strictly in sync
    for old_file in pkg_dir.iterdir():
        if old_file.is_file():
            old_file.unlink()

    main_enabled = debget_main_enabled or set()
    exported: list[str] = []
    skipped: list[tuple[str, str]] = []
    seen: set[str] = set()

    for rec in sorted(records, key=lambda r: r.name):
        if rec.name in seen:
            skipped.append((rec.name, "duplicate_package_name"))
            continue
        seen.add(rec.name)
        if rec.name in main_enabled:
            skipped.append((rec.name, "blocked_override_of_debget_01_main"))
            continue
        try:
            body = render_deb_get_definition(rec, codenames=codenames)
        except ValueError as exc:
            skipped.append((rec.name, str(exc)))
            continue
        (pkg_dir / rec.name).write_text(body, encoding="utf-8")
        exported.append(rec.name)

    # Sort strictly in byte/ASCII order (equivalent to LC_ALL=C)
    exported_sorted = sorted(exported)
    manifest_lines = [clean_url, *exported_sorted]
    (out / "manifest").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    return DebGetExportReport(
        repo_url=clean_url,
        output_dir=out,
        exported_packages=tuple(exported_sorted),
        skipped_packages=tuple(skipped),
    )
