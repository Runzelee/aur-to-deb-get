"""Zero-dependency declarative TOML codec built on standard-library tomllib."""

from __future__ import annotations

from pathlib import Path
import tomllib

from .package import (
    ChecksumInfo,
    PackageRecord,
    SourceInfo,
    UpstreamInfo,
    VerificationState,
)


def _quote_toml_str(value: str) -> str:
    """Escape a string as a TOML 1.0 basic string, stripping control characters."""
    cleaned = value.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    out: list[str] = ['"']
    for ch in cleaned:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif code < 0x20 or code == 0x7F:
            continue
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _fmt_bool(value: bool) -> str:
    return "true" if value else "false"


def dump_package_toml(record: PackageRecord) -> str:
    """Deterministically serialize a PackageRecord into TOML 1.0 text."""
    lines = [
        f"schema_version = {record.schema_version}",
        "",
        "[package]",
        f"name = {_quote_toml_str(record.name)}",
        f"raw_name = {_quote_toml_str(record.raw_name)}",
        f"architecture = {_quote_toml_str(record.architecture)}",
        f"version = {_quote_toml_str(record.version)}",
        f"pretty_name = {_quote_toml_str(record.pretty_name)}",
        f"summary = {_quote_toml_str(record.summary)}",
        f"website = {_quote_toml_str(record.website)}",
        "",
        "[source]",
        f"provider = {_quote_toml_str(record.source.provider)}",
        f"pkgbase = {_quote_toml_str(record.source.pkgbase)}",
        f"aur_version = {_quote_toml_str(record.source.aur_version)}",
        f"commit_hash = {_quote_toml_str(record.source.commit_hash)}",
        f"type = {_quote_toml_str(record.source.source_type)}",
        f"url = {_quote_toml_str(record.source.url)}",
        f"domain = {_quote_toml_str(record.source.domain)}",
        f"is_github_release = {_fmt_bool(record.source.is_github_release)}",
        f"github_repo = {_quote_toml_str(record.source.github_repo)}",
        "",
        "[checksum]",
        f"algorithm = {_quote_toml_str(record.checksum.algorithm)}",
        f"value = {_quote_toml_str(record.checksum.value)}",
        f"strength = {_quote_toml_str(record.checksum.strength)}",
        "",
        "[upstream]",
        f"vendor = {_quote_toml_str(record.upstream.vendor)}",
        f"channel = {_quote_toml_str(record.upstream.channel)}",
        f"policy_id = {_quote_toml_str(record.upstream.policy_id)}",
        f"commits_1y = {int(record.upstream.commits_1y)}",
        f"popularity = {float(record.upstream.popularity):.6f}",
        f"num_votes = {int(record.upstream.num_votes)}",
        f"pkgbase_cluster_size = {int(record.upstream.pkgbase_cluster_size)}",
        "",
        "[verification]",
        f"ubuntu_2404 = {_quote_toml_str(record.verification.ubuntu_2404)}",
        f"ubuntu_2604 = {_quote_toml_str(record.verification.ubuntu_2604)}",
        f"level = {_quote_toml_str(record.verification.level)}",
        f"verified_at = {_quote_toml_str(record.verification.verified_at)}",
        "",
    ]
    return "\n".join(lines)


def load_package_toml(source: str | Path) -> PackageRecord:
    """Parse TOML text or file path into a PackageRecord."""
    if isinstance(source, Path):
        data = tomllib.loads(source.read_text(encoding="utf-8"))
    else:
        data = tomllib.loads(source)

    pkg = data["package"]
    src = data["source"]
    chk = data.get("checksum", {})
    up = data.get("upstream", {})
    ver = data.get("verification", {})

    return PackageRecord(
        schema_version=int(data.get("schema_version", 1)),
        name=str(pkg["name"]),
        raw_name=str(pkg.get("raw_name", pkg["name"])),
        architecture=str(pkg["architecture"]),
        version=str(pkg["version"]),
        pretty_name=str(pkg.get("pretty_name", pkg["name"])),
        summary=str(pkg.get("summary", "")),
        website=str(pkg.get("website", "")),
        source=SourceInfo(
            provider=str(src.get("provider", "aur")),
            pkgbase=str(src["pkgbase"]),
            aur_version=str(src.get("aur_version", "")),
            commit_hash=str(src.get("commit_hash", "")),
            source_type=str(src.get("type", "deb")),
            url=str(src["url"]),
            domain=str(src.get("domain", "")),
            is_github_release=bool(src.get("is_github_release", False)),
            github_repo=str(src.get("github_repo", "")),
        ),
        checksum=ChecksumInfo(
            algorithm=str(chk.get("algorithm", "")),
            value=str(chk.get("value", "")),
            strength=str(chk.get("strength", "none")),
        ),
        upstream=UpstreamInfo(
            vendor=str(up.get("vendor", "")),
            channel=str(up.get("channel", "stable")),
            policy_id=str(up.get("policy_id", "")),
            commits_1y=int(up.get("commits_1y", 0)),
            popularity=float(up.get("popularity", 0.0)),
            num_votes=int(up.get("num_votes", 0)),
            pkgbase_cluster_size=int(up.get("pkgbase_cluster_size", 1)),
        ),
        verification=VerificationState(
            ubuntu_2404=str(ver.get("ubuntu_2404", "pending")),
            ubuntu_2604=str(ver.get("ubuntu_2604", "pending")),
            level=str(ver.get("level", "L0")),
            verified_at=str(ver.get("verified_at", "")),
        ),
    )
