"""Deduplicate parsed .deb candidates by lowercase Debian package name."""

from __future__ import annotations

import collections
from dataclasses import dataclass

from ..extract import extract_github_release_repo
from ..models import (
    PackageRecord,
    SourceInfo,
    UpstreamInfo,
    VerificationState,
    select_strongest_checksum,
)
from ..store import CandidateEntry, SqliteStore


@dataclass(frozen=True)
class DeduplicatedPackage:
    """Single deduplicated Debian package aggregating one or more AUR pkgbase entries."""

    package_lower: str
    record: PackageRecord
    representative: CandidateEntry
    all_pkgbases: tuple[str, ...]
    has_uppercase_raw: bool
    any_apt_passed: bool
    in_debget_enabled: bool
    in_debget_retired: bool
    in_ubuntu_official: bool
    debget_github_alias_hits: tuple[str, ...]


def _derive_pretty_name(entry: CandidateEntry) -> str:
    """Produce a clean human-readable display name fallback."""
    base = entry.package_raw or entry.pkgbase.removesuffix("-bin")
    return base.strip() or entry.package_lower


def _clean_single_line(text: str, limit: int = 240) -> str:
    cleaned = " ".join((text or "").split())
    return cleaned[:limit]


def _pick_website(entry: CandidateEntry) -> str:
    for candidate in (entry.aur_website, entry.deb_homepage):
        c = (candidate or "").strip()
        if c.startswith(("https://", "http://")):
            return c
    gh = extract_github_release_repo(entry.url)
    if gh:
        return f"https://github.com/{gh}"
    return ""


def deduplicate_candidates(
    entries: list[CandidateEntry],
    *,
    debget_enabled: set[str] | None = None,
    debget_retired: set[str] | None = None,
    ubuntu_packages: set[str] | None = None,
    debget_github_repos: dict[str, list[str]] | None = None,
    pinned_pkgbases: dict[str, str] | None = None,
) -> list[DeduplicatedPackage]:
    """Group amd64/all entries by lowercase Package name and pick deterministic primary source."""
    dg_en = debget_enabled or set()
    dg_ret = debget_retired or set()
    ub_pkgs = ubuntu_packages or set()
    dg_gh = debget_github_repos or {}
    pinned = pinned_pkgbases or {}

    clusters: dict[str, list[CandidateEntry]] = collections.defaultdict(list)
    for entry in entries:
        if entry.deb_arch not in ("amd64", "all"):
            continue
        if not entry.package_lower:
            continue
        clusters[entry.package_lower].append(entry)

    results: list[DeduplicatedPackage] = []
    for pkg_low, items in clusters.items():
        all_pkgbases = tuple(sorted({x.pkgbase for x in items}))
        pinned_base = pinned.get(pkg_low)

        def rank_key(x: CandidateEntry) -> tuple:
            is_pinned = 1 if (pinned_base and x.pkgbase == pinned_base) else 0
            apt_ok = 1 if x.apt_sim_ok is True else 0
            strong_chk = 1 if select_strongest_checksum(x.checks).is_valid_strong() else 0
            is_https = 1 if x.scheme == "https" else 0
            return (
                -is_pinned,
                -apt_ok,
                -strong_chk,
                -is_https,
                -x.popularity,
                -x.num_votes,
                x.pkgbase,
                x.entry_id,
            )

        rep = sorted(items, key=rank_key)[0]
        chk = select_strongest_checksum(rep.checks)
        gh_repo = extract_github_release_repo(rep.url)
        alias_hits = tuple(
            sorted(
                {
                    name
                    for item in items
                    for name in dg_gh.get(extract_github_release_repo(item.url), [])
                }
            )
        )

        if rep.apt_sim_ok is True:
            u2404_status = "apt_simulated_passed"
            level = "L3"
        elif rep.apt_sim_ok is False:
            u2404_status = f"apt_simulated_failed:{rep.apt_fail_cat or 'unknown'}"
            level = "L1"
        else:
            u2404_status = "pending"
            level = "L1" if rep.parse_ok else "L0"

        record = PackageRecord(
            name=pkg_low,
            raw_name=rep.package_raw or pkg_low,
            architecture=rep.deb_arch,
            version=rep.deb_version,
            pretty_name=_derive_pretty_name(rep),
            summary=_clean_single_line(rep.description or rep.package_raw or pkg_low),
            website=_pick_website(rep),
            source=SourceInfo(
                provider="aur",
                pkgbase=rep.pkgbase,
                aur_version=rep.aur_version,
                commit_hash=rep.commit_hash,
                source_type="deb",
                url=rep.url,
                domain=rep.domain,
                is_github_release=rep.is_github_release,
                github_repo=gh_repo,
            ),
            checksum=chk,
            upstream=UpstreamInfo(
                vendor="",
                channel="stable",
                policy_id="",
                commits_1y=rep.commits_1y,
                popularity=max(x.popularity for x in items),
                num_votes=max(x.num_votes for x in items),
                pkgbase_cluster_size=len(all_pkgbases),
            ),
            verification=VerificationState(
                ubuntu_2404=u2404_status,
                ubuntu_2604="pending",
                level=level,
                verified_at=SqliteStore.format_utc_iso(rep.apt_simulated_at),
            ),
        )

        results.append(
            DeduplicatedPackage(
                package_lower=pkg_low,
                record=record,
                representative=rep,
                all_pkgbases=all_pkgbases,
                has_uppercase_raw=any(x.has_uppercase_pkg for x in items),
                any_apt_passed=any(x.apt_sim_ok is True for x in items),
                in_debget_enabled=pkg_low in dg_en,
                in_debget_retired=pkg_low in dg_ret,
                in_ubuntu_official=pkg_low in ub_pkgs,
                debget_github_alias_hits=alias_hits,
            )
        )

    results.sort(key=lambda r: (-r.record.upstream.popularity, -r.record.upstream.num_votes, r.package_lower))
    return results
