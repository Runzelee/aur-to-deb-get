"""AUR official metadata archive loader and incremental delta planner."""

from __future__ import annotations

from dataclasses import dataclass
import gzip
import json
from pathlib import Path


@dataclass(frozen=True)
class AurPackageBaseMeta:
    """Aggregated AUR metadata for a single package base."""

    pkgbase: str
    rep_name: str
    version: str
    popularity: float
    num_votes: int
    has_maintainer: bool
    is_out_of_date: bool
    first_submitted: int
    last_modified: int


@dataclass(frozen=True)
class SyncDelta:
    """Incremental sync plan comparing previous and fresh AUR snapshots."""

    added: tuple[str, ...]
    updated: tuple[str, ...]
    removed: tuple[str, ...]
    unchanged_count: int


def load_aur_meta_gz(path: Path | str) -> list[AurPackageBaseMeta]:
    """Load packages-meta-ext-v1.json.gz and deterministically aggregate by PackageBase."""
    with gzip.open(Path(path), "rt", encoding="utf-8") as fp:
        raw = json.load(fp)

    sorted_rows = sorted(
        raw,
        key=lambda x: (-(x.get("Popularity") or 0.0), -(x.get("NumVotes") or 0), x.get("Name") or ""),
    )

    bases: dict[str, dict] = {}
    for row in sorted_rows:
        pb = str(row["PackageBase"])
        if pb not in bases:
            bases[pb] = {
                "pkgbase": pb,
                "rep_name": str(row["Name"]),
                "version": str(row.get("Version") or ""),
                "popularity": float(row.get("Popularity") or 0.0),
                "num_votes": int(row.get("NumVotes") or 0),
                "has_maintainer": bool(row.get("Maintainer")),
                "is_out_of_date": bool(row.get("OutOfDate")),
                "first_submitted": int(row.get("FirstSubmitted") or 0),
                "last_modified": int(row.get("LastModified") or 0),
            }
        else:
            if row.get("Maintainer"):
                bases[pb]["has_maintainer"] = True
            if not row.get("OutOfDate"):
                bases[pb]["is_out_of_date"] = False
            lm = int(row.get("LastModified") or 0)
            if lm > bases[pb]["last_modified"]:
                bases[pb]["last_modified"] = lm

    return [AurPackageBaseMeta(**item) for item in bases.values()]


def compute_delta(
    existing_last_modified: dict[str, int],
    fresh_bases: list[AurPackageBaseMeta],
    active_only: bool = True,
) -> SyncDelta:
    """Compute added, updated, and removed pkgbases for incremental sync runs."""
    fresh_map = {
        b.pkgbase: b.last_modified
        for b in fresh_bases
        if (not active_only) or (b.has_maintainer and not b.is_out_of_date)
    }

    added: list[str] = []
    updated: list[str] = []
    unchanged = 0

    for pb, lm in fresh_map.items():
        if pb not in existing_last_modified:
            added.append(pb)
        elif lm > existing_last_modified[pb]:
            updated.append(pb)
        else:
            unchanged += 1

    removed = sorted(pb for pb in existing_last_modified if pb not in fresh_map)
    return SyncDelta(
        added=tuple(sorted(added)),
        updated=tuple(sorted(updated)),
        removed=tuple(removed),
        unchanged_count=unchanged,
    )
