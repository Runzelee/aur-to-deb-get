"""Debian archive inspection, control metadata normalization, and deduplication."""

from .deb_meta import (
    ArHeaderSummary,
    DebControlMeta,
    parse_ar_header,
    parse_deb_control,
    versions_diverge,
)
from .dedup import DeduplicatedPackage, deduplicate_candidates

__all__ = [
    "ArHeaderSummary",
    "DebControlMeta",
    "DeduplicatedPackage",
    "deduplicate_candidates",
    "parse_ar_header",
    "parse_deb_control",
    "versions_diverge",
]
