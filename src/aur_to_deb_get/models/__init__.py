"""Core declarative data models and TOML serialization exports."""

from .package import (
    ALL_CHECKSUM_ALGOS,
    CHECKSUM_HEX_LENGTHS,
    STRONG_CHECKSUM_ALGOS,
    VALID_DEB_PACKAGE_RE,
    WEAK_CHECKSUM_ALGOS,
    ChecksumInfo,
    PackageRecord,
    PolicyDecision,
    SourceInfo,
    UpstreamInfo,
    VerificationState,
    classify_checksum_strength,
    select_strongest_checksum,
)
from .toml_codec import dump_package_toml, load_package_toml

__all__ = [
    "ALL_CHECKSUM_ALGOS",
    "CHECKSUM_HEX_LENGTHS",
    "STRONG_CHECKSUM_ALGOS",
    "VALID_DEB_PACKAGE_RE",
    "WEAK_CHECKSUM_ALGOS",
    "ChecksumInfo",
    "PackageRecord",
    "PolicyDecision",
    "SourceInfo",
    "UpstreamInfo",
    "VerificationState",
    "classify_checksum_strength",
    "select_strongest_checksum",
    "dump_package_toml",
    "load_package_toml",
]
