"""Declarative package metadata models and structural validation."""

from __future__ import annotations

from dataclasses import dataclass, field
import re

# Strict Debian Policy compliant lowercase package name (minimum length 2)
VALID_DEB_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")

# Supported checksum algorithms and expected hexadecimal digest lengths
CHECKSUM_HEX_LENGTHS: dict[str, int] = {
    "sha512": 128,
    "b2": 128,
    "sha384": 96,
    "sha256": 64,
    "sha224": 56,
    "sha1": 40,
    "md5": 32,
}
STRONG_CHECKSUM_ALGOS = ("sha512", "b2", "sha384", "sha256", "sha224")
WEAK_CHECKSUM_ALGOS = ("sha1", "md5")
ALL_CHECKSUM_ALGOS = STRONG_CHECKSUM_ALGOS + WEAK_CHECKSUM_ALGOS
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def classify_checksum_strength(algorithm: str) -> str:
    """Return checksum strength tier ('strong', 'weak', or 'none')."""
    algo = (algorithm or "").lower()
    if algo in STRONG_CHECKSUM_ALGOS:
        return "strong"
    if algo in WEAK_CHECKSUM_ALGOS:
        return "weak"
    return "none"


def select_strongest_checksum(checks: dict[str, str]) -> "ChecksumInfo":
    """Select the strongest valid hexadecimal digest from a checksum map."""
    for algo in ALL_CHECKSUM_ALGOS:
        val = (checks.get(algo) or "").strip().lower()
        if not val or val == "skip":
            continue
        expected_len = CHECKSUM_HEX_LENGTHS.get(algo)
        if expected_len and len(val) == expected_len and HEX_RE.fullmatch(val):
            return ChecksumInfo(
                algorithm=algo,
                value=val,
                strength=classify_checksum_strength(algo),
            )
    return ChecksumInfo(algorithm="", value="", strength="none")


@dataclass(frozen=True)
class ChecksumInfo:
    """Cryptographic digest metadata for a package artifact."""

    algorithm: str = ""
    value: str = ""
    strength: str = "none"

    def is_valid_strong(self) -> bool:
        """Return True when the checksum is a strong algorithm with valid hex length."""
        algo = self.algorithm.lower()
        if algo not in STRONG_CHECKSUM_ALGOS:
            return False
        expected_len = CHECKSUM_HEX_LENGTHS[algo]
        return len(self.value) == expected_len and bool(HEX_RE.fullmatch(self.value))


@dataclass(frozen=True)
class SourceInfo:
    """Upstream source metadata (v1 targets AUR-extracted native .deb assets)."""

    provider: str = "aur"
    pkgbase: str = ""
    aur_version: str = ""
    commit_hash: str = ""
    source_type: str = "deb"
    url: str = ""
    domain: str = ""
    is_github_release: bool = False
    github_repo: str = ""


@dataclass(frozen=True)
class UpstreamInfo:
    """Vendor identity, release channel, and AUR activity metrics."""

    vendor: str = ""
    channel: str = "stable"
    policy_id: str = ""
    commits_1y: int = 0
    popularity: float = 0.0
    num_votes: int = 0
    pkgbase_cluster_size: int = 1


@dataclass(frozen=True)
class VerificationState:
    """Cross-distribution tiered verification status (L0-L6)."""

    ubuntu_2404: str = "pending"
    ubuntu_2604: str = "pending"
    level: str = "L0"
    verified_at: str = ""


@dataclass(frozen=True)
class PackageRecord:
    """Client-agnostic declarative software package record."""

    name: str
    raw_name: str
    architecture: str
    version: str
    pretty_name: str
    summary: str
    website: str
    source: SourceInfo
    checksum: ChecksumInfo
    upstream: UpstreamInfo = field(default_factory=UpstreamInfo)
    verification: VerificationState = field(default_factory=VerificationState)
    schema_version: int = 1

    def validate(self) -> list[str]:
        """Validate core structural and security invariants; return list of errors."""
        errors: list[str] = []
        if not VALID_DEB_PACKAGE_RE.fullmatch(self.name):
            errors.append(f"invalid Debian package name: {self.name!r}")
        if self.architecture not in ("amd64", "all"):
            errors.append(f"unsupported architecture: {self.architecture!r}")
        if not self.version or any(ch in self.version for ch in ("\n", "\r", "\x00")):
            errors.append(f"invalid version string: {self.version!r}")
        if not self.source.url.startswith("https://"):
            errors.append(f"source URL must use HTTPS: {self.source.url!r}")
        if any(ch in self.source.url for ch in ("\n", "\r", "\x00", " ")):
            errors.append("source URL contains whitespace or control characters")
        if not self.source.pkgbase:
            errors.append("missing upstream pkgbase")
        if self.website and not self.website.startswith(("https://", "http://")):
            errors.append(f"invalid website scheme: {self.website!r}")
        return errors


@dataclass(frozen=True)
class PolicyDecision:
    """Admission decision produced by the policy engine for a package record."""

    package_name: str
    allowed: bool
    tier: str  # vendor_approved / golden / standard / rejected
    reasons: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    matched_policy_id: str = ""
