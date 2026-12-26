"""Policy engine enforcing L0-L2 admission guardrails and vendor rules."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import tomllib

from ..inspect import DeduplicatedPackage
from ..models import PackageRecord, PolicyDecision


@dataclass(frozen=True)
class GlobalPolicy:
    """Global admission policy loaded from policies/global.toml."""

    require_https: bool = True
    require_strong_checksum: bool = True
    allowed_architectures: tuple[str, ...] = ("amd64", "all")
    exclude_unstable_pkgbase_keywords: tuple[str, ...] = (
        "nightly",
        "autobuild",
        "canary",
        "insiders",
        "alpha",
        "beta",
        "pre-bin",
        "preview",
        "rc-bin",
        "git",
    )
    max_annual_commits_for_auto: int = 120
    reject_uppercase_package_by_default: bool = False
    require_apt_simulation: bool = True
    golden_require_github_release: bool = True


@dataclass(frozen=True)
class VendorPolicy:
    """Explicit vendor allowlist rule locking package, pkgbase, domains, and arches."""

    policy_id: str
    vendor: str
    package: str
    pkgbase: str
    channel: str
    allowed_domains: tuple[str, ...]
    allowed_architectures: tuple[str, ...]
    website: str = ""
    pretty_name: str = ""
    require_strong_checksum: bool = True
    notes: str = ""


class PolicyEngine:
    """Evaluates deduplicated packages against global, vendor, and blocklist rules."""

    def __init__(
        self,
        global_policy: GlobalPolicy,
        vendor_policies: dict[str, VendorPolicy],
        blocked_packages: dict[str, str],
        blocked_domains: dict[str, str],
    ) -> None:
        self.global_policy = global_policy
        self.vendor_policies = vendor_policies
        self.blocked_packages = blocked_packages
        self.blocked_domains = blocked_domains

    @classmethod
    def from_dir(cls, policies_dir: Path | str) -> "PolicyEngine":
        """Load global, override blocklist, and vendor policies from a directory tree."""
        root = Path(policies_dir)
        global_path = root / "global.toml"
        if global_path.exists():
            gdata = tomllib.loads(global_path.read_text(encoding="utf-8")).get("defaults", {})
            gpol = GlobalPolicy(
                require_https=bool(gdata.get("require_https", True)),
                require_strong_checksum=bool(gdata.get("require_strong_checksum", True)),
                allowed_architectures=tuple(gdata.get("allowed_architectures", ["amd64", "all"])),
                exclude_unstable_pkgbase_keywords=tuple(
                    k.lower() for k in gdata.get("exclude_unstable_pkgbase_keywords", [])
                ),
                max_annual_commits_for_auto=int(gdata.get("max_annual_commits_for_auto", 120)),
                reject_uppercase_package_by_default=bool(
                    gdata.get("reject_uppercase_package_by_default", False)
                ),
                require_apt_simulation=bool(gdata.get("require_apt_simulation", True)),
                golden_require_github_release=bool(gdata.get("golden_require_github_release", True)),
            )
        else:
            gpol = GlobalPolicy()

        blocked_pkgs: dict[str, str] = {}
        blocked_doms: dict[str, str] = {}
        blocklist_path = root / "overrides" / "blocklist.toml"
        if blocklist_path.exists():
            bdata = tomllib.loads(blocklist_path.read_text(encoding="utf-8"))
            for item in bdata.get("blocked_packages", []):
                blocked_pkgs[str(item["package"]).lower()] = str(item.get("reason", "blocked"))
            for item in bdata.get("blocked_domains", []):
                blocked_doms[str(item["domain"]).lower()] = str(item.get("reason", "blocked domain"))

        vendors: dict[str, VendorPolicy] = {}
        vendors_dir = root / "vendors"
        if vendors_dir.is_dir():
            for path in sorted(vendors_dir.glob("*.toml")):
                vdata = tomllib.loads(path.read_text(encoding="utf-8"))
                vp = VendorPolicy(
                    policy_id=str(vdata["policy_id"]),
                    vendor=str(vdata.get("vendor", "")),
                    package=str(vdata["package"]).lower(),
                    pkgbase=str(vdata["pkgbase"]),
                    channel=str(vdata.get("channel", "stable")),
                    allowed_domains=tuple(d.lower() for d in vdata.get("allowed_domains", [])),
                    allowed_architectures=tuple(vdata.get("allowed_architectures", ["amd64"])),
                    website=str(vdata.get("website", "")),
                    pretty_name=str(vdata.get("pretty_name", "")),
                    require_strong_checksum=bool(vdata.get("require_strong_checksum", True)),
                    notes=str(vdata.get("notes", "")),
                )
                vendors[vp.package] = vp

        return cls(
            global_policy=gpol,
            vendor_policies=vendors,
            blocked_packages=blocked_pkgs,
            blocked_domains=blocked_doms,
        )

    def pinned_pkgbases(self) -> dict[str, str]:
        """Return mapping of package_name -> locked pkgbase from vendor policies."""
        return {pkg: vp.pkgbase for pkg, vp in self.vendor_policies.items()}

    def evaluate(self, item: DeduplicatedPackage) -> tuple[PackageRecord, PolicyDecision]:
        """Evaluate a deduplicated candidate and return an enriched PackageRecord + PolicyDecision."""
        rec = item.record
        reasons: list[str] = []
        warnings: list[str] = []

        # Structural validation (L0)
        for err in rec.validate():
            reasons.append(f"l0_invalid:{err}")

        # Overlap guardrails (never duplicate deb-get 01-main or Ubuntu official repos)
        if item.in_debget_enabled:
            reasons.append("overlap_debget_enabled")
        if item.in_ubuntu_official:
            reasons.append("overlap_ubuntu_official")

        # Explicit blocklists
        if rec.name in self.blocked_packages:
            reasons.append(f"blocked_package:{self.blocked_packages[rec.name]}")
        domain_l = rec.source.domain.lower()
        if domain_l in self.blocked_domains:
            reasons.append(f"blocked_domain:{self.blocked_domains[domain_l]}")

        # Global HTTPS / architecture / APT simulation rules
        if self.global_policy.require_https and not rec.source.url.startswith("https://"):
            reasons.append("non_https_url")
        if rec.architecture not in self.global_policy.allowed_architectures:
            reasons.append(f"disallowed_arch:{rec.architecture}")
        if self.global_policy.require_apt_simulation and rec.verification.ubuntu_2404 != "apt_simulated_passed":
            reasons.append(f"apt_simulation_not_passed:{rec.verification.ubuntu_2404}")

        # Warnings that do not auto-block unless configured
        if item.has_uppercase_raw:
            warnings.append(f"uppercase_raw_package:{rec.raw_name}")
            if self.global_policy.reject_uppercase_package_by_default:
                reasons.append("uppercase_raw_package")
        if len(item.all_pkgbases) > 1:
            warnings.append(f"multi_pkgbase_cluster:{len(item.all_pkgbases)}")
        if item.in_debget_retired:
            warnings.append("previously_retired_in_debget")
        if item.debget_github_alias_hits and not item.in_debget_enabled:
            warnings.append(f"debget_github_alias_suspected:{','.join(item.debget_github_alias_hits)}")

        # Vendor allowlist evaluation
        vp = self.vendor_policies.get(rec.name)
        matched_policy_id = ""
        if vp is not None:
            matched_policy_id = vp.policy_id
            if rec.source.pkgbase != vp.pkgbase:
                reasons.append(f"vendor_pkgbase_mismatch:expected={vp.pkgbase},got={rec.source.pkgbase}")
            if vp.allowed_domains and domain_l not in vp.allowed_domains:
                reasons.append(f"vendor_domain_drift:domain={domain_l}")
            if vp.allowed_architectures and rec.architecture not in vp.allowed_architectures:
                reasons.append(f"vendor_arch_drift:arch={rec.architecture}")
            if vp.require_strong_checksum and not rec.checksum.is_valid_strong():
                reasons.append("vendor_strong_checksum_required")

            rec = replace(
                rec,
                pretty_name=vp.pretty_name or rec.pretty_name,
                website=vp.website or rec.website,
                upstream=replace(
                    rec.upstream,
                    vendor=vp.vendor or rec.upstream.vendor,
                    channel=vp.channel,
                    policy_id=vp.policy_id,
                ),
            )
            if reasons:
                return rec, PolicyDecision(
                    package_name=rec.name,
                    allowed=False,
                    tier="rejected",
                    reasons=tuple(reasons),
                    warnings=tuple(warnings),
                    matched_policy_id=matched_policy_id,
                )
            return rec, PolicyDecision(
                package_name=rec.name,
                allowed=True,
                tier="vendor_approved",
                reasons=(),
                warnings=tuple(warnings),
                matched_policy_id=matched_policy_id,
            )

        # Default admission checks for non-vendor-pinned candidates
        if self.global_policy.require_strong_checksum and not rec.checksum.is_valid_strong():
            reasons.append(f"weak_or_missing_checksum:{rec.checksum.strength}")

        pb_lower = rec.source.pkgbase.lower()
        for kw in self.global_policy.exclude_unstable_pkgbase_keywords:
            if kw and (pb_lower.endswith(f"-{kw}") or f"-{kw}-" in pb_lower):
                reasons.append(f"unstable_channel_keyword:{kw}")
                break

        if rec.upstream.commits_1y > self.global_policy.max_annual_commits_for_auto:
            reasons.append(f"high_churn_pkgbase:{rec.upstream.commits_1y}_commits_1y")

        if reasons:
            return rec, PolicyDecision(
                package_name=rec.name,
                allowed=False,
                tier="rejected",
                reasons=tuple(reasons),
                warnings=tuple(warnings),
                matched_policy_id="",
            )

        is_golden = (not self.global_policy.golden_require_github_release) or rec.source.is_github_release
        tier = "golden" if is_golden else "standard"
        return rec, PolicyDecision(
            package_name=rec.name,
            allowed=True,
            tier=tier,
            reasons=(),
            warnings=tuple(warnings),
            matched_policy_id="",
        )
