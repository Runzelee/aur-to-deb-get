"""Unit tests for declarative TOML round-trips and policy engine enforcement."""

from pathlib import Path

from aur_to_deb_get.inspect import DeduplicatedPackage
from aur_to_deb_get.models import (
    ChecksumInfo,
    PackageRecord,
    SourceInfo,
    UpstreamInfo,
    VerificationState,
    dump_package_toml,
    load_package_toml,
)
from aur_to_deb_get.store import CandidateEntry
from aur_to_deb_get.verify import GlobalPolicy, PolicyEngine, VendorPolicy


def _sample_record(
    name: str = "demo-tool",
    pkgbase: str = "demo-tool-bin",
    domain: str = "github.com",
    is_gh: bool = True,
    commits_1y: int = 8,
    checksum_algo: str = "sha256",
    checksum_val: str = "a" * 64,
    u2404: str = "apt_simulated_passed",
) -> PackageRecord:
    return PackageRecord(
        name=name,
        raw_name=name,
        architecture="amd64",
        version="1.2.3-1",
        pretty_name='Demo "Tool"',
        summary="A fast CLI tool\nwith newline",
        website="https://example.com/demo",
        source=SourceInfo(
            provider="aur",
            pkgbase=pkgbase,
            aur_version="1.2.3-1",
            commit_hash="1234567890abcdef",
            source_type="deb",
            url=f"https://{domain}/acme/demo/releases/download/v1.2.3/demo.deb",
            domain=domain,
            is_github_release=is_gh,
            github_repo="acme/demo" if is_gh else "",
        ),
        checksum=ChecksumInfo(
            algorithm=checksum_algo,
            value=checksum_val,
            strength="strong" if checksum_algo == "sha256" else "weak",
        ),
        upstream=UpstreamInfo(
            vendor="",
            channel="stable",
            policy_id="",
            commits_1y=commits_1y,
            popularity=1.25,
            num_votes=42,
            pkgbase_cluster_size=1,
        ),
        verification=VerificationState(
            ubuntu_2404=u2404,
            ubuntu_2604="pending",
            level="L3",
            verified_at="2026-12-26T14:59:06Z",
        ),
    )


def _wrap_dedup(rec: PackageRecord, *, in_dg: bool = False, in_ub: bool = False) -> DeduplicatedPackage:
    dummy_entry = CandidateEntry(
        entry_id=1,
        pkgbase=rec.source.pkgbase,
        rep_name=rec.source.pkgbase,
        popularity=rec.upstream.popularity,
        num_votes=rec.upstream.num_votes,
        has_maintainer=True,
        is_out_of_date=False,
        aur_version=rec.source.aur_version,
        srcinfo_version=rec.source.aur_version,
        commit_hash=rec.source.commit_hash,
        description=rec.summary,
        aur_website=rec.website,
        url=rec.source.url,
        scheme="https",
        domain=rec.source.domain,
        domain_category="github",
        is_github_release=rec.source.is_github_release,
        checks={rec.checksum.algorithm: rec.checksum.value},
        checksum_strength=rec.checksum.strength,
        probe_status="ok",
        parse_ok=True,
        package_raw=rec.raw_name,
        package_lower=rec.name,
        has_uppercase_pkg=False,
        deb_version=rec.version,
        deb_arch=rec.architecture,
        deb_maintainer="Acme",
        deb_homepage=rec.website,
        apt_sim_ok=(rec.verification.ubuntu_2404 == "apt_simulated_passed"),
        apt_fail_cat="",
        apt_simulated_at=1798290000,
        commits_1y=rec.upstream.commits_1y,
    )
    return DeduplicatedPackage(
        package_lower=rec.name,
        record=rec,
        representative=dummy_entry,
        all_pkgbases=(rec.source.pkgbase,),
        has_uppercase_raw=False,
        any_apt_passed=(rec.verification.ubuntu_2404 == "apt_simulated_passed"),
        in_debget_enabled=in_dg,
        in_debget_retired=False,
        in_ubuntu_official=in_ub,
        debget_github_alias_hits=(),
    )


def test_toml_roundtrip_sanitizes_newlines_and_escapes_quotes(tmp_path: Path):
    rec = _sample_record()
    text = dump_package_toml(rec)
    path = tmp_path / "demo-tool.toml"
    path.write_text(text, encoding="utf-8")
    loaded = load_package_toml(path)

    assert loaded.name == rec.name
    assert loaded.version == rec.version
    assert loaded.pretty_name == 'Demo "Tool"'
    assert "\n" not in loaded.summary
    assert loaded.checksum == rec.checksum
    assert loaded.source == rec.source


def test_policy_engine_golden_vendor_and_rejections():
    vp = VendorPolicy(
        policy_id="acme_demo",
        vendor="Acme Corp",
        package="acme-app",
        pkgbase="acme-app-bin",
        channel="stable",
        allowed_domains=("dl.acme.example",),
        allowed_architectures=("amd64",),
        pretty_name="Acme App",
    )
    engine = PolicyEngine(
        global_policy=GlobalPolicy(),
        vendor_policies={"acme-app": vp},
        blocked_packages={"com.qq.wecom.spark": "wine wrapper"},
        blocked_domains={"evil.example": "blocked"},
    )

    # 1. Golden candidate passes
    _, dec_gold = engine.evaluate(_wrap_dedup(_sample_record()))
    assert dec_gold.allowed is True
    assert dec_gold.tier == "golden"

    # 2. Vendor allowlist passes and enriches metadata
    rec_v, dec_v = engine.evaluate(
        _wrap_dedup(_sample_record(name="acme-app", pkgbase="acme-app-bin", domain="dl.acme.example", is_gh=False))
    )
    assert dec_v.allowed is True
    assert dec_v.tier == "vendor_approved"
    assert rec_v.upstream.vendor == "Acme Corp"
    assert rec_v.pretty_name == "Acme App"

    # 3. Vendor domain drift triggers hard rejection
    _, dec_drift = engine.evaluate(
        _wrap_dedup(_sample_record(name="acme-app", pkgbase="acme-app-bin", domain="rogue.example", is_gh=False))
    )
    assert dec_drift.allowed is False
    assert any("vendor_domain_drift" in r for r in dec_drift.reasons)

    # 4. Unstable nightly channel and high churn rejected
    _, dec_nightly = engine.evaluate(_wrap_dedup(_sample_record(pkgbase="demo-tool-nightly-bin")))
    assert dec_nightly.allowed is False
    assert any("unstable_channel_keyword" in r for r in dec_nightly.reasons)

    _, dec_churn = engine.evaluate(_wrap_dedup(_sample_record(commits_1y=400)))
    assert dec_churn.allowed is False
    assert any("high_churn_pkgbase" in r for r in dec_churn.reasons)

    # 5. Blocklist and deb-get overlap rejected
    _, dec_block = engine.evaluate(_wrap_dedup(_sample_record(name="com.qq.wecom.spark")))
    assert dec_block.allowed is False
    assert any("blocked_package" in r for r in dec_block.reasons)

    _, dec_overlap = engine.evaluate(_wrap_dedup(_sample_record(), in_dg=True))
    assert dec_overlap.allowed is False
    assert "overlap_debget_enabled" in dec_overlap.reasons
