"""Unit tests for .deb header parsing, control normalization, and deduplication."""

from aur_to_deb_get.inspect import (
    deduplicate_candidates,
    parse_ar_header,
    parse_deb_control,
    versions_diverge,
)
from aur_to_deb_get.store import CandidateEntry


def _make_ar_member(name: str, payload: bytes) -> bytes:
    hdr = (
        f"{name:<16}"
        f"{'0':<12}"
        f"{'0':<6}"
        f"{'0':<6}"
        f"{'100644':<8}"
        f"{len(payload):<10}"
        "`\n"
    ).encode("ascii")
    pad = b"\n" if len(payload) % 2 == 1 else b""
    return hdr + payload + pad


def test_parse_ar_header_valid_and_invalid():
    ar = (
        b"!<arch>\n"
        + _make_ar_member("debian-binary", b"2.0\n")
        + _make_ar_member("control.tar.zst", b"12345")
        + _make_ar_member("data.tar.xz", b"abcdef")
    )
    summary = parse_ar_header(ar)
    assert summary.is_valid_ar is True
    assert summary.control_member == "control.tar.zst"
    assert summary.data_member == "data.tar.xz"
    assert summary.control_end_offset is not None

    bad = parse_ar_header(b"<!DOCTYPE html><html></html>")
    assert bad.is_valid_ar is False


def test_parse_deb_control_uppercase_and_multiline_fields():
    raw = """\
Package: FlClash
Version: 0.9.7+2026122018
Architecture: amd64
Maintainer: Example Maintainer <dev@example.com>
Description: Multi-platform proxy client
 Extended description line
"""
    meta = parse_deb_control(raw)
    assert meta.package_raw == "FlClash"
    assert meta.package_lower == "flclash"
    assert meta.has_uppercase is True
    assert meta.is_valid_package_name is True
    assert meta.description_summary == "Multi-platform proxy client"
    assert versions_diverge("12.1.2.29183-1", "12.1.2.29182.AK.preread.sw") is True
    assert versions_diverge("3.2.36-1", "3.2.36-55723") is False


def test_deduplicate_candidates_respects_pinned_pkgbase_and_overlaps():
    sha_a = "a" * 64
    sha_b = "b" * 64

    def make_entry(eid: int, pkgbase: str, pop: float, sha: str, apt_ok: bool) -> CandidateEntry:
        return CandidateEntry(
            entry_id=eid,
            pkgbase=pkgbase,
            rep_name=pkgbase,
            popularity=pop,
            num_votes=10,
            has_maintainer=True,
            is_out_of_date=False,
            aur_version="1.0-1",
            srcinfo_version="1.0-1",
            commit_hash="deadbeef",
            description="Sample tool",
            aur_website="https://example.com",
            url=f"https://github.com/acme/{pkgbase}/releases/download/v1.0/app.deb",
            scheme="https",
            domain="github.com",
            domain_category="github",
            is_github_release=True,
            checks={"sha256": sha},
            checksum_strength="strong",
            probe_status="ok",
            parse_ok=True,
            package_raw="sample-app",
            package_lower="sample-app",
            has_uppercase_pkg=False,
            deb_version="1.0.0",
            deb_arch="amd64",
            deb_maintainer="Acme",
            deb_homepage="https://example.com",
            apt_sim_ok=apt_ok,
            apt_fail_cat="",
            apt_simulated_at=1798290000,
            commits_1y=5,
        )

    entries = [
        make_entry(1, "sample-app-beta-bin", 5.0, sha_a, True),
        make_entry(2, "sample-app-bin", 1.0, sha_b, True),
    ]
    deduped = deduplicate_candidates(
        entries,
        debget_enabled=set(),
        debget_retired={"sample-app"},
        ubuntu_packages=set(),
        pinned_pkgbases={"sample-app": "sample-app-bin"},
    )
    assert len(deduped) == 1
    item = deduped[0]
    assert item.record.source.pkgbase == "sample-app-bin"
    assert item.all_pkgbases == ("sample-app-beta-bin", "sample-app-bin")
    assert item.in_debget_retired is True
    assert item.record.upstream.pkgbase_cluster_size == 2
