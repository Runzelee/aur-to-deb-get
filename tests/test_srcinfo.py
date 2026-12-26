"""Unit tests for static .SRCINFO parsing and .deb source extraction."""

from aur_to_deb_get.extract import extract_deb_sources, parse_srcinfo_global


SAMPLE_SRCINFO = """\
pkgbase = demo-app-bin
\tpkgdesc = Demo desktop app
\tpkgver = 2.4.1
\tpkgrel = 1
\turl = https://example.com/demo
\tarch = x86_64
\tarch = aarch64
\tsource_x86_64 = demo-2.4.1.deb::https://github.com/acme/demo/releases/download/v2.4.1/demo_amd64.deb
\tsource_x86_64 = https://example.com/extra.txt
\tsource_aarch64 = https://github.com/acme/demo/releases/download/v2.4.1/demo_arm64.deb
\tsha256sums_x86_64 = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
\tsha256sums_x86_64 = SKIP
\tsha256sums_aarch64 = ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff

pkgname = demo-app-bin
\tpkgdesc = Split package override should be ignored
"""


def test_parse_srcinfo_global_handles_empty_values_and_stops_at_pkgname():
    raw = "pkgbase = foo\n\tpkgdesc =\n\tarch = x86_64\npkgname = foo\n\tarch = i686\n"
    parsed = parse_srcinfo_global(raw)
    assert parsed["pkgbase"] == ["foo"]
    assert parsed["pkgdesc"] == [""]
    assert parsed["arch"] == ["x86_64"]


def test_extract_deb_sources_x86_only_and_checksums():
    items = extract_deb_sources(SAMPLE_SRCINFO, x86_only=True)
    assert len(items) == 1
    item = items[0]
    assert item.pkgbase == "demo-app-bin"
    assert item.srcinfo_version == "2.4.1-1"
    assert item.src_slot == "_x86_64"
    assert item.alias == "demo-2.4.1.deb"
    assert item.is_github_release is True
    assert item.github_repo == "acme/demo"
    assert item.strongest_checksum.algorithm == "sha256"
    assert item.strongest_checksum.strength == "strong"


def test_extract_deb_sources_skips_malformed_ipv6_urls():
    raw = """\
pkgbase = broken-url
\tpkgver = 1.0
\tpkgrel = 1
\tarch = x86_64
\tsource = https://[::1:bad]/app.deb
\tsource = https://example.com/good.deb
\tsha256sums = SKIP
\tsha256sums = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
"""
    items = extract_deb_sources(raw)
    assert len(items) == 1
    assert items[0].url == "https://example.com/good.deb"
