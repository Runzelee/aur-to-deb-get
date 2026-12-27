"""Unit tests for v0.3 L1 artifact hashing, L3 index parsing, and L4/L5 lifecycle parsers."""

import hashlib
from pathlib import Path
import subprocess

from aur_to_deb_get.models import ChecksumInfo, PackageRecord, SourceInfo
from aur_to_deb_get.verify import (
    build_guest_lifecycle_script,
    build_index_sha256_map,
    compute_file_digest,
    parse_lifecycle_output,
    verify_l1_artifact,
)


def _dummy_record(algo: str = "sha256", digest: str = "a" * 64) -> PackageRecord:
    return PackageRecord(
        name="demo-pkg",
        raw_name="demo-pkg",
        architecture="amd64",
        version="2.0.0-1",
        pretty_name="Demo Pkg",
        summary="Demo summary",
        website="https://example.com",
        source=SourceInfo(
            pkgbase="demo-pkg-bin",
            aur_version="2.0.0-1",
            url="https://github.com/acme/demo/releases/download/v2.0.0/demo.deb",
            domain="github.com",
            is_github_release=True,
            github_repo="acme/demo",
        ),
        checksum=ChecksumInfo(algorithm=algo, value=digest, strength="strong"),
    )


def test_compute_file_digest_supports_sha256_sha512_and_b2(tmp_path: Path):
    payload = b"aur-to-deb-get-v0.3-digest-test"
    f = tmp_path / "sample.bin"
    f.write_bytes(payload)

    assert compute_file_digest(f, "sha256") == hashlib.sha256(payload).hexdigest()
    assert compute_file_digest(f, "sha512") == hashlib.sha512(payload).hexdigest()
    assert compute_file_digest(f, "b2") == hashlib.blake2b(payload).hexdigest()


def test_verify_l1_artifact_rejects_non_ar_and_checksum_mismatch(tmp_path: Path):
    fake_deb = tmp_path / "fake.deb"
    fake_deb.write_bytes(b"<html>not a deb</html>")
    wrong_digest = "0" * 64

    res = verify_l1_artifact(
        _dummy_record(algo="sha256", digest=wrong_digest),
        cache_dir=tmp_path / "cache",
        local_deb_path=fake_deb,
    )
    assert res.passed is False
    assert any("not a valid Debian ar archive" in e for e in res.errors)
    assert any("checksum_mismatch" in e for e in res.errors)


def test_build_index_sha256_map_parses_ubuntu_packages_stanzas(tmp_path: Path):
    sha = "b" * 64
    (tmp_path / "noble_main_Packages").write_text(
        f"Package: zlib1g\nVersion: 1:1.3-1\nFilename: pool/main/z/zlib/zlib1g_1.3_amd64.deb\nSHA256: {sha}\n\n",
        encoding="utf-8",
    )
    sha_map, stanza_map = build_index_sha256_map(tmp_path)
    rel = "pool/main/z/zlib/zlib1g_1.3_amd64.deb"
    assert sha_map[rel] == sha
    assert "Package: zlib1g" in stanza_map[rel]


def test_build_guest_lifecycle_scripts_pass_bash_syntax_check(tmp_path: Path):
    s_l4 = build_guest_lifecycle_script(target_deb_name="target.deb")
    assert "-f='${Package}|${Version}|${Status}\\n'" in s_l4
    s_l5_kvm = build_guest_lifecycle_script(
        target_deb_name="target.deb",
        prior_deb_name="prior.deb",
        mount_device="/dev/vdc",
        redirect_tty="/dev/ttyS1",
        poweroff_at_end=True,
    )
    for name, text in (("l4.sh", s_l4), ("l5_kvm.sh", s_l5_kvm)):
        p = tmp_path / name
        p.write_text(text, encoding="utf-8")
        proc = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr


def test_parse_lifecycle_output_l4_pass_and_warnings():
    log = """\
__LIFECYCLE_BEGIN__
PRETTY_NAME="Ubuntu 24.04.1 LTS"
__META_PKG__=demo-pkg
__META_TARGET_VER__=2.0.0-1
__STEP_RC_INSTALL__=0
__STEP_LOG_BEGIN_INSTALL__
warning: update-desktop-database not found
Setting up demo-pkg (2.0.0-1) ...
__STEP_LOG_END_INSTALL__
__STATE_INSTALLED__=demo-pkg|2.0.0-1|install ok installed
__FILES_BEGIN__
/usr/bin/demo-pkg
/usr/share/applications/demo-pkg.desktop
/usr/lib/systemd/system/demo-pkg.service
__FILES_END__
__STEP_RC_PURGE__=0
__STEP_LOG_BEGIN_PURGE__
Purging configuration files for demo-pkg (2.0.0-1) ...
__STEP_LOG_END_PURGE__
__STATE_PURGED__=NOT_INSTALLED
__LIFECYCLE_DONE__
"""
    res = parse_lifecycle_output(
        log,
        backend="container",
        expected_package="demo-pkg",
        expected_target_version="2.0.0-1",
        is_upgrade=False,
        duration_sec=8.4,
    )
    assert res.passed is True
    assert res.level == "L4"
    assert res.install_ok is True
    assert res.upgrade_ok is None
    assert res.purge_ok is True
    assert res.detected_binaries == ("/usr/bin/demo-pkg",)
    assert res.detected_desktop_files == ("/usr/share/applications/demo-pkg.desktop",)
    assert res.detected_systemd_units == ("/usr/lib/systemd/system/demo-pkg.service",)
    assert any("update-desktop-database not found" in w for w in res.warnings)


def test_parse_lifecycle_output_l5_pass_and_failure_cases():
    l5_ok = """\
__LIFECYCLE_BEGIN__
__META_PKG__=demo-pkg
__META_PRIOR_VER__=1.9.0-1
__META_TARGET_VER__=2.0.0-1
__STEP_RC_PRIOR_INSTALL__=0
__STEP_LOG_BEGIN_PRIOR_INSTALL__
Setting up demo-pkg (1.9.0-1) ...
__STEP_LOG_END_PRIOR_INSTALL__
__STATE_PRIOR__=demo-pkg|1.9.0-1|install ok installed
__STEP_RC_UPGRADE__=0
__STEP_LOG_BEGIN_UPGRADE__
Setting up demo-pkg (2.0.0-1) ...
__STEP_LOG_END_UPGRADE__
__STATE_INSTALLED__=demo-pkg|2.0.0-1|install ok installed
__FILES_BEGIN__
/usr/bin/demo-pkg
__FILES_END__
__STEP_RC_PURGE__=0
__STEP_LOG_BEGIN_PURGE__
__STEP_LOG_END_PURGE__
__STATE_PURGED__=demo-pkg||unknown ok not-installed
__LIFECYCLE_DONE__
"""
    res_ok = parse_lifecycle_output(
        l5_ok,
        backend="kvm",
        expected_package="demo-pkg",
        expected_target_version="2.0.0-1",
        is_upgrade=True,
        duration_sec=45.2,
    )
    assert res_ok.passed is True
    assert res_ok.level == "L5"
    assert res_ok.prior_version == "1.9.0-1"
    assert res_ok.install_ok is True
    assert res_ok.upgrade_ok is True
    assert res_ok.purge_ok is True

    # Failure case: half-configured install + leftover config-files + truncated log
    bad_log = """\
__LIFECYCLE_BEGIN__
__STEP_RC_INSTALL__=100
__STATE_INSTALLED__=demo-pkg|2.0.0-1|install ok half-configured
__STEP_RC_PURGE__=0
__STATE_PURGED__=demo-pkg|2.0.0-1|deinstall ok config-files
"""
    res_bad = parse_lifecycle_output(
        bad_log,
        backend="container",
        expected_package="demo-pkg",
        expected_target_version="2.0.0-1",
        is_upgrade=False,
        duration_sec=4.0,
    )
    assert res_bad.passed is False
    assert res_bad.install_ok is False
    assert res_bad.purge_ok is False
    assert any("lifecycle_incomplete" in e for e in res_bad.errors)
