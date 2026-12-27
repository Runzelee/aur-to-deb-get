"""Unit tests for container runtime auto-detection and auto-approval drift guards."""

from pathlib import Path
from unittest import mock

import pytest

from aur_to_deb_get.extract import ExtractedDebSource
from aur_to_deb_get.models import ChecksumInfo, PackageRecord, SourceInfo
from aur_to_deb_get.sync import AutoApproveConfig, check_upgrade_drift
from aur_to_deb_get.verify import build_offline_container_cmd, detect_container_runtime


def _base_record() -> PackageRecord:
    return PackageRecord(
        name="sping",
        raw_name="sping",
        architecture="amd64",
        version="1.8.0-1",
        pretty_name="sping",
        summary="Modern ping",
        website="https://github.com/LambdaBytes/sping",
        source=SourceInfo(
            pkgbase="sping-rs-bin",
            aur_version="1.8.0-1",
            url="https://github.com/LambdaBytes/sping/releases/download/v1.8.0/sping_1.8.0-1_amd64.deb",
            domain="github.com",
            is_github_release=True,
            github_repo="lambdabytes/sping",
        ),
        checksum=ChecksumInfo(algorithm="sha256", value="a" * 64, strength="strong"),
    )


def _candidate_src(
    *,
    pkgbase: str = "sping-rs-bin",
    domain: str = "github.com",
    is_gh: bool = True,
    gh_repo: str = "lambdabytes/sping",
    algo: str = "sha256",
    digest: str = "b" * 64,
) -> ExtractedDebSource:
    strength = "strong" if algo == "sha256" else "weak"
    return ExtractedDebSource(
        pkgbase=pkgbase,
        srcinfo_version="1.9.0-1",
        description="Modern ping",
        website="https://github.com/LambdaBytes/sping",
        src_slot="_x86_64",
        alias="",
        url=f"https://{domain}/{gh_repo}/releases/download/v1.9.0/sping_1.9.0-1_amd64.deb",
        scheme="https",
        domain=domain,
        domain_category="github" if is_gh else "vendor_direct",
        is_github_release=is_gh,
        github_repo=gh_repo,
        checks={algo: digest},
        strongest_checksum=ChecksumInfo(algorithm=algo, value=digest, strength=strength),
        supports_x86_64_or_any=True,
        is_x86_slot=True,
    )


def test_check_upgrade_drift_allows_clean_bump_and_blocks_hijacks():
    old = _base_record()
    assert check_upgrade_drift(old, _candidate_src()) == []

    # GitHub repo hijack must trigger drift block
    drifts_repo = check_upgrade_drift(old, _candidate_src(gh_repo="attacker/sping"))
    assert any("github_repo_changed" in d for d in drifts_repo)

    # Leaving GitHub Releases must trigger drift block
    drifts_host = check_upgrade_drift(old, _candidate_src(domain="evil.example", is_gh=False, gh_repo=""))
    assert any("left_github_releases" in d for d in drifts_host)

    # Checksum downgrade must trigger drift block
    drifts_chk = check_upgrade_drift(old, _candidate_src(algo="sha1", digest="c" * 40))
    assert any("checksum_downgraded" in d for d in drifts_chk)


def test_build_offline_container_cmd_adapts_podman_vs_docker():
    with mock.patch("shutil.which", side_effect=lambda x: "/usr/bin/docker" if x == "docker" else None):
        assert detect_container_runtime("auto") == "docker"
        cmd = build_offline_container_cmd(
            image="ubuntu:24.04",
            mounts=["/tmp/a:/mnt:ro"],
            command=["bash", "-c", "true"],
            runtime="auto",
        )
        assert cmd[0] == "docker"
        assert "--http-proxy=false" not in cmd
        assert "--network" in cmd and "none" in cmd

    with mock.patch("shutil.which", side_effect=lambda x: "/usr/bin/podman" if x == "podman" else None):
        assert detect_container_runtime("auto") == "podman"
        cmd_p = build_offline_container_cmd(
            image="ubuntu:24.04",
            mounts=["/tmp/a:/mnt:ro"],
            command=["true"],
            runtime="auto",
        )
        assert cmd_p[0] == "podman"
        assert "--http-proxy=false" in cmd_p

    with mock.patch("shutil.which", return_value=None):
        with pytest.raises(RuntimeError):
            detect_container_runtime("auto")


def test_auto_approve_config_loads_global_policy():
    cfg = AutoApproveConfig.from_policies_dir(Path(__file__).resolve().parent.parent / "policies")
    assert cfg.enabled is True
    assert cfg.max_new_per_run == 10
    assert cfg.require_github_release is True
    assert cfg.disallow_new_systemd_units is True
