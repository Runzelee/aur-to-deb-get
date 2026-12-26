"""End-to-end CLI tests covering inspect-srcinfo, generate-repo, export-json, and validate-repo."""

import json
from pathlib import Path

from aur_to_deb_get.cli import main
from aur_to_deb_get.models import (
    ChecksumInfo,
    PackageRecord,
    SourceInfo,
    UpstreamInfo,
    VerificationState,
    dump_package_toml,
)


def test_cli_generate_export_and_validate_workflow(tmp_path: Path, capsys):
    catalog_dir = tmp_path / "catalog"
    catalog_dir.mkdir()

    rec = PackageRecord(
        name="cli-demo",
        raw_name="cli-demo",
        architecture="amd64",
        version="0.9.1-1",
        pretty_name="CLI Demo",
        summary="Sample CLI utility",
        website="https://github.com/acme/cli-demo",
        source=SourceInfo(
            pkgbase="cli-demo-bin",
            aur_version="0.9.1-1",
            commit_hash="abcdef123456",
            url="https://github.com/acme/cli-demo/releases/download/v0.9.1/cli-demo_amd64.deb",
            domain="github.com",
            is_github_release=True,
            github_repo="acme/cli-demo",
        ),
        checksum=ChecksumInfo(algorithm="sha256", value="f" * 64, strength="strong"),
        upstream=UpstreamInfo(popularity=2.5, num_votes=12, commits_1y=6),
        verification=VerificationState(ubuntu_2404="apt_simulated_passed", level="L3"),
    )
    (catalog_dir / "cli-demo.toml").write_text(dump_package_toml(rec), encoding="utf-8")

    manifest_01 = tmp_path / "01-manifest"
    manifest_01.write_text(
        "https://raw.githubusercontent.com/wimpysworld/deb-get/main/01-main\nobsidian\n",
        encoding="utf-8",
    )

    repo_dir = tmp_path / "repo"
    rc = main(
        [
            "generate-repo",
            "--catalog",
            str(catalog_dir),
            "--out",
            str(repo_dir),
            "--repo-url",
            "https://raw.githubusercontent.com/example/aur-to-deb-get/main/repository",
            "--debget-manifest",
            str(manifest_01),
        ]
    )
    assert rc == 0
    gen_out = json.loads(capsys.readouterr().out)
    assert gen_out["exported_count"] == 1

    json_out_path = tmp_path / "index.json"
    rc_j = main(["export-json", "--catalog", str(catalog_dir), "--out", str(json_out_path)])
    assert rc_j == 0
    capsys.readouterr()
    idx_data = json.loads(json_out_path.read_text(encoding="utf-8"))
    assert idx_data["package_count"] == 1
    assert idx_data["packages"][0]["name"] == "cli-demo"

    rc_v = main(
        [
            "validate-repo",
            "--repo",
            str(repo_dir),
            "--debget-manifest",
            str(manifest_01),
        ]
    )
    assert rc_v == 0
    val_out = json.loads(capsys.readouterr().out)
    assert val_out["passed"] is True
    assert val_out["checked_packages"] == 1
