"""Command-line interface for aur-to-deb-get."""

from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path
import sys

from .extract import extract_deb_sources
from .generate import export_deb_get_repository, export_json_index
from .generate.deb_get import load_debget_manifest_names
from .inspect import deduplicate_candidates
from .models import PackageRecord, dump_package_toml, load_package_toml
from .publish import validate_deb_get_repository
from .store import SqliteStore
from .sync import (
    compute_delta,
    load_aur_meta_gz,
    run_auto_sync_pipeline,
    sync_all_reference_indices,
)
from .verify import (
    PolicyEngine,
    fetch_ubuntu_cloud_image,
    verify_package_lifecycle,
    write_updated_toml,
)


def _load_optional_overlap_sets(
    debget_snapshot: Path | None,
    debget_manifest: Path | None,
    ubuntu_packages_json: Path | None,
) -> tuple[set[str], set[str], set[str], dict[str, list[str]]]:
    dg_enabled: set[str] = set()
    dg_retired: set[str] = set()
    dg_gh_repos: dict[str, list[str]] = {}
    ub_pkgs: set[str] = set()

    if debget_snapshot and debget_snapshot.is_file():
        snap = json.loads(debget_snapshot.read_text(encoding="utf-8"))
        dg_enabled = set(snap.get("enabled", []))
        dg_retired = set(snap.get("retired", []))
        dg_gh_repos = snap.get("github_repos", {})
    elif debget_manifest and debget_manifest.is_file():
        dg_enabled, dg_retired = load_debget_manifest_names(debget_manifest)

    if ubuntu_packages_json and ubuntu_packages_json.is_file():
        ub_pkgs = set(json.loads(ubuntu_packages_json.read_text(encoding="utf-8")))

    return dg_enabled, dg_retired, ub_pkgs, dg_gh_repos


def _evaluate_from_db(
    db_path: Path,
    policies_dir: Path,
    debget_snapshot: Path | None,
    debget_manifest: Path | None,
    ubuntu_packages_json: Path | None,
) -> tuple[dict, list[tuple[PackageRecord, object]]]:
    store = SqliteStore(db_path, read_only=True)
    overview = store.get_overview_stats()
    entries = store.load_active_parsed_entries()
    engine = PolicyEngine.from_dir(policies_dir)
    dg_en, dg_ret, ub_pkgs, dg_gh = _load_optional_overlap_sets(
        debget_snapshot, debget_manifest, ubuntu_packages_json
    )
    deduped = deduplicate_candidates(
        entries,
        debget_enabled=dg_en,
        debget_retired=dg_ret,
        ubuntu_packages=ub_pkgs,
        debget_github_repos=dg_gh,
        pinned_pkgbases=engine.pinned_pkgbases(),
    )
    evaluated = [engine.evaluate(item) for item in deduped]
    return overview, evaluated


def cmd_stats(args: argparse.Namespace) -> int:
    overview, evaluated = _evaluate_from_db(
        Path(args.db),
        Path(args.policies),
        Path(args.debget_snapshot) if args.debget_snapshot else None,
        Path(args.debget_manifest) if args.debget_manifest else None,
        Path(args.ubuntu_packages) if args.ubuntu_packages else None,
    )
    tier_counts = collections.Counter(dec.tier for _, dec in evaluated)
    reject_reasons = collections.Counter()
    warning_counts = collections.Counter()
    for _, dec in evaluated:
        for r in dec.reasons:
            reject_reasons[r.split(":", 1)[0]] += 1
        for w in dec.warnings:
            warning_counts[w.split(":", 1)[0]] += 1

    payload = {
        "database_overview": overview,
        "deduplicated_amd64_all_packages": len(evaluated),
        "policy_tiers": dict(tier_counts),
        "top_rejection_reasons": dict(reject_reasons.most_common(12)),
        "warning_summary": dict(warning_counts.most_common(10)),
    }
    print(json.dumps(payload, indent=2))
    return 0


def cmd_export_toml(args: argparse.Namespace) -> int:
    _, evaluated = _evaluate_from_db(
        Path(args.db),
        Path(args.policies),
        Path(args.debget_snapshot) if args.debget_snapshot else None,
        Path(args.debget_manifest) if args.debget_manifest else None,
        Path(args.ubuntu_packages) if args.ubuntu_packages else None,
    )
    allowed_tiers = set(args.tier.split(","))
    if "all" in allowed_tiers:
        allowed_tiers = {"vendor_approved", "golden", "standard"}

    selected: list[PackageRecord] = []
    for rec, dec in evaluated:
        if not dec.allowed or dec.tier not in allowed_tiers:
            continue
        if args.min_popularity > 0 and rec.upstream.popularity < args.min_popularity:
            continue
        if args.exclude_warnings and dec.warnings:
            continue
        selected.append(rec)
        if args.limit > 0 and len(selected) >= args.limit:
            break

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("*.toml"):
        old.unlink()

    for rec in selected:
        (out_dir / f"{rec.name}.toml").write_text(dump_package_toml(rec), encoding="utf-8")

    print(
        json.dumps(
            {
                "exported_toml_count": len(selected),
                "output_dir": str(out_dir.resolve()),
                "tiers": sorted(allowed_tiers),
            },
            indent=2,
        )
    )
    return 0


def _load_catalog_records(catalog_dir: Path) -> list[PackageRecord]:
    return [load_package_toml(p) for p in sorted(catalog_dir.glob("*.toml"))]


def cmd_generate_repo(args: argparse.Namespace) -> int:
    records = _load_catalog_records(Path(args.catalog))
    main_enabled: set[str] = set()
    if args.debget_manifest:
        main_enabled, _ = load_debget_manifest_names(Path(args.debget_manifest))

    report = export_deb_get_repository(
        records,
        Path(args.out),
        args.repo_url,
        debget_main_enabled=main_enabled,
        codenames=tuple(args.codenames.split(",")),
    )
    print(
        json.dumps(
            {
                "repo_url": report.repo_url,
                "output_dir": str(report.output_dir.resolve()),
                "exported_count": len(report.exported_packages),
                "skipped_count": len(report.skipped_packages),
                "skipped": [{"package": p, "reason": r} for p, r in report.skipped_packages],
            },
            indent=2,
        )
    )
    return 0


def cmd_export_json(args: argparse.Namespace) -> int:
    records = _load_catalog_records(Path(args.catalog))
    out = export_json_index(records, Path(args.out))
    print(json.dumps({"exported_count": len(records), "output_path": str(out.resolve())}, indent=2))
    return 0


def cmd_validate_repo(args: argparse.Namespace) -> int:
    main_enabled: set[str] = set()
    if args.debget_manifest:
        main_enabled, _ = load_debget_manifest_names(Path(args.debget_manifest))

    report = validate_deb_get_repository(
        Path(args.repo),
        debget_main_enabled=main_enabled,
        run_bash_syntax_check=(not args.skip_bash_check),
    )
    print(
        json.dumps(
            {
                "passed": report.passed,
                "checked_packages": report.checked_packages,
                "error_count": len(report.errors),
                "errors": list(report.errors),
            },
            indent=2,
        )
    )
    return 0 if report.passed else 1


def cmd_inspect_srcinfo(args: argparse.Namespace) -> int:
    text = Path(args.file).read_text(encoding="utf-8", errors="replace")
    sources = extract_deb_sources(text, x86_only=(not args.all_arches))
    payload = [
        {
            "pkgbase": s.pkgbase,
            "srcinfo_version": s.srcinfo_version,
            "src_slot": s.src_slot,
            "url": s.url,
            "domain": s.domain,
            "is_github_release": s.is_github_release,
            "github_repo": s.github_repo,
            "checksum_algorithm": s.strongest_checksum.algorithm,
            "checksum_strength": s.strongest_checksum.strength,
        }
        for s in sources
    ]
    print(json.dumps(payload, indent=2))
    return 0


def cmd_delta_plan(args: argparse.Namespace) -> int:
    import sqlite3

    with sqlite3.connect(f"file:{Path(args.db).resolve()}?mode=ro", uri=True) as conn:
        where_clause = "" if args.include_inactive else "WHERE has_maintainer = 1 AND is_out_of_date = 0"
        existing = {
            str(r[0]): int(r[1] or 0)
            for r in conn.execute(f"SELECT pkgbase, last_modified FROM aur_pkgbases {where_clause}")
        }
    fresh = load_aur_meta_gz(Path(args.meta_gz))
    delta = compute_delta(existing, fresh, active_only=(not args.include_inactive))
    print(
        json.dumps(
            {
                "added_count": len(delta.added),
                "updated_count": len(delta.updated),
                "removed_count": len(delta.removed),
                "unchanged_count": delta.unchanged_count,
                "sample_updated": list(delta.updated[:15]),
            },
            indent=2,
        )
    )
    return 0


def cmd_fetch_cloud_image(args: argparse.Namespace) -> int:
    img = fetch_ubuntu_cloud_image(Path(args.out_dir))
    print(json.dumps({"image_path": str(img.resolve()), "size_bytes": img.stat().st_size}, indent=2))
    return 0


def cmd_verify_package(args: argparse.Namespace) -> int:
    target = Path(args.toml)
    toml_files = sorted(target.glob("*.toml")) if target.is_dir() else [target]
    if not toml_files:
        print(json.dumps({"error": f"no TOML files found at {target}"}))
        return 1
    if len(toml_files) > 1 and args.prior_deb:
        print(json.dumps({"error": "--prior-deb can only be used when verifying a single TOML file"}))
        return 1

    reports = []
    all_passed = True
    for tf in toml_files:
        rec = load_package_toml(tf)
        rep = verify_package_lifecycle(
            rec,
            ubuntu_lists_dir=Path(args.ubuntu_lists),
            noble_list_path=Path(args.noble_list),
            work_cache_dir=Path(args.cache_dir),
            backend=args.backend,
            local_deb_path=Path(args.local_deb) if args.local_deb else None,
            prior_deb_path=Path(args.prior_deb) if args.prior_deb else None,
            base_cloud_image=Path(args.cloud_image) if args.cloud_image else None,
            container_image=args.container_image,
            container_runtime=args.container_runtime,
        )
        if args.update_toml:
            write_updated_toml(tf, rep.updated_record)
        if not rep.passed:
            all_passed = False

        item = {
            "package": rep.package_name,
            "version": rep.target_version,
            "passed": rep.passed,
            "achieved_level": rep.achieved_level,
            "backend": args.backend,
            "l1": {
                "passed": rep.l1.passed,
                "size_bytes": rep.l1.size_bytes,
                "algorithm": rep.l1.expected_algorithm,
                "sha256": rep.l1.sha256_digest,
                "maintainer_scripts": list(rep.l1.maintainer_scripts),
                "systemd_units": list(rep.l1.systemd_units),
            },
            "l3": {
                "passed": rep.l3.passed if rep.l3 else False,
                "dep_count": len(rep.l3.dep_relative_paths) if rep.l3 else 0,
            },
            "lifecycle": (
                {
                    "passed": rep.lifecycle.passed,
                    "level": rep.lifecycle.level,
                    "prior_version": rep.lifecycle.prior_version,
                    "install_ok": rep.lifecycle.install_ok,
                    "upgrade_ok": rep.lifecycle.upgrade_ok,
                    "purge_ok": rep.lifecycle.purge_ok,
                    "installed_state": rep.lifecycle.installed_state,
                    "purged_state": rep.lifecycle.purged_state,
                    "detected_binaries": list(rep.lifecycle.detected_binaries),
                    "detected_desktop_files": list(rep.lifecycle.detected_desktop_files),
                    "duration_sec": rep.lifecycle.duration_sec,
                    "verified_at": rep.lifecycle.verified_at,
                    **(
                        {"log_excerpt": rep.lifecycle.log_excerpt[-1500:]}
                        if not rep.lifecycle.passed
                        else {}
                    ),
                }
                if rep.lifecycle
                else None
            ),
            "errors": list(rep.errors),
            "warnings": list(rep.warnings),
        }
        reports.append(item)

    payload = {
        "total": len(reports),
        "passed_count": sum(1 for r in reports if r["passed"]),
        "failed_count": sum(1 for r in reports if not r["passed"]),
        "results": reports,
    }
    text = json.dumps(payload, indent=2)
    if args.report_out:
        out_p = Path(args.report_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if all_passed else 1


def cmd_sync_indices(args: argparse.Namespace) -> int:
    res = sync_all_reference_indices(
        Path(args.work_dir),
        ubuntu_keyring=Path(args.ubuntu_keyring) if args.ubuntu_keyring else None,
    )
    print(
        json.dumps(
            {
                "ubuntu_lists_dir": str(res.ubuntu_lists_dir.resolve()),
                "noble_list_path": str(res.noble_list_path.resolve()),
                "debget_manifest_path": str(res.debget_manifest_path.resolve()),
                "aur_meta_gz_path": str(res.aur_meta_gz_path.resolve()),
                "ubuntu_package_count": res.ubuntu_package_count,
                "debget_enabled_count": res.debget_enabled_count,
                "debget_retired_count": res.debget_retired_count,
            },
            indent=2,
        )
    )
    return 0


def cmd_auto_sync(args: argparse.Namespace) -> int:
    res = run_auto_sync_pipeline(
        catalog_dir=Path(args.catalog),
        repo_dir=Path(args.repo),
        reports_dir=Path(args.reports),
        policies_dir=Path(args.policies),
        work_dir=Path(args.work_dir),
        repo_url=args.repo_url,
        ubuntu_keyring=Path(args.ubuntu_keyring) if args.ubuntu_keyring else None,
        reuse_ubuntu_lists=Path(args.ubuntu_lists) if args.ubuntu_lists else None,
        reuse_noble_list=Path(args.noble_list) if args.noble_list else None,
        max_new_override=args.max_new,
        scan_top_override=args.scan_top,
        container_runtime=args.container_runtime,
        dry_run=args.dry_run,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["validation_passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aur-to-deb-get",
        description="Automated cross-distribution native .deb metadata sync engine.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_db_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--db", required=True, help="Path to SQLite scan database")
        p.add_argument("--policies", default="./policies", help="Path to policies directory")
        p.add_argument("--debget-snapshot", default=None, help="Path to debget_snapshot.json")
        p.add_argument("--debget-manifest", default=None, help="Path to official deb-get 01-main/manifest")
        p.add_argument("--ubuntu-packages", default=None, help="Path to ubuntu_packages.json")

    p_stats = sub.add_parser("stats", help="Summarize SQLite database and policy tier breakdown")
    add_db_args(p_stats)
    p_stats.set_defaults(func=cmd_stats)

    p_toml = sub.add_parser("export-toml", help="Export policy-admitted packages to declarative TOML files")
    add_db_args(p_toml)
    p_toml.add_argument("--out", required=True, help="Output directory for TOML catalog files")
    p_toml.add_argument(
        "--tier",
        default="vendor_approved,golden",
        help="Comma-separated tiers to export (vendor_approved,golden,standard,all)",
    )
    p_toml.add_argument("--min-popularity", type=float, default=0.0, help="Minimum AUR popularity filter")
    p_toml.add_argument("--limit", type=int, default=0, help="Maximum number of packages to export (0 = unlimited)")
    p_toml.add_argument("--exclude-warnings", action="store_true", help="Exclude records with policy warnings")
    p_toml.set_defaults(func=cmd_export_toml)

    p_repo = sub.add_parser("generate-repo", help="Generate a deb-get external repository from TOML catalog")
    p_repo.add_argument("--catalog", required=True, help="Input directory containing TOML package records")
    p_repo.add_argument("--out", required=True, help="Output repository directory")
    p_repo.add_argument("--repo-url", required=True, help="Public HTTPS base URL for the repository")
    p_repo.add_argument("--debget-manifest", default=None, help="Path to official deb-get 01-main/manifest")
    p_repo.add_argument("--codenames", default="noble", help="Comma-separated supported Ubuntu codenames")
    p_repo.set_defaults(func=cmd_generate_repo)

    p_json = sub.add_parser("export-json", help="Export JSON API index from TOML catalog")
    p_json.add_argument("--catalog", required=True, help="Input directory containing TOML package records")
    p_json.add_argument("--out", required=True, help="Output JSON file path")
    p_json.set_defaults(func=cmd_export_json)

    p_val = sub.add_parser("validate-repo", help="Validate generated deb-get external repository safety and integrity")
    p_val.add_argument("--repo", required=True, help="Path to generated deb-get repository directory")
    p_val.add_argument("--debget-manifest", default=None, help="Path to official deb-get 01-main/manifest")
    p_val.add_argument("--skip-bash-check", action="store_true", help="Skip bash -n syntax validation")
    p_val.set_defaults(func=cmd_validate_repo)

    p_src = sub.add_parser("inspect-srcinfo", help="Statically extract .deb sources from a .SRCINFO file")
    p_src.add_argument("file", help="Path to a .SRCINFO file")
    p_src.add_argument("--all-arches", action="store_true", help="Include non-x86_64 source slots")
    p_src.set_defaults(func=cmd_inspect_srcinfo)

    p_delta = sub.add_parser("delta-plan", help="Compute incremental AUR pkgbase delta against a fresh meta archive")
    p_delta.add_argument("--db", required=True, help="Path to existing SQLite scan database")
    p_delta.add_argument("--meta-gz", required=True, help="Path to fresh packages-meta-ext-v1.json.gz")
    p_delta.add_argument("--include-inactive", action="store_true", help="Include orphaned or out-of-date pkgbases")
    p_delta.set_defaults(func=cmd_delta_plan)

    p_img = sub.add_parser("fetch-cloud-image", help="Download and SHA-256 verify Ubuntu 24.04 minimal cloud image")
    p_img.add_argument("--out-dir", default="./data/images", help="Destination directory for cloud image cache")
    p_img.set_defaults(func=cmd_fetch_cloud_image)

    p_ver = sub.add_parser("verify-package", help="Run L1 -> L3 -> L4/L5 verification for TOML package file(s)")
    p_ver.add_argument("--toml", required=True, help="Path to a package .toml file or catalog directory")
    p_ver.add_argument("--ubuntu-lists", required=True, help="Path to GPG-verified Ubuntu Packages lists directory")
    p_ver.add_argument("--noble-list", required=True, help="Path to Ubuntu noble.list sources file")
    p_ver.add_argument("--cache-dir", default="./data/verify_cache", help="Cache directory for downloaded .deb and deps")
    p_ver.add_argument("--backend", choices=["container", "kvm"], default="container", help="Isolated L4/L5 execution backend")
    p_ver.add_argument("--cloud-image", default=None, help="Path to Ubuntu 24.04 cloud image (required for --backend kvm)")
    p_ver.add_argument("--local-deb", default=None, help="Optional pre-downloaded target .deb file")
    p_ver.add_argument("--prior-deb", default=None, help="Optional older version .deb to run L5 cross-version upgrade")
    p_ver.add_argument("--container-image", default="ubuntu:24.04", help="Container image for L1/L3/container-L4")
    p_ver.add_argument(
        "--container-runtime",
        choices=["auto", "podman", "docker"],
        default="auto",
        help="Container runtime for offline L1/L3/L4 execution",
    )
    p_ver.add_argument("--update-toml", action="store_true", help="Write updated verification status back to TOML file(s)")
    p_ver.add_argument("--report-out", default=None, help="Optional JSON report output file path")
    p_ver.set_defaults(func=cmd_verify_package)

    p_idx = sub.add_parser("sync-indices", help="Download and GPG-verify Ubuntu 24.04, deb-get, and AUR indices")
    p_idx.add_argument("--work-dir", default="./data/online", help="Working cache directory for synced indices")
    p_idx.add_argument("--ubuntu-keyring", default=None, help="Path to Ubuntu archive GPG keyring")
    p_idx.set_defaults(func=cmd_sync_indices)

    p_auto = sub.add_parser("auto-sync", help="Run unattended sync, auto-upgrade, auto-onboarding, and repo rebuild")
    p_auto.add_argument("--catalog", default="./catalog", help="Declarative TOML catalog directory")
    p_auto.add_argument("--repo", default="./repository", help="Generated deb-get external repository directory")
    p_auto.add_argument("--reports", default="./reports", help="Output directory for status and quarantine JSON")
    p_auto.add_argument("--policies", default="./policies", help="Policies directory")
    p_auto.add_argument("--work-dir", default="./data/auto_sync", help="Temporary working cache directory")
    p_auto.add_argument("--repo-url", required=True, help="Public HTTPS base URL for generated deb-get repository")
    p_auto.add_argument("--ubuntu-keyring", default=None, help="Optional Ubuntu archive GPG keyring path")
    p_auto.add_argument("--ubuntu-lists", default=None, help="Optional pre-verified Ubuntu lists directory to reuse")
    p_auto.add_argument("--noble-list", default=None, help="Optional pre-verified Ubuntu noble.list file to reuse")
    p_auto.add_argument("--max-new", type=int, default=None, help="Override max newly onboarded packages per run")
    p_auto.add_argument("--scan-top", type=int, default=None, help="Override top active AUR pkgbases scanned")
    p_auto.add_argument(
        "--container-runtime",
        choices=["auto", "podman", "docker"],
        default="auto",
        help="Container runtime (auto prefers podman, falls back to docker)",
    )
    p_auto.add_argument("--dry-run", action="store_true", help="Verify changes without writing catalog or repository")
    p_auto.set_defaults(func=cmd_auto_sync)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
