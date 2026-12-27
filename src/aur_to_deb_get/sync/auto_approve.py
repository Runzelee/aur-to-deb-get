"""Unattended auto-approval, upgrade verification, and quarantine engine for GitHub Actions."""

from __future__ import annotations

from dataclasses import dataclass, replace
import datetime as dt
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import urllib.request

from ..extract import ExtractedDebSource, extract_deb_sources
from ..generate import export_deb_get_repository, export_json_index
from ..generate.deb_get import load_debget_manifest_names
from ..inspect import DebControlMeta, parse_ar_header, parse_deb_control
from ..models import (
    PackageRecord,
    SourceInfo,
    UpstreamInfo,
    VerificationState,
    dump_package_toml,
    load_package_toml,
)
from ..publish import validate_deb_get_repository
from ..verify import PolicyEngine, verify_package_lifecycle
from ..verify.l1_artifact import download_artifact_https
from ..verify.runtime import build_offline_container_cmd
from .aur_sync import AurPackageBaseMeta, load_aur_meta_gz
from .online_indices import fetch_srcinfo_batch, sync_all_reference_indices

PROBE_USER_AGENT = "aur-to-deb-get/0.5 (auto-approve-probe)"
CONTENT_RANGE_TOTAL_RE = re.compile(r"/(\d+)\s*$")


@dataclass(frozen=True)
class AutoApproveConfig:
    """Guardrail parameters loaded from policies/global.toml [auto_approve]."""

    enabled: bool = True
    max_new_per_run: int = 10
    max_artifact_mb: int = 150
    scan_top_pkgbases: int = 1500
    require_github_release: bool = True
    require_strong_checksum: bool = True
    disallow_uppercase_package: bool = True
    disallow_retired_in_debget: bool = True
    disallow_new_systemd_units: bool = True
    block_on_new_maintainer_scripts: bool = True

    @classmethod
    def from_policies_dir(cls, policies_dir: Path) -> "AutoApproveConfig":
        gpath = policies_dir / "global.toml"
        if not gpath.is_file():
            return cls()
        sec = tomllib.loads(gpath.read_text(encoding="utf-8")).get("auto_approve", {})
        return cls(
            enabled=bool(sec.get("enabled", True)),
            max_new_per_run=int(sec.get("max_new_per_run", 10)),
            max_artifact_mb=int(sec.get("max_artifact_mb", 150)),
            scan_top_pkgbases=int(sec.get("scan_top_pkgbases", 1500)),
            require_github_release=bool(sec.get("require_github_release", True)),
            require_strong_checksum=bool(sec.get("require_strong_checksum", True)),
            disallow_uppercase_package=bool(sec.get("disallow_uppercase_package", True)),
            disallow_retired_in_debget=bool(sec.get("disallow_retired_in_debget", True)),
            disallow_new_systemd_units=bool(sec.get("disallow_new_systemd_units", True)),
            block_on_new_maintainer_scripts=bool(sec.get("block_on_new_maintainer_scripts", True)),
        )


@dataclass(frozen=True)
class ProbeHeaderResult:
    """Lightweight Range-probe result for reading remote .deb control metadata."""

    ok: bool
    control: DebControlMeta | None = None
    total_size_bytes: int | None = None
    error: str = ""


def probe_remote_deb_control(
    url: str,
    *,
    container_image: str = "ubuntu:24.04",
    container_runtime: str = "auto",
) -> ProbeHeaderResult:
    """Fetch only the initial Range prefix of an HTTPS .deb and parse dpkg-deb -f inside container."""
    if not url.startswith("https://"):
        return ProbeHeaderResult(ok=False, error="non_https_url")

    for limit in (262_144, 1_048_576):
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": PROBE_USER_AGENT,
                "Range": f"bytes=0-{limit - 1}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                cr = resp.headers.get("Content-Range") or ""
                cl = resp.headers.get("Content-Length") or ""
                total_sz: int | None = None
                m = CONTENT_RANGE_TOTAL_RE.search(cr)
                if m:
                    total_sz = int(m.group(1))
                elif cl.isdigit():
                    total_sz = int(cl)
                data = resp.read(limit)
        except Exception as exc:
            return ProbeHeaderResult(ok=False, error=f"http_error:{type(exc).__name__}")

        ar = parse_ar_header(data)
        if not ar.is_valid_ar:
            return ProbeHeaderResult(ok=False, total_size_bytes=total_sz, error="not_deb_magic")

        with tempfile.TemporaryDirectory(prefix="aur_probe_ctl_") as td:
            deb_file = Path(td) / "probe.deb"
            deb_file.write_bytes(data)
            proc = subprocess.run(
                build_offline_container_cmd(
                    image=container_image,
                    mounts=[f"{deb_file}:/probe.deb:ro"],
                    command=["dpkg-deb", "-f", "/probe.deb"],
                    runtime=container_runtime,
                ),
                capture_output=True,
                timeout=60,
            )
            if proc.returncode == 0:
                ctl = parse_deb_control((proc.stdout or b"").decode("utf-8", errors="replace"))
                return ProbeHeaderResult(ok=True, control=ctl, total_size_bytes=total_sz)
    return ProbeHeaderResult(ok=False, error="control_truncated_or_invalid")


def check_upgrade_drift(existing: PackageRecord, candidate_src: ExtractedDebSource) -> list[str]:
    """Detect security-relevant upstream identity drift on an already admitted package."""
    drifts: list[str] = []
    if candidate_src.pkgbase != existing.source.pkgbase:
        drifts.append(f"pkgbase_changed:{existing.source.pkgbase}->{candidate_src.pkgbase}")
    if existing.source.is_github_release:
        if not candidate_src.is_github_release:
            drifts.append("left_github_releases")
        elif candidate_src.github_repo != existing.source.github_repo:
            drifts.append(
                f"github_repo_changed:{existing.source.github_repo}->{candidate_src.github_repo}"
            )
    else:
        if candidate_src.domain.lower() != existing.source.domain.lower():
            drifts.append(f"domain_changed:{existing.source.domain}->{candidate_src.domain}")
    if not candidate_src.strongest_checksum.is_valid_strong():
        drifts.append(f"checksum_downgraded:{candidate_src.strongest_checksum.strength}")
    return drifts


def _has_unstable_keyword(pkgbase: str, keywords: tuple[str, ...]) -> bool:
    pb = pkgbase.lower()
    for kw in keywords:
        if kw and (pb.endswith(f"-{kw}") or f"-{kw}-" in pb):
            return True
    return False


def _pick_single_deb_source(srcinfo_text: str) -> ExtractedDebSource | None:
    sources = extract_deb_sources(srcinfo_text, x86_only=True)
    https_strong = [
        s for s in sources if s.scheme == "https" and s.strongest_checksum.is_valid_strong()
    ]
    if len(https_strong) == 1:
        return https_strong[0]
    if len(https_strong) > 1:
        # Prefer explicit _x86_64 slot if unique
        x86_slots = [s for s in https_strong if s.src_slot == "_x86_64"]
        if len(x86_slots) == 1:
            return x86_slots[0]
    return None


def _build_candidate_record(
    *,
    meta: AurPackageBaseMeta,
    src: ExtractedDebSource,
    ctl: DebControlMeta,
    commit_hash: str,
    existing: PackageRecord | None = None,
) -> PackageRecord:
    website = (
        (existing.website if existing else "")
        or (src.website if src.website.startswith(("https://", "http://")) else "")
        or (ctl.homepage if ctl.homepage.startswith(("https://", "http://")) else "")
        or (f"https://github.com/{src.github_repo}" if src.github_repo else f"https://{src.domain}")
    )
    pretty = (existing.pretty_name if existing else "") or ctl.package_raw or src.pkgbase.removesuffix("-bin")
    summary = " ".join((src.description or ctl.description_summary or pretty).split())[:240]
    return PackageRecord(
        name=ctl.package_lower,
        raw_name=ctl.package_raw or ctl.package_lower,
        architecture=ctl.architecture,
        version=ctl.version,
        pretty_name=pretty,
        summary=summary,
        website=website,
        source=SourceInfo(
            provider="aur",
            pkgbase=src.pkgbase,
            aur_version=meta.version or src.srcinfo_version,
            commit_hash=commit_hash,
            source_type="deb",
            url=src.url,
            domain=src.domain,
            is_github_release=src.is_github_release,
            github_repo=src.github_repo,
        ),
        checksum=src.strongest_checksum,
        upstream=UpstreamInfo(
            vendor=(existing.upstream.vendor if existing else ""),
            channel=(existing.upstream.channel if existing else "stable"),
            policy_id=(existing.upstream.policy_id if existing else ""),
            commits_1y=(existing.upstream.commits_1y if existing else 0),
            popularity=meta.popularity,
            num_votes=meta.num_votes,
            pkgbase_cluster_size=1,
        ),
        verification=VerificationState(
            ubuntu_2404="pending",
            ubuntu_2604=(existing.verification.ubuntu_2604 if existing else "pending"),
            level="L0",
            verified_at="",
        ),
    )


def run_auto_sync_pipeline(
    *,
    catalog_dir: Path,
    repo_dir: Path,
    reports_dir: Path,
    policies_dir: Path,
    work_dir: Path,
    repo_url: str,
    ubuntu_keyring: Path | None = None,
    reuse_ubuntu_lists: Path | None = None,
    reuse_noble_list: Path | None = None,
    max_new_override: int | None = None,
    scan_top_override: int | None = None,
    container_runtime: str = "auto",
    dry_run: bool = False,
) -> dict:
    """Execute end-to-end unattended sync, auto-upgrade, auto-onboarding, repo rebuild, and audit."""
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    catalog_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = work_dir / "verify_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)

    engine = PolicyEngine.from_dir(policies_dir)
    auto_cfg = AutoApproveConfig.from_policies_dir(policies_dir)
    max_new = auto_cfg.max_new_per_run if max_new_override is None else max_new_override
    scan_top = auto_cfg.scan_top_pkgbases if scan_top_override is None else scan_top_override
    max_bytes = auto_cfg.max_artifact_mb * 1024 * 1024

    indices = sync_all_reference_indices(
        work_dir,
        ubuntu_keyring=ubuntu_keyring,
        reuse_ubuntu_lists_dir=reuse_ubuntu_lists,
        reuse_noble_list=reuse_noble_list,
    )
    dg_enabled, dg_retired = load_debget_manifest_names(indices.debget_manifest_path)
    ubuntu_pkgs = set(json.loads(indices.ubuntu_packages_path.read_text(encoding="utf-8")))
    all_aur_bases = load_aur_meta_gz(indices.aur_meta_gz_path)
    aur_map = {b.pkgbase: b for b in all_aur_bases}

    # Load currently published catalog records
    existing_records: dict[str, PackageRecord] = {}
    for tf in sorted(catalog_dir.glob("*.toml")):
        rec = load_package_toml(tf)
        existing_records[rec.name] = rec
    existing_pkgbases = {r.source.pkgbase for r in existing_records.values()}

    # Build target pkgbase list for shallow Git .SRCINFO fetch
    top_active = [
        b.pkgbase
        for b in all_aur_bases
        if b.has_maintainer and not b.is_out_of_date
    ][:scan_top]
    fetch_targets = list(
        dict.fromkeys(
            list(existing_pkgbases)
            + list(engine.pinned_pkgbases().values())
            + (top_active if (auto_cfg.enabled and max_new > 0) else [])
        )
    )
    srcinfo_map = fetch_srcinfo_batch(fetch_targets)

    upgraded: list[dict] = []
    onboarded: list[dict] = []
    quarantined: list[dict] = []
    unchanged_count = 0
    retired_overlap_removed: list[str] = []

    # Phase 1: check and auto-upgrade existing catalog entries
    for pkg_name, old_rec in sorted(existing_records.items()):
        # Drop package if deb-get 01-main or Ubuntu official now provides it
        if pkg_name in dg_enabled or pkg_name in ubuntu_pkgs:
            if not dry_run:
                (catalog_dir / f"{pkg_name}.toml").unlink(missing_ok=True)
            existing_records.pop(pkg_name, None)
            retired_overlap_removed.append(pkg_name)
            continue

        pb = old_rec.source.pkgbase
        meta = aur_map.get(pb)
        if meta is None or not meta.has_maintainer or meta.is_out_of_date:
            quarantined.append(
                {
                    "package": pkg_name,
                    "pkgbase": pb,
                    "action": "upgrade_check",
                    "reason": "upstream_orphaned_or_out_of_date",
                    "kept_version": old_rec.version,
                }
            )
            continue

        fetched = srcinfo_map.get(pb)
        if not fetched:
            continue
        src_text, commit_hash = fetched
        src = _pick_single_deb_source(src_text)
        if src is None:
            quarantined.append(
                {
                    "package": pkg_name,
                    "pkgbase": pb,
                    "action": "upgrade_check",
                    "reason": "no_unique_strong_https_deb_source",
                    "kept_version": old_rec.version,
                }
            )
            continue

        # No upstream change: fast skip
        if (
            src.url == old_rec.source.url
            and src.strongest_checksum.value == old_rec.checksum.value
            and (meta.version == old_rec.source.aur_version or not old_rec.source.aur_version)
        ):
            unchanged_count += 1
            continue

        # Drift guard
        drifts = check_upgrade_drift(old_rec, src)
        vp = engine.vendor_policies.get(pkg_name)
        if vp is not None and vp.allowed_domains and src.domain.lower() not in vp.allowed_domains:
            drifts.append(f"vendor_domain_not_allowed:{src.domain}")
        if drifts:
            quarantined.append(
                {
                    "package": pkg_name,
                    "pkgbase": pb,
                    "action": "upgrade_blocked",
                    "reason": "; ".join(drifts),
                    "kept_version": old_rec.version,
                    "candidate_url": src.url,
                }
            )
            continue

        probe = probe_remote_deb_control(src.url, container_runtime=container_runtime)
        if not probe.ok or probe.control is None:
            quarantined.append(
                {
                    "package": pkg_name,
                    "pkgbase": pb,
                    "action": "upgrade_probe_failed",
                    "reason": probe.error,
                    "kept_version": old_rec.version,
                }
            )
            continue
        if probe.control.package_lower != old_rec.name or probe.control.architecture != old_rec.architecture:
            quarantined.append(
                {
                    "package": pkg_name,
                    "pkgbase": pb,
                    "action": "upgrade_identity_drift",
                    "reason": f"control mismatch: {probe.control.package_lower}/{probe.control.architecture}",
                    "kept_version": old_rec.version,
                }
            )
            continue
        if probe.total_size_bytes and probe.total_size_bytes > max_bytes:
            quarantined.append(
                {
                    "package": pkg_name,
                    "pkgbase": pb,
                    "action": "upgrade_size_exceeded",
                    "reason": f"size={probe.total_size_bytes} > {max_bytes}",
                    "kept_version": old_rec.version,
                }
            )
            continue

        new_rec = _build_candidate_record(
            meta=meta,
            src=src,
            ctl=probe.control,
            commit_hash=commit_hash,
            existing=old_rec,
        )

        # Best-effort download of prior artifact for L5 cross-version upgrade test
        prior_deb_path: Path | None = None
        if old_rec.source.url.startswith("https://") and old_rec.checksum.is_valid_strong():
            try:
                safe_old = re.sub(r"[^a-zA-Z0-9.+_-]", "_", old_rec.version)
                p_dest = cache_dir / "artifacts" / f"{old_rec.name}_{safe_old}_{old_rec.architecture}.deb"
                prior_deb_path, _, _, _ = download_artifact_https(
                    old_rec.source.url,
                    p_dest,
                    expected_algorithm=old_rec.checksum.algorithm,
                    expected_digest=old_rec.checksum.value,
                )
            except Exception:
                prior_deb_path = None

        rep = verify_package_lifecycle(
            new_rec,
            ubuntu_lists_dir=indices.ubuntu_lists_dir,
            noble_list_path=indices.noble_list_path,
            work_cache_dir=cache_dir,
            backend="container",
            prior_deb_path=prior_deb_path,
            container_runtime=container_runtime,
        )
        # Reclaim disk space immediately after each package verification
        if rep.l1.deb_path is not None:
            rep.l1.deb_path.unlink(missing_ok=True)
        if prior_deb_path is not None:
            prior_deb_path.unlink(missing_ok=True)
        print(
            f"[auto-sync] upgrade {pkg_name} {old_rec.version}->{new_rec.version}: "
            f"passed={rep.passed} level={rep.achieved_level}",
            file=sys.stderr,
            flush=True,
        )
        if not rep.passed:
            quarantined.append(
                {
                    "package": pkg_name,
                    "pkgbase": pb,
                    "action": "upgrade_verify_failed",
                    "reason": "; ".join(rep.errors),
                    "kept_version": old_rec.version,
                    "candidate_version": new_rec.version,
                }
            )
            continue

        existing_records[pkg_name] = rep.updated_record
        if not dry_run:
            (catalog_dir / f"{pkg_name}.toml").write_text(
                dump_package_toml(rep.updated_record),
                encoding="utf-8",
            )
        upgraded.append(
            {
                "package": pkg_name,
                "pkgbase": pb,
                "old_version": old_rec.version,
                "new_version": rep.updated_record.version,
                "level": rep.achieved_level,
            }
        )

    # Phase 2: auto-onboard new qualifying golden candidates up to max_new
    if auto_cfg.enabled and max_new > 0:
        for pb in top_active:
            if len(onboarded) >= max_new:
                break
            if pb in existing_pkgbases:
                continue
            if _has_unstable_keyword(pb, engine.global_policy.exclude_unstable_pkgbase_keywords):
                continue

            meta = aur_map.get(pb)
            fetched = srcinfo_map.get(pb)
            if meta is None or fetched is None:
                continue
            src_text, commit_hash = fetched
            src = _pick_single_deb_source(src_text)
            if src is None:
                continue
            if auto_cfg.require_github_release and not src.is_github_release:
                continue
            if src.domain.lower() in engine.blocked_domains:
                continue

            probe = probe_remote_deb_control(src.url, container_runtime=container_runtime)
            if not probe.ok or probe.control is None:
                continue
            ctl = probe.control
            if not ctl.is_valid_package_name:
                continue
            if auto_cfg.disallow_uppercase_package and ctl.has_uppercase:
                continue
            if ctl.architecture not in engine.global_policy.allowed_architectures:
                continue
            pkg_low = ctl.package_lower
            if (
                pkg_low in existing_records
                or pkg_low in dg_enabled
                or pkg_low in ubuntu_pkgs
                or pkg_low in engine.blocked_packages
            ):
                continue
            if auto_cfg.disallow_retired_in_debget and pkg_low in dg_retired:
                continue
            if probe.total_size_bytes and probe.total_size_bytes > max_bytes:
                continue

            cand_rec = _build_candidate_record(
                meta=meta,
                src=src,
                ctl=ctl,
                commit_hash=commit_hash,
            )
            if cand_rec.validate():
                continue

            rep = verify_package_lifecycle(
                cand_rec,
                ubuntu_lists_dir=indices.ubuntu_lists_dir,
                noble_list_path=indices.noble_list_path,
                work_cache_dir=cache_dir,
                backend="container",
                container_runtime=container_runtime,
            )
            # Reclaim downloaded .deb payload immediately to bound runner disk usage
            if rep.l1.deb_path is not None:
                rep.l1.deb_path.unlink(missing_ok=True)
            print(
                f"[auto-sync] onboard {pkg_low} {cand_rec.version} ({pb}): "
                f"passed={rep.passed} level={rep.achieved_level}",
                file=sys.stderr,
                flush=True,
            )
            if not rep.passed:
                continue
            if auto_cfg.disallow_new_systemd_units and rep.l1.systemd_units:
                quarantined.append(
                    {
                        "package": pkg_low,
                        "pkgbase": pb,
                        "action": "onboard_deferred_systemd",
                        "reason": f"contains systemd units: {','.join(rep.l1.systemd_units)}",
                        "candidate_version": cand_rec.version,
                    }
                )
                continue

            existing_records[pkg_low] = rep.updated_record
            existing_pkgbases.add(pb)
            if not dry_run:
                (catalog_dir / f"{pkg_low}.toml").write_text(
                    dump_package_toml(rep.updated_record),
                    encoding="utf-8",
                )
            onboarded.append(
                {
                    "package": pkg_low,
                    "pkgbase": pb,
                    "version": rep.updated_record.version,
                    "level": rep.achieved_level,
                    "github_repo": src.github_repo,
                }
            )

    # Phase 3: regenerate external deb-get repository + JSON API + strict pre-publish validation
    final_records = list(existing_records.values())
    val_passed = True
    val_errors: list[str] = []
    exported_count = len(final_records)

    if not dry_run:
        export_rep = export_deb_get_repository(
            final_records,
            repo_dir,
            repo_url,
            debget_main_enabled=dg_enabled,
        )
        exported_count = len(export_rep.exported_packages)
        export_json_index(final_records, repo_dir / "index.json", generated_at_utc=now_iso)
        val = validate_deb_get_repository(repo_dir, debget_main_enabled=dg_enabled)
        val_passed = val.passed
        val_errors = list(val.errors)

    status_payload = {
        "generated_at_utc": now_iso,
        "dry_run": dry_run,
        "repo_url": repo_url,
        "catalog_count": len(final_records),
        "exported_repo_count": exported_count,
        "validation_passed": val_passed,
        "validation_errors": val_errors,
        "unchanged_count": unchanged_count,
        "upgraded_count": len(upgraded),
        "onboarded_count": len(onboarded),
        "quarantined_count": len(quarantined),
        "retired_overlap_removed": retired_overlap_removed,
        "upgraded": upgraded,
        "onboarded": onboarded,
    }
    if not dry_run:
        (reports_dir / "status.json").write_text(
            json.dumps(status_payload, ensure_ascii=True, indent=2) + "\n",
            encoding="utf-8",
        )
        (reports_dir / "quarantine.json").write_text(
            json.dumps({"updated_at_utc": now_iso, "items": quarantined}, ensure_ascii=True, indent=2) + "\n",
            encoding="utf-8",
        )

    return status_payload
