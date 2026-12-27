"""End-to-end L1 -> L3 -> L4/L5 verification pipeline orchestrator."""

from __future__ import annotations

from dataclasses import dataclass, replace
import datetime as dt
from pathlib import Path
import shutil
import tempfile

from ..models import PackageRecord, VerificationState, dump_package_toml
from .l1_artifact import ArtifactInspection, verify_l1_artifact
from .l3_apt import AptSimulationResult, prepare_offline_dep_repo, simulate_deb_in_container
from .l4_runner import LifecycleResult, run_container_lifecycle, run_kvm_lifecycle


@dataclass(frozen=True)
class PackageVerificationReport:
    """Aggregated report across L1, L3, and L4/L5 verification stages."""

    package_name: str
    target_version: str
    passed: bool
    achieved_level: str  # L0 / L1 / L3 / L4 / L5
    updated_record: PackageRecord
    l1: ArtifactInspection
    l3: AptSimulationResult | None
    lifecycle: LifecycleResult | None
    errors: tuple[str, ...]
    warnings: tuple[str, ...]


def verify_package_lifecycle(
    record: PackageRecord,
    *,
    ubuntu_lists_dir: Path,
    noble_list_path: Path,
    work_cache_dir: Path,
    backend: str = "container",
    local_deb_path: Path | None = None,
    prior_deb_path: Path | None = None,
    base_cloud_image: Path | None = None,
    container_image: str = "ubuntu:24.04",
    container_runtime: str = "auto",
    require_strong_checksum: bool = True,
) -> PackageVerificationReport:
    """Run L1 (download+hash+static audit) -> L3 (APT dry-run+offline deps) -> L4/L5 lifecycle."""
    if backend not in ("container", "kvm"):
        raise ValueError(f"unsupported lifecycle backend: {backend!r}")
    if backend == "kvm" and base_cloud_image is None:
        raise ValueError("base_cloud_image is required when backend='kvm'")

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    artifacts_dir = work_cache_dir / "artifacts"
    dep_cache_dir = work_cache_dir / "ubuntu_deps"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    dep_cache_dir.mkdir(parents=True, exist_ok=True)

    errors: list[str] = []
    warnings: list[str] = []

    # Stage L1: full download, strong digest verification, and static .deb audit
    l1 = verify_l1_artifact(
        record,
        artifacts_dir,
        local_deb_path=local_deb_path,
        require_strong_checksum=require_strong_checksum,
        container_image=container_image,
        container_runtime=container_runtime,
    )
    warnings.extend(l1.warnings)
    if not l1.passed or l1.deb_path is None:
        errors.extend(l1.errors)
        updated = replace(
            record,
            verification=VerificationState(
                ubuntu_2404="l1_failed",
                ubuntu_2604=record.verification.ubuntu_2604,
                level="L0",
                verified_at=now_iso,
            ),
        )
        return PackageVerificationReport(
            package_name=record.name,
            target_version=record.version,
            passed=False,
            achieved_level="L0",
            updated_record=updated,
            l1=l1,
            l3=None,
            lifecycle=None,
            errors=tuple(errors),
            warnings=tuple(warnings),
        )

    # Stage L3: offline APT simulation on real .deb (and optional prior .deb) + dep URI resolution
    deb_inputs = [l1.deb_path]
    if prior_deb_path is not None:
        deb_inputs.insert(0, Path(prior_deb_path))

    # Run L3 simulation on target .deb to guarantee target package enters plan
    l3_target = simulate_deb_in_container(
        [l1.deb_path],
        expected_package=record.name,
        expected_version=record.version,
        ubuntu_lists_dir=ubuntu_lists_dir,
        noble_list_path=noble_list_path,
        container_image=container_image,
        container_runtime=container_runtime,
    )
    if not l3_target.passed:
        errors.append(l3_target.error or "l3_simulation_failed")
        updated = replace(
            record,
            verification=VerificationState(
                ubuntu_2404="l3_failed",
                ubuntu_2604=record.verification.ubuntu_2604,
                level="L1",
                verified_at=now_iso,
            ),
        )
        return PackageVerificationReport(
            package_name=record.name,
            target_version=record.version,
            passed=False,
            achieved_level="L1",
            updated_record=updated,
            l1=l1,
            l3=l3_target,
            lifecycle=None,
            errors=tuple(errors),
            warnings=tuple(warnings),
        )

    needed_deps = set(l3_target.dep_relative_paths)
    if prior_deb_path is not None:
        # Also resolve dependencies for prior .deb so offline L5 upgrade has all prerequisites
        l3_prior = simulate_deb_in_container(
            [Path(prior_deb_path)],
            expected_package=record.name,
            expected_version="",
            ubuntu_lists_dir=ubuntu_lists_dir,
            noble_list_path=noble_list_path,
            container_image=container_image,
            container_runtime=container_runtime,
        )
        if not l3_prior.passed:
            errors.append(f"l3_prior_failed:{l3_prior.error}")
            updated = replace(
                record,
                verification=VerificationState(
                    ubuntu_2404="l3_prior_failed",
                    ubuntu_2604=record.verification.ubuntu_2604,
                    level="L1",
                    verified_at=now_iso,
                ),
            )
            return PackageVerificationReport(
                package_name=record.name,
                target_version=record.version,
                passed=False,
                achieved_level="L1",
                updated_record=updated,
                l1=l1,
                l3=l3_prior,
                lifecycle=None,
                errors=tuple(errors),
                warnings=tuple(warnings),
            )
        needed_deps.update(l3_prior.dep_relative_paths)

    # Fetch SHA-256 verified offline Ubuntu dependency bundle
    repo_tmp = Path(tempfile.mkdtemp(prefix="aur_offdeps_"))
    try:
        bundle = prepare_offline_dep_repo(
            tuple(sorted(needed_deps)),
            ubuntu_lists_dir=ubuntu_lists_dir,
            dep_cache_dir=dep_cache_dir,
            output_repo_dir=repo_tmp / "deps",
        )

        # Stage L4 / L5: isolated lifecycle verification
        if backend == "container":
            lifecycle = run_container_lifecycle(
                target_deb=l1.deb_path,
                expected_package=record.name,
                expected_target_version=record.version,
                offline_deps_dir=bundle.deps_dir,
                prior_deb=prior_deb_path,
                container_image=container_image,
                container_runtime=container_runtime,
            )
        else:
            assert base_cloud_image is not None
            lifecycle = run_kvm_lifecycle(
                target_deb=l1.deb_path,
                expected_package=record.name,
                expected_target_version=record.version,
                offline_deps_dir=bundle.deps_dir,
                base_cloud_image=base_cloud_image,
                prior_deb=prior_deb_path,
            )
    finally:
        shutil.rmtree(repo_tmp, ignore_errors=True)

    warnings.extend(lifecycle.warnings)
    if not lifecycle.passed:
        errors.extend(lifecycle.errors)
        fail_status = f"{lifecycle.level.lower()}_failed"
        updated = replace(
            record,
            verification=VerificationState(
                ubuntu_2404=fail_status,
                ubuntu_2604=record.verification.ubuntu_2604,
                level="L3",
                verified_at=lifecycle.verified_at,
            ),
        )
        return PackageVerificationReport(
            package_name=record.name,
            target_version=record.version,
            passed=False,
            achieved_level="L3",
            updated_record=updated,
            l1=l1,
            l3=l3_target,
            lifecycle=lifecycle,
            errors=tuple(errors),
            warnings=tuple(warnings),
        )

    pass_status = f"{lifecycle.level.lower()}_passed"
    updated = replace(
        record,
        verification=VerificationState(
            ubuntu_2404=pass_status,
            ubuntu_2604=record.verification.ubuntu_2604,
            level=lifecycle.level,
            verified_at=lifecycle.verified_at,
        ),
    )
    return PackageVerificationReport(
        package_name=record.name,
        target_version=record.version,
        passed=True,
        achieved_level=lifecycle.level,
        updated_record=updated,
        l1=l1,
        l3=l3_target,
        lifecycle=lifecycle,
        errors=(),
        warnings=tuple(dict.fromkeys(warnings)),
    )


def write_updated_toml(toml_path: Path, record: PackageRecord) -> None:
    """Persist an updated PackageRecord back to its declarative TOML file."""
    toml_path.write_text(dump_package_toml(record), encoding="utf-8")
