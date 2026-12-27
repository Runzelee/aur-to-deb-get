"""Tiered verification engine: policy guardrails (L0-L2), artifact checks (L1), APT (L3), lifecycle (L4/L5)."""

from .l1_artifact import ArtifactInspection, compute_file_digest, verify_l1_artifact
from .l3_apt import (
    AptSimulationResult,
    OfflineRepoBundle,
    build_index_sha256_map,
    prepare_offline_dep_repo,
    simulate_deb_in_container,
)
from .l4_runner import (
    LifecycleResult,
    build_guest_lifecycle_script,
    fetch_ubuntu_cloud_image,
    parse_lifecycle_output,
    run_container_lifecycle,
    run_kvm_lifecycle,
)
from .pipeline import PackageVerificationReport, verify_package_lifecycle, write_updated_toml
from .policy import GlobalPolicy, PolicyEngine, VendorPolicy
from .runtime import build_offline_container_cmd, detect_container_runtime

__all__ = [
    "AptSimulationResult",
    "ArtifactInspection",
    "GlobalPolicy",
    "LifecycleResult",
    "OfflineRepoBundle",
    "PackageVerificationReport",
    "PolicyEngine",
    "VendorPolicy",
    "build_guest_lifecycle_script",
    "build_index_sha256_map",
    "build_offline_container_cmd",
    "compute_file_digest",
    "detect_container_runtime",
    "fetch_ubuntu_cloud_image",
    "parse_lifecycle_output",
    "prepare_offline_dep_repo",
    "run_container_lifecycle",
    "run_kvm_lifecycle",
    "simulate_deb_in_container",
    "verify_l1_artifact",
    "verify_package_lifecycle",
    "write_updated_toml",
]
