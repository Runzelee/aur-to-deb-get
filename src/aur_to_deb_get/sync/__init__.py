"""AUR metadata sync, online index fetching, and unattended auto-approval orchestration."""

from .aur_sync import AurPackageBaseMeta, SyncDelta, compute_delta, load_aur_meta_gz
from .auto_approve import AutoApproveConfig, check_upgrade_drift, run_auto_sync_pipeline
from .online_indices import SyncedIndices, fetch_srcinfo_batch, sync_all_reference_indices

__all__ = [
    "AurPackageBaseMeta",
    "AutoApproveConfig",
    "SyncDelta",
    "SyncedIndices",
    "check_upgrade_drift",
    "compute_delta",
    "fetch_srcinfo_batch",
    "load_aur_meta_gz",
    "run_auto_sync_pipeline",
    "sync_all_reference_indices",
]
