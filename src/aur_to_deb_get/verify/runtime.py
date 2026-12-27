"""Container runtime auto-detection supporting both podman and docker."""

from __future__ import annotations

import shutil


def detect_container_runtime(preferred: str = "auto") -> str:
    """Resolve an installed container runtime ('podman' or 'docker')."""
    pref = (preferred or "auto").lower()
    if pref in ("podman", "docker"):
        if shutil.which(pref) is None:
            raise RuntimeError(f"requested container runtime not found in PATH: {pref}")
        return pref
    if pref != "auto":
        raise ValueError(f"unsupported container runtime preference: {preferred!r}")
    for candidate in ("podman", "docker"):
        if shutil.which(candidate) is not None:
            return candidate
    raise RuntimeError("neither 'podman' nor 'docker' was found in PATH")


def build_offline_container_cmd(
    *,
    image: str,
    mounts: list[str],
    command: list[str],
    runtime: str = "auto",
) -> list[str]:
    """Construct an ephemeral, network-isolated container invocation for podman or docker."""
    rt = detect_container_runtime(runtime)
    cmd = [rt, "run", "--rm", "--network", "none"]
    if rt == "podman":
        cmd.append("--http-proxy=false")
    for mount in mounts:
        cmd.extend(["-v", mount])
    cmd.append(image)
    cmd.extend(command)
    return cmd
