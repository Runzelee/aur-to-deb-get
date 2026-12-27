"""L3 offline APT dependency simulation and verified offline dependency bundle builder."""

from __future__ import annotations

import concurrent.futures as cf
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request

from .runtime import build_offline_container_cmd

DEFAULT_UBUNTU_MIRRORS: tuple[str, ...] = (
    "https://archive.ubuntu.com/ubuntu/",
    "https://mirrors.tuna.tsinghua.edu.cn/ubuntu/",
    "https://mirrors.aliyun.com/ubuntu/",
)
USER_AGENT = "aur-to-deb-get/0.3 (l3-dep-fetcher)"


@dataclass(frozen=True)
class AptSimulationResult:
    """Outcome of offline apt-get -s install against a real .deb file."""

    passed: bool
    exit_code: int
    plan_matched: bool
    dep_relative_paths: tuple[str, ...]
    log_excerpt: str
    error: str = ""


@dataclass(frozen=True)
class OfflineRepoBundle:
    """Verified offline APT dependency repository directory ready for L4/L5 isolation."""

    deps_dir: Path
    package_count: int
    total_bytes: int
    packages_index_path: Path


def build_index_sha256_map(ubuntu_lists_dir: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Parse verified Ubuntu Packages lists into (filename->sha256, filename->stanza) maps."""
    sha_map: dict[str, str] = {}
    stanza_map: dict[str, str] = {}
    for p in sorted(ubuntu_lists_dir.glob("*Packages")):
        text = p.read_text(encoding="utf-8", errors="replace")
        for para in text.split("\n\n"):
            if not para.strip():
                continue
            m_fn = re.search(r"^Filename: (.+)$", para, re.M)
            if not m_fn:
                continue
            rel = m_fn.group(1).strip()
            m_sha = re.search(r"^SHA256: ([0-9a-fA-F]{64})$", para, re.M)
            if m_sha:
                sha_map[rel] = m_sha.group(1).lower()
                stanza_map[rel] = para.strip()
    return sha_map, stanza_map


def simulate_deb_in_container(
    deb_paths: list[Path],
    *,
    expected_package: str,
    expected_version: str,
    ubuntu_lists_dir: Path,
    noble_list_path: Path,
    extra_packages: tuple[str, ...] = (),
    container_image: str = "ubuntu:24.04",
    container_runtime: str = "auto",
) -> AptSimulationResult:
    """Run offline apt-get -s and --print-uris for one or more local .deb files."""
    if not deb_paths:
        raise ValueError("deb_paths must not be empty")

    tmp_dir = Path(tempfile.mkdtemp(prefix="aur_l3_sim_"))
    empty_dir = tmp_dir / "empty"
    data_dir = tmp_dir / "data"
    empty_dir.mkdir()
    data_dir.mkdir()

    container_deb_args: list[str] = []
    try:
        for idx, p in enumerate(deb_paths):
            link_name = f"pkg_{idx}_{p.name}"
            dst = data_dir / link_name
            shutil.copy2(p, dst)
            container_deb_args.append(f"/data/{link_name}")

        mounts = [
            f"{ubuntu_lists_dir.resolve()}:/var/lib/apt/lists:ro",
            f"{noble_list_path.resolve()}:/etc/apt/sources.list:ro",
            f"{empty_dir}:/etc/apt/sources.list.d:ro",
            f"{data_dir}:/data:ro",
        ]

        # 1. Dry-run simulation check
        sim_proc = subprocess.run(
            build_offline_container_cmd(
                image=container_image,
                mounts=mounts,
                command=[
                    "apt-get",
                    "-o",
                    "Acquire::Languages=none",
                    "--no-install-recommends",
                    "-s",
                    "install",
                    *extra_packages,
                    *container_deb_args,
                ],
                runtime=container_runtime,
            ),
            capture_output=True,
            timeout=120,
        )
        sim_out = (
            (sim_proc.stdout or b"").decode("utf-8", errors="replace")
            + "\n"
            + (sim_proc.stderr or b"").decode("utf-8", errors="replace")
        ).strip()

        pkg_re = re.escape(expected_package.lower())
        if expected_version:
            ver_re = re.escape(expected_version)
            plan_pattern = rf"^Inst {pkg_re}(?::[a-z0-9]+)? \({ver_re} "
        else:
            plan_pattern = rf"^Inst {pkg_re}(?::[a-z0-9]+)? \("
        plan_matched = bool(re.search(plan_pattern, sim_out, re.M))
        if sim_proc.returncode != 0 or not plan_matched:
            err_msg = (
                f"apt_sim_failed(rc={sim_proc.returncode}, plan_matched={plan_matched})"
            )
            return AptSimulationResult(
                passed=False,
                exit_code=sim_proc.returncode,
                plan_matched=plan_matched,
                dep_relative_paths=(),
                log_excerpt=sim_out[:2000],
                error=err_msg,
            )

        # 2. Extract exact Ubuntu archive URIs needed for offline installation
        uri_proc = subprocess.run(
            build_offline_container_cmd(
                image=container_image,
                mounts=mounts,
                command=[
                    "apt-get",
                    "-o",
                    "Acquire::Languages=none",
                    "--no-install-recommends",
                    "--print-uris",
                    "-y",
                    "install",
                    *extra_packages,
                    *container_deb_args,
                ],
                runtime=container_runtime,
            ),
            capture_output=True,
            timeout=120,
        )
        uri_out = (uri_proc.stdout or b"").decode("utf-8", errors="replace")
        if uri_proc.returncode != 0:
            err_text = (uri_proc.stderr or b"").decode("utf-8", errors="replace")
            return AptSimulationResult(
                passed=False,
                exit_code=uri_proc.returncode,
                plan_matched=plan_matched,
                dep_relative_paths=(),
                log_excerpt=(uri_out + "\n" + err_text)[:2000],
                error=f"print_uris_failed(rc={uri_proc.returncode})",
            )

        needed: set[str] = set()
        for url in re.findall(r"^'(https?://[^']+)'", uri_out, re.M):
            if "/ubuntu/" in url:
                rel = urllib.parse.unquote(url.split("/ubuntu/", 1)[1])
                needed.add(rel)

        return AptSimulationResult(
            passed=True,
            exit_code=0,
            plan_matched=True,
            dep_relative_paths=tuple(sorted(needed)),
            log_excerpt=sim_out[:2000],
            error="",
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _download_verified_dep(
    rel_path: str,
    expected_sha256: str,
    cache_dir: Path,
    mirrors: tuple[str, ...],
) -> Path:
    """Download a single Ubuntu dependency .deb and verify its SHA-256 against signed index."""
    fname = Path(rel_path).name
    dest = cache_dir / fname
    if dest.is_file():
        with dest.open("rb") as fp:
            if hashlib.file_digest(fp, "sha256").hexdigest().lower() == expected_sha256:
                return dest

    last_err: Exception | None = None
    for base in mirrors:
        url = base.rstrip("/") + "/" + rel_path.lstrip("/")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read()
            actual = hashlib.sha256(data).hexdigest().lower()
            if actual == expected_sha256:
                tmp = dest.with_suffix(".deb.part")
                tmp.write_bytes(data)
                tmp.replace(dest)
                return dest
            last_err = ValueError(f"sha256 mismatch from {base}: {actual} != {expected_sha256}")
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"failed to fetch verified Ubuntu dependency {rel_path}: {last_err}")


def prepare_offline_dep_repo(
    dep_relative_paths: tuple[str, ...],
    *,
    ubuntu_lists_dir: Path,
    dep_cache_dir: Path,
    output_repo_dir: Path,
    mirrors: tuple[str, ...] = DEFAULT_UBUNTU_MIRRORS,
    max_workers: int = 8,
) -> OfflineRepoBundle:
    """Download SHA-256 verified Ubuntu dependencies and write a flat offline Packages index."""
    dep_cache_dir.mkdir(parents=True, exist_ok=True)
    if output_repo_dir.exists():
        shutil.rmtree(output_repo_dir)
    output_repo_dir.mkdir(parents=True, exist_ok=True)

    sha_map, stanza_map = build_index_sha256_map(ubuntu_lists_dir)
    missing = [rel for rel in dep_relative_paths if rel not in sha_map]
    if missing:
        raise RuntimeError(f"dependencies missing from signed Ubuntu lists: {missing[:5]}")

    fetched_paths: dict[str, Path] = {}
    if dep_relative_paths:
        with cf.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = {
                pool.submit(_download_verified_dep, rel, sha_map[rel], dep_cache_dir, mirrors): rel
                for rel in dep_relative_paths
            }
            for fut in cf.as_completed(futs):
                rel = futs[fut]
                fetched_paths[rel] = fut.result()

    stanzas: list[str] = []
    total_bytes = 0
    for rel in sorted(dep_relative_paths):
        cached = fetched_paths[rel]
        fname = cached.name
        target = output_repo_dir / fname
        try:
            target.hardlink_to(cached)
        except OSError:
            shutil.copy2(cached, target)
        total_bytes += cached.stat().st_size
        rewritten = re.sub(
            r"^Filename: .*$",
            f"Filename: ./{fname}",
            stanza_map[rel],
            count=1,
            flags=re.M,
        )
        stanzas.append(rewritten)

    packages_index = output_repo_dir / "Packages"
    packages_index.write_text("\n\n".join(stanzas) + ("\n\n" if stanzas else ""), encoding="utf-8")
    return OfflineRepoBundle(
        deps_dir=output_repo_dir,
        package_count=len(dep_relative_paths),
        total_bytes=total_bytes,
        packages_index_path=packages_index,
    )
