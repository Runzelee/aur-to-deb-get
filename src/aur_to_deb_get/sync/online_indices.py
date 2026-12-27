"""Online upstream index syncers (Ubuntu 24.04 GPG-verified, deb-get manifest, AUR Git mirror)."""

from __future__ import annotations

import concurrent.futures as cf
from dataclasses import dataclass
import hashlib
import json
import lzma
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request

from ..generate.deb_get import load_debget_manifest_names

AUR_META_URL = "https://aur.archlinux.org/packages-meta-ext-v1.json.gz"
AUR_GIT_URL = "https://github.com/archlinux/aur.git"
DEBGET_MANIFEST_URL = "https://raw.githubusercontent.com/wimpysworld/deb-get/main/01-main/manifest"
UBUNTU_HOST = "archive.ubuntu.com/ubuntu"
UBUNTU_SUITES = ("noble", "noble-updates", "noble-security")
UBUNTU_COMPONENTS = ("main", "restricted", "universe", "multiverse")
DEFAULT_UBUNTU_KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
USER_AGENT = "aur-to-deb-get/0.5 (online-index-sync)"
MISSING_REF_RE = re.compile(r"couldn't find remote ref (?:refs/heads/)?([a-zA-Z0-9_+@.-]+)")


@dataclass(frozen=True)
class SyncedIndices:
    """Paths and summary counts for synced upstream reference indices."""

    ubuntu_lists_dir: Path
    noble_list_path: Path
    ubuntu_packages_path: Path
    debget_manifest_path: Path
    aur_meta_gz_path: Path
    ubuntu_package_count: int
    debget_enabled_count: int
    debget_retired_count: int


def _download_bytes(url: str, *, timeout: int = 60, retries: int = 4) -> bytes:
    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except Exception as exc:
            last_err = exc
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"failed to download {url}: {last_err}")


def sync_ubuntu_noble_indices(
    work_dir: Path,
    *,
    keyring_path: Path | None = None,
) -> tuple[Path, Path, Path, int]:
    """Download and GPG-verify Ubuntu 24.04 amd64 Packages lists into work_dir."""
    keyring = keyring_path or DEFAULT_UBUNTU_KEYRING
    if not keyring.is_file():
        raise FileNotFoundError(
            f"Ubuntu archive GPG keyring not found at {keyring}; pass --ubuntu-keyring explicitly"
        )

    lists_dir = work_dir / "ubuntu_lists"
    release_dir = work_dir / "ubuntu_release"
    if lists_dir.exists():
        shutil.rmtree(lists_dir)
    lists_dir.mkdir(parents=True, exist_ok=True)
    release_dir.mkdir(parents=True, exist_ok=True)

    for suite in UBUNTU_SUITES:
        rel_bytes = _download_bytes(f"https://{UBUNTU_HOST}/dists/{suite}/InRelease")
        rel_path = release_dir / f"{suite}.InRelease"
        rel_path.write_bytes(rel_bytes)
        subprocess.run(["gpgv", "--keyring", str(keyring), str(rel_path)], check=True, capture_output=True)
        rel_text = rel_bytes.decode("utf-8", errors="replace")

        def fetch_component(comp: str) -> None:
            rel_name = f"{comp}/binary-amd64/Packages.xz"
            xz_bytes = _download_bytes(f"https://{UBUNTU_HOST}/dists/{suite}/{rel_name}")
            sha = hashlib.sha256(xz_bytes).hexdigest()
            if not re.search(rf" {sha} +\d+ {re.escape(rel_name)}$", rel_text, re.M):
                raise AssertionError(f"SHA-256 mismatch for {suite}/{rel_name}")
            raw = lzma.decompress(xz_bytes)
            out_name = f"{UBUNTU_HOST.replace('/', '_')}_dists_{suite}_{rel_name[:-3].replace('/', '_')}"
            (lists_dir / out_name).write_bytes(raw)

        with cf.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(fetch_component, UBUNTU_COMPONENTS))

    noble_list = work_dir / "noble.list"
    noble_list.write_text(
        "".join(f"deb https://{UBUNTU_HOST} {s} main universe restricted multiverse\n" for s in UBUNTU_SUITES),
        encoding="utf-8",
    )

    official_pkgs: set[str] = set()
    for p in lists_dir.glob("*Packages"):
        text = p.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"^Package: (.+)$", text, re.M):
            official_pkgs.add(m.group(1).strip().lower())

    ubuntu_pkgs_path = work_dir / "ubuntu_packages.json"
    ubuntu_pkgs_path.write_text(json.dumps(sorted(official_pkgs)), encoding="utf-8")
    return lists_dir, noble_list, ubuntu_pkgs_path, len(official_pkgs)


def sync_all_reference_indices(
    work_dir: Path,
    *,
    ubuntu_keyring: Path | None = None,
    reuse_ubuntu_lists_dir: Path | None = None,
    reuse_noble_list: Path | None = None,
) -> SyncedIndices:
    """Sync Ubuntu 24.04 indices, official deb-get 01-main manifest, and AUR metadata archive."""
    work_dir.mkdir(parents=True, exist_ok=True)

    if reuse_ubuntu_lists_dir and reuse_ubuntu_lists_dir.is_dir() and reuse_noble_list and reuse_noble_list.is_file():
        lists_dir = reuse_ubuntu_lists_dir
        noble_list = reuse_noble_list
        official_pkgs: set[str] = set()
        for p in lists_dir.glob("*Packages"):
            for m in re.finditer(r"^Package: (.+)$", p.read_text(encoding="utf-8", errors="replace"), re.M):
                official_pkgs.add(m.group(1).strip().lower())
        ubuntu_pkgs_path = work_dir / "ubuntu_packages.json"
        ubuntu_pkgs_path.write_text(json.dumps(sorted(official_pkgs)), encoding="utf-8")
        ub_count = len(official_pkgs)
    else:
        lists_dir, noble_list, ubuntu_pkgs_path, ub_count = sync_ubuntu_noble_indices(
            work_dir,
            keyring_path=ubuntu_keyring,
        )

    debget_manifest = work_dir / "debget_01_main_manifest"
    debget_manifest.write_bytes(_download_bytes(DEBGET_MANIFEST_URL))
    dg_en, dg_ret = load_debget_manifest_names(debget_manifest)

    aur_meta = work_dir / "packages-meta-ext-v1.json.gz"
    aur_meta.write_bytes(_download_bytes(AUR_META_URL, timeout=90))

    return SyncedIndices(
        ubuntu_lists_dir=lists_dir,
        noble_list_path=noble_list,
        ubuntu_packages_path=ubuntu_pkgs_path,
        debget_manifest_path=debget_manifest,
        aur_meta_gz_path=aur_meta,
        ubuntu_package_count=ub_count,
        debget_enabled_count=len(dg_en),
        debget_retired_count=len(dg_ret),
    )


def _parse_cat_file_batch(raw: bytes, objects: list[str]) -> dict[str, bytes | None]:
    results: dict[str, bytes | None] = {}
    pos = 0
    for obj in objects:
        nl = raw.find(b"\n", pos)
        if nl == -1:
            results[obj] = None
            break
        header = raw[pos:nl].decode("utf-8", errors="replace")
        pos = nl + 1
        if header.endswith(" missing"):
            results[obj] = None
            continue
        parts = header.split()
        if len(parts) < 3:
            results[obj] = None
            continue
        size = int(parts[2])
        results[obj] = raw[pos : pos + size]
        pos += size + 1
    return results


def _fetch_refs_batch(repo_dir: Path, names: list[str]) -> list[str]:
    remaining = list(names)
    for attempt in range(3):
        if not remaining:
            return []
        refs = [f"refs/heads/{n}:refs/heads/{n}" for n in remaining]
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_dir),
                "fetch",
                "--force",
                "--depth=1",
                "--no-tags",
                "--no-write-fetch-head",
                "-q",
                "origin",
                *refs,
            ],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if proc.returncode == 0:
            return remaining
        missing = set(MISSING_REF_RE.findall(proc.stderr or ""))
        if missing:
            remaining = [n for n in remaining if n not in missing]
            continue
        if attempt < 1:
            time.sleep(2)
            continue
        if len(remaining) <= 1:
            return []
        mid = len(remaining) // 2
        return _fetch_refs_batch(repo_dir, remaining[:mid]) + _fetch_refs_batch(repo_dir, remaining[mid:])
    return []


def fetch_srcinfo_batch(pkgbases: list[str], *, batch_size: int = 500) -> dict[str, tuple[str, str]]:
    """Fetch latest (.SRCINFO text, commit_hash) for a list of AUR pkgbases via GitHub mirror."""
    unique_names = sorted(set(pkgbases))
    out: dict[str, tuple[str, str]] = {}
    if not unique_names:
        return out

    for i in range(0, len(unique_names), batch_size):
        chunk = unique_names[i : i + batch_size]
        tmp_dir = Path(tempfile.mkdtemp(prefix="aur_sync_srcinfo_"))
        try:
            subprocess.run(["git", "init", "--bare", "-q", str(tmp_dir)], check=True)
            subprocess.run(["git", "-C", str(tmp_dir), "remote", "add", "origin", AUR_GIT_URL], check=True)
            ok_names = _fetch_refs_batch(tmp_dir, chunk)
            if not ok_names:
                continue

            ref_proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(tmp_dir),
                    "for-each-ref",
                    "--format=%(refname:short)\t%(objectname)",
                    "refs/heads",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            commit_map: dict[str, str] = {}
            for line in ref_proc.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) == 2:
                    commit_map[parts[0]] = parts[1]

            objs = [f"{n}:.SRCINFO" for n in ok_names]
            cat_proc = subprocess.run(
                ["git", "-C", str(tmp_dir), "cat-file", "--batch"],
                input=("\n".join(objs) + "\n").encode("utf-8"),
                capture_output=True,
                check=True,
            )
            blobs = _parse_cat_file_batch(cat_proc.stdout, objs)
            for n in ok_names:
                raw = blobs.get(f"{n}:.SRCINFO")
                if raw is not None:
                    out[n] = (raw.decode("utf-8", errors="replace"), commit_map.get(n, ""))
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
    return out
