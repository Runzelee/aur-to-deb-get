"""L1 artifact verification: full HTTPS download, strong digest check, and static .deb audit."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import subprocess
import urllib.parse
import urllib.request

from ..inspect import DebControlMeta, parse_ar_header, parse_deb_control
from ..models import CHECKSUM_HEX_LENGTHS, STRONG_CHECKSUM_ALGOS, PackageRecord
from .runtime import build_offline_container_cmd

USER_AGENT = "aur-to-deb-get/0.3 (l1-artifact-verifier)"
MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety cap

# Map AUR/TOML algorithm names to Python hashlib constructor names
HASHLIB_ALGO_MAP: dict[str, str] = {
    "sha512": "sha512",
    "b2": "blake2b",
    "sha384": "sha384",
    "sha256": "sha256",
    "sha224": "sha224",
    "sha1": "sha1",
    "md5": "md5",
}

MAINTAINER_SCRIPTS = {"preinst", "postinst", "prerm", "postrm"}
SYSTEMD_UNIT_RE = re.compile(r"(?:^|/)(?:lib|usr/lib|etc)/systemd/system/[^/\s]+\.(?:service|timer|socket)$")


@dataclass(frozen=True)
class ArtifactInspection:
    """Result of L1 full download, cryptographic verification, and static .deb inspection."""

    passed: bool
    deb_path: Path | None
    size_bytes: int
    final_url: str
    final_domain: str
    expected_algorithm: str
    expected_digest: str
    actual_digest: str
    sha256_digest: str
    control: DebControlMeta | None
    maintainer_scripts: tuple[str, ...]
    systemd_units: tuple[str, ...]
    errors: tuple[str, ...]
    warnings: tuple[str, ...]


def compute_file_digest(path: Path, algorithm: str) -> str:
    """Compute a lowercase hexadecimal digest for path using standard hashlib."""
    algo_l = algorithm.lower()
    hash_name = HASHLIB_ALGO_MAP.get(algo_l)
    if not hash_name:
        raise ValueError(f"unsupported hash algorithm: {algorithm!r}")
    with path.open("rb") as fp:
        return hashlib.file_digest(fp, hash_name).hexdigest().lower()


def download_artifact_https(
    url: str,
    dest_path: Path,
    *,
    expected_algorithm: str = "",
    expected_digest: str = "",
    timeout_sec: int = 60,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> tuple[Path, int, str, str]:
    """Download an HTTPS artifact streaming to disk, reusing cache when digest already matches."""
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS download URL: {url!r}")

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    if dest_path.is_file() and expected_algorithm and expected_digest:
        try:
            existing_digest = compute_file_digest(dest_path, expected_algorithm)
            if existing_digest == expected_digest.lower():
                host = (urllib.parse.urlsplit(url).hostname or "").lower()
                return dest_path, dest_path.stat().st_size, url, host
        except Exception:
            pass

    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    tmp_path = dest_path.with_suffix(dest_path.suffix + ".part")
    total = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            final_url = resp.geturl()
            final_host = (urllib.parse.urlsplit(final_url).hostname or "").lower()
            if not final_url.startswith("https://"):
                raise ValueError(f"redirected to non-HTTPS URL: {final_url!r}")
            with tmp_path.open("wb") as out_fp:
                while True:
                    chunk = resp.read(262_144)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"artifact exceeds safety limit ({max_bytes} bytes)")
                    out_fp.write(chunk)
        tmp_path.replace(dest_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    return dest_path, total, final_url, final_host


def inspect_deb_in_container(
    deb_path: Path,
    *,
    container_image: str = "ubuntu:24.04",
    container_runtime: str = "auto",
) -> tuple[DebControlMeta, tuple[str, ...], tuple[str, ...]]:
    """Inspect .deb control, maintainer scripts, and systemd units inside an offline container."""
    deb_abs = deb_path.resolve()
    script = (
        "set -eu\n"
        "echo '===CONTROL==='\n"
        "dpkg-deb -f /target.deb\n"
        "echo '===CTRLFILES==='\n"
        "dpkg-deb --ctrl-tarfile /target.deb | tar -tf - 2>/dev/null || true\n"
        "echo '===DATAFILES==='\n"
        "dpkg-deb -c /target.deb | awk '{print $6}'\n"
    )
    proc = subprocess.run(
        build_offline_container_cmd(
            image=container_image,
            mounts=[f"{deb_abs}:/target.deb:ro"],
            command=["bash", "-c", script],
            runtime=container_runtime,
        ),
        capture_output=True,
        timeout=120,
    )
    if proc.returncode != 0:
        err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"container dpkg-deb inspection failed: {err[:400]}")

    out = (proc.stdout or b"").decode("utf-8", errors="replace")
    ctl_part, _, rest = out.partition("===CTRLFILES===\n")
    ctl_text = ctl_part.removeprefix("===CONTROL===\n")
    ctrl_files_part, _, data_files_part = rest.partition("===DATAFILES===\n")

    control = parse_deb_control(ctl_text)

    scripts_found: list[str] = []
    for ln in ctrl_files_part.splitlines():
        name = ln.strip().lstrip("./")
        if name in MAINTAINER_SCRIPTS:
            scripts_found.append(name)

    units_found: list[str] = []
    for ln in data_files_part.splitlines():
        p = ln.strip().lstrip("./")
        if SYSTEMD_UNIT_RE.search(p):
            units_found.append(p)

    return control, tuple(sorted(set(scripts_found))), tuple(sorted(set(units_found)))


def verify_l1_artifact(
    record: PackageRecord,
    cache_dir: Path,
    *,
    local_deb_path: Path | None = None,
    require_strong_checksum: bool = True,
    container_image: str = "ubuntu:24.04",
    container_runtime: str = "auto",
) -> ArtifactInspection:
    """Execute full L1 verification against a PackageRecord (download, hash, ar/dpkg-deb audit)."""
    errors: list[str] = []
    warnings: list[str] = []

    algo = record.checksum.algorithm.lower()
    expected = record.checksum.value.lower()
    if require_strong_checksum and not record.checksum.is_valid_strong():
        errors.append(f"strong valid checksum required, got algorithm={algo!r}")
    elif algo and algo in CHECKSUM_HEX_LENGTHS and len(expected) != CHECKSUM_HEX_LENGTHS[algo]:
        errors.append(f"unexpected digest length for {algo!r}")

    if errors:
        return ArtifactInspection(
            passed=False,
            deb_path=None,
            size_bytes=0,
            final_url=record.source.url,
            final_domain=record.source.domain,
            expected_algorithm=algo,
            expected_digest=expected,
            actual_digest="",
            sha256_digest="",
            control=None,
            maintainer_scripts=(),
            systemd_units=(),
            errors=tuple(errors),
            warnings=tuple(warnings),
        )

    final_url = record.source.url
    final_domain = record.source.domain

    if local_deb_path is not None:
        deb_path = Path(local_deb_path)
        if not deb_path.is_file():
            errors.append(f"local .deb file not found: {deb_path}")
            return ArtifactInspection(
                passed=False,
                deb_path=None,
                size_bytes=0,
                final_url=final_url,
                final_domain=final_domain,
                expected_algorithm=algo,
                expected_digest=expected,
                actual_digest="",
                sha256_digest="",
                control=None,
                maintainer_scripts=(),
                systemd_units=(),
                errors=tuple(errors),
                warnings=tuple(warnings),
            )
        size_bytes = deb_path.stat().st_size
    else:
        safe_ver = re.sub(r"[^a-zA-Z0-9.+_-]", "_", record.version)
        dest = cache_dir / f"{record.name}_{safe_ver}_{record.architecture}.deb"
        try:
            deb_path, size_bytes, final_url, final_domain = download_artifact_https(
                record.source.url,
                dest,
                expected_algorithm=algo,
                expected_digest=expected,
            )
        except Exception as exc:
            errors.append(f"download_failed: {type(exc).__name__}: {exc}")
            return ArtifactInspection(
                passed=False,
                deb_path=None,
                size_bytes=0,
                final_url=final_url,
                final_domain=final_domain,
                expected_algorithm=algo,
                expected_digest=expected,
                actual_digest="",
                sha256_digest="",
                control=None,
                maintainer_scripts=(),
                systemd_units=(),
                errors=tuple(errors),
                warnings=tuple(warnings),
            )

    # Verify ar archive magic before unpacking anything
    with deb_path.open("rb") as fp:
        prefix = fp.read(4096)
    ar_summary = parse_ar_header(prefix)
    if not ar_summary.is_valid_ar:
        errors.append("downloaded payload is not a valid Debian ar archive")

    actual_digest = compute_file_digest(deb_path, algo) if algo in HASHLIB_ALGO_MAP else ""
    sha256_digest = actual_digest if algo == "sha256" else compute_file_digest(deb_path, "sha256")
    if expected and actual_digest != expected:
        errors.append(f"checksum_mismatch({algo}): expected={expected} actual={actual_digest}")

    control: DebControlMeta | None = None
    scripts: tuple[str, ...] = ()
    units: tuple[str, ...] = ()

    if ar_summary.is_valid_ar:
        try:
            control, scripts, units = inspect_deb_in_container(
                deb_path,
                container_image=container_image,
                container_runtime=container_runtime,
            )
        except Exception as exc:
            errors.append(f"dpkg_inspect_failed: {exc}")

    if control is not None:
        if control.package_lower != record.name:
            errors.append(
                f"package_name_mismatch: expected={record.name!r} actual={control.package_lower!r}"
            )
        if control.version != record.version:
            errors.append(
                f"version_mismatch: expected={record.version!r} actual={control.version!r}"
            )
        if control.architecture != record.architecture:
            errors.append(
                f"arch_mismatch: expected={record.architecture!r} actual={control.architecture!r}"
            )
        if control.has_uppercase:
            warnings.append(f"uppercase_control_package:{control.package_raw}")
        if scripts:
            warnings.append(f"maintainer_scripts:{','.join(scripts)}")
        if units:
            warnings.append(f"systemd_units:{','.join(units)}")

    if final_domain and record.source.domain and final_domain != record.source.domain.lower():
        warnings.append(f"redirected_domain:{record.source.domain}->{final_domain}")

    return ArtifactInspection(
        passed=(len(errors) == 0),
        deb_path=deb_path,
        size_bytes=size_bytes,
        final_url=final_url,
        final_domain=final_domain,
        expected_algorithm=algo,
        expected_digest=expected,
        actual_digest=actual_digest,
        sha256_digest=sha256_digest,
        control=control,
        maintainer_scripts=scripts,
        systemd_units=units,
        errors=tuple(errors),
        warnings=tuple(warnings),
    )
