"""L4 (install/purge) and L5 (cross-version upgrade) isolated lifecycle runners."""

from __future__ import annotations

from dataclasses import dataclass
import datetime as dt
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request

CLOUD_IMAGE_BASE_URL = "https://cloud-images.ubuntu.com/minimal/releases/noble/release"
CLOUD_IMAGE_FILENAME = "ubuntu-24.04-minimal-cloudimg-amd64.img"
USER_AGENT = "aur-to-deb-get/0.3 (l4-kvm-runner)"

WARNING_LINE_RE = re.compile(
    r"(?:not found|warning|non-empty|half-configured|cannot remove|failed to)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class LifecycleResult:
    """Structured outcome of an isolated L4/L5 install, upgrade, and purge run."""

    passed: bool
    backend: str  # container / kvm
    level: str  # L4 / L5
    package_name: str
    prior_version: str
    target_version: str
    install_ok: bool
    upgrade_ok: bool | None
    purge_ok: bool
    prior_state: str
    installed_state: str
    purged_state: str
    detected_binaries: tuple[str, ...]
    detected_desktop_files: tuple[str, ...]
    detected_systemd_units: tuple[str, ...]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    duration_sec: float
    verified_at: str
    log_excerpt: str


def build_guest_lifecycle_script(
    *,
    target_deb_name: str,
    prior_deb_name: str | None = None,
    mount_device: str | None = None,
    redirect_tty: str | None = None,
    poweroff_at_end: bool = False,
) -> str:
    """Generate the offline guest script executing L4 install/purge or L5 upgrade/purge."""
    lines: list[str] = ["#!/bin/bash", "set -u"]
    if redirect_tty:
        lines.append(f"exec >{redirect_tty} 2>&1")

    lines.extend(
        [
            "export DEBIAN_FRONTEND=noninteractive",
            "export LANG=C.UTF-8",
            "echo '__LIFECYCLE_BEGIN__'",
            "grep '^PRETTY_NAME=' /etc/os-release || true",
        ]
    )

    if mount_device:
        lines.extend(
            [
                f"if ! mount -o ro {mount_device} /mnt; then",
                "    echo '__MOUNT_FAILED__'",
                "    sync",
                "    poweroff" if poweroff_at_end else "    exit 1",
                "fi",
            ]
        )

    lines.extend(
        [
            "rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*",
            "echo 'deb [trusted=yes] file:/mnt/deps ./' > /etc/apt/sources.list",
            "apt-get -o Acquire::Languages=none update >/tmp/apt_update.log 2>&1 || cat /tmp/apt_update.log",
            f"TARGET_DEB='/mnt/{target_deb_name}'",
            'PKG_RAW=$(dpkg-deb -f "$TARGET_DEB" Package)',
            'PKG_LOWER=$(printf "%s" "$PKG_RAW" | tr "[:upper:]" "[:lower:]")',
            'TARGET_VER=$(dpkg-deb -f "$TARGET_DEB" Version)',
            'echo "__META_PKG__=$PKG_LOWER"',
            'echo "__META_TARGET_VER__=$TARGET_VER"',
            "",
            "run_apt_step() {",
            "    local tag=$1",
            "    shift",
            '    apt-get -o Acquire::Languages=none --no-install-recommends -y "$@" >/tmp/step.log 2>&1',
            "    local rc=$?",
            '    echo "__STEP_RC_${tag}__=$rc"',
            '    echo "__STEP_LOG_BEGIN_${tag}__"',
            "    if [ \"$rc\" -ne 0 ]; then",
            "        tail -n 60 /tmp/step.log",
            "    else",
            "        grep -Ei 'not found|warning|non-empty|half-configured|cannot remove|failed to' /tmp/step.log | tail -n 15 || true",
            "        tail -n 5 /tmp/step.log",
            "    fi",
            '    echo "__STEP_LOG_END_${tag}__"',
            "    return $rc",
            "}",
            "",
            "query_state() {",
            "    dpkg-query -W -f='${Package}|${Version}|${Status}\\n' \"$PKG_LOWER\" 2>/dev/null || echo 'NOT_INSTALLED'",
            "}",
        ]
    )

    if prior_deb_name:
        lines.extend(
            [
                f"PRIOR_DEB='/mnt/{prior_deb_name}'",
                'PRIOR_VER=$(dpkg-deb -f "$PRIOR_DEB" Version)',
                'echo "__META_PRIOR_VER__=$PRIOR_VER"',
                'run_apt_step PRIOR_INSTALL install "$PRIOR_DEB" || true',
                'echo "__STATE_PRIOR__=$(query_state)"',
                'run_apt_step UPGRADE install "$TARGET_DEB" || true',
                'echo "__STATE_INSTALLED__=$(query_state)"',
            ]
        )
    else:
        lines.extend(
            [
                'run_apt_step INSTALL install "$TARGET_DEB" || true',
                'echo "__STATE_INSTALLED__=$(query_state)"',
            ]
        )

    lines.extend(
        [
            "echo '__FILES_BEGIN__'",
            'dpkg -L "$PKG_LOWER" 2>/dev/null | grep -E "(/bin/|\\.desktop$|/systemd/system/)" | head -n 60 || true',
            "echo '__FILES_END__'",
            'run_apt_step PURGE purge "$PKG_LOWER" || true',
            'echo "__STATE_PURGED__=$(query_state)"',
            "echo '__LIFECYCLE_DONE__'",
        ]
    )

    if poweroff_at_end:
        lines.extend(["sync", "poweroff"])

    return "\n".join(lines) + "\n"


def parse_lifecycle_output(
    raw_log: str,
    *,
    backend: str,
    expected_package: str,
    expected_target_version: str,
    is_upgrade: bool,
    duration_sec: float,
    verified_at: str | None = None,
) -> LifecycleResult:
    """Parse structured markers from guest lifecycle output into a LifecycleResult."""
    ts = verified_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    errors: list[str] = []
    warnings: list[str] = []

    def get_marker(key: str, default: str = "") -> str:
        m = re.search(rf"^{re.escape(key)}=(.*)$", raw_log, re.M)
        return m.group(1).strip() if m else default

    def get_int_marker(key: str) -> int | None:
        val = get_marker(key)
        if val and re.fullmatch(r"-?\d+", val):
            return int(val)
        return None

    if "__LIFECYCLE_DONE__" not in raw_log:
        errors.append("lifecycle_incomplete: missing __LIFECYCLE_DONE__ marker")
    if "__MOUNT_FAILED__" in raw_log:
        errors.append("guest_payload_mount_failed")

    prior_ver = get_marker("__META_PRIOR_VER__")
    target_ver = get_marker("__META_TARGET_VER__") or expected_target_version
    prior_state = get_marker("__STATE_PRIOR__")
    installed_state = get_marker("__STATE_INSTALLED__")
    purged_state = get_marker("__STATE_PURGED__")

    def state_is_installed(state: str, version: str) -> bool:
        parts = state.split("|")
        return (
            len(parts) == 3
            and parts[0].lower() == expected_package.lower()
            and (not version or parts[1] == version)
            and parts[2] == "install ok installed"
        )

    def state_is_purged(state: str) -> bool:
        if state == "NOT_INSTALLED":
            return True
        parts = state.split("|")
        return len(parts) == 3 and parts[2] in ("unknown ok not-installed", "deinstall ok not-installed")

    if is_upgrade:
        prior_rc = get_int_marker("__STEP_RC_PRIOR_INSTALL__")
        upgrade_rc = get_int_marker("__STEP_RC_UPGRADE__")
        install_ok = (prior_rc == 0) and state_is_installed(prior_state, prior_ver)
        upgrade_ok: bool | None = (upgrade_rc == 0) and state_is_installed(
            installed_state, expected_target_version
        )
        if not install_ok:
            errors.append(f"prior_install_failed(rc={prior_rc}, state={prior_state!r})")
        if not upgrade_ok:
            errors.append(f"upgrade_failed(rc={upgrade_rc}, state={installed_state!r})")
    else:
        install_rc = get_int_marker("__STEP_RC_INSTALL__")
        install_ok = (install_rc == 0) and state_is_installed(
            installed_state, expected_target_version
        )
        upgrade_ok = None
        if not install_ok:
            errors.append(f"install_failed(rc={install_rc}, state={installed_state!r})")

    purge_rc = get_int_marker("__STEP_RC_PURGE__")
    purge_ok = (purge_rc == 0) and state_is_purged(purged_state)
    if not purge_ok:
        errors.append(f"purge_failed(rc={purge_rc}, state={purged_state!r})")

    # Extract installed binaries, desktop entries, and systemd units
    binaries: list[str] = []
    desktops: list[str] = []
    units: list[str] = []
    m_files = re.search(r"__FILES_BEGIN__\n(.*?)__FILES_END__", raw_log, re.S)
    if m_files:
        for ln in m_files.group(1).splitlines():
            p = ln.strip()
            if not p:
                continue
            if "/bin/" in p:
                binaries.append(p)
            elif p.endswith(".desktop"):
                desktops.append(p)
            elif "/systemd/system/" in p:
                units.append(p)

    # Extract non-fatal warnings from step log blocks
    for m_step in re.finditer(r"__STEP_LOG_BEGIN_([A-Z_]+)__\n(.*?)__STEP_LOG_END_\1__", raw_log, re.S):
        step_tag = m_step.group(1).lower()
        for ln in m_step.group(2).splitlines():
            s = ln.strip()
            if s and WARNING_LINE_RE.search(s):
                warnings.append(f"{step_tag}: {s[:180]}")

    level = "L5" if is_upgrade else "L4"
    passed = (len(errors) == 0) and install_ok and purge_ok and (upgrade_ok is not False)
    return LifecycleResult(
        passed=passed,
        backend=backend,
        level=level,
        package_name=expected_package.lower(),
        prior_version=prior_ver,
        target_version=target_ver,
        install_ok=install_ok,
        upgrade_ok=upgrade_ok,
        purge_ok=purge_ok,
        prior_state=prior_state,
        installed_state=installed_state,
        purged_state=purged_state,
        detected_binaries=tuple(sorted(set(binaries))[:20]),
        detected_desktop_files=tuple(sorted(set(desktops))[:20]),
        detected_systemd_units=tuple(sorted(set(units))[:20]),
        warnings=tuple(dict.fromkeys(warnings))[:20],
        errors=tuple(errors),
        duration_sec=round(duration_sec, 2),
        verified_at=ts,
        log_excerpt=raw_log[:4000],
    )


def run_container_lifecycle(
    *,
    target_deb: Path,
    expected_package: str,
    expected_target_version: str,
    offline_deps_dir: Path,
    prior_deb: Path | None = None,
    container_image: str = "ubuntu:24.04",
    timeout_sec: int = 300,
) -> LifecycleResult:
    """Execute L4 or L5 install/upgrade/purge inside an ephemeral offline podman container."""
    t0 = time.monotonic()
    tmp_dir = Path(tempfile.mkdtemp(prefix="aur_l4_ctr_"))
    payload_dir = tmp_dir / "payload"
    payload_dir.mkdir()
    try:
        target_name = "target.deb"
        shutil.copy2(target_deb, payload_dir / target_name)
        prior_name: str | None = None
        if prior_deb is not None:
            prior_name = "prior.deb"
            shutil.copy2(prior_deb, payload_dir / prior_name)

        deps_dst = payload_dir / "deps"
        deps_dst.mkdir()
        for f in offline_deps_dir.iterdir():
            if f.is_file():
                try:
                    (deps_dst / f.name).hardlink_to(f)
                except OSError:
                    shutil.copy2(f, deps_dst / f.name)

        script_text = build_guest_lifecycle_script(
            target_deb_name=target_name,
            prior_deb_name=prior_name,
            mount_device=None,
            redirect_tty=None,
            poweroff_at_end=False,
        )
        script_path = tmp_dir / "lifecycle.sh"
        script_path.write_text(script_text, encoding="utf-8")

        proc = subprocess.run(
            [
                "podman",
                "run",
                "--rm",
                "--network",
                "none",
                "--http-proxy=false",
                "-v",
                f"{payload_dir}:/mnt:ro",
                "-v",
                f"{script_path}:/run/lifecycle.sh:ro",
                container_image,
                "bash",
                "/run/lifecycle.sh",
            ],
            capture_output=True,
            timeout=timeout_sec,
        )
        combined = (
            (proc.stdout or b"").decode("utf-8", errors="replace")
            + "\n"
            + (proc.stderr or b"").decode("utf-8", errors="replace")
        )
        return parse_lifecycle_output(
            combined,
            backend="container",
            expected_package=expected_package,
            expected_target_version=expected_target_version,
            is_upgrade=(prior_deb is not None),
            duration_sec=time.monotonic() - t0,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def fetch_ubuntu_cloud_image(
    dest_dir: Path,
    *,
    base_url: str = CLOUD_IMAGE_BASE_URL,
    image_name: str = CLOUD_IMAGE_FILENAME,
    timeout_sec: int = 180,
) -> Path:
    """Download and SHA-256 verify the official Ubuntu 24.04 minimal cloud image."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    sums_url = f"{base_url.rstrip('/')}/SHA256SUMS"
    req_sums = urllib.request.Request(sums_url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req_sums, timeout=30) as resp:
        sums_text = resp.read().decode("utf-8", errors="replace")

    expected_sha = ""
    for line in sums_text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[-1].lstrip("*") == image_name:
            expected_sha = parts[0].lower()
            break
    if not expected_sha or len(expected_sha) != 64:
        raise RuntimeError(f"could not locate SHA-256 for {image_name} in {sums_url}")

    img_path = dest_dir / image_name
    if img_path.is_file():
        with img_path.open("rb") as fp:
            if hashlib.file_digest(fp, "sha256").hexdigest().lower() == expected_sha:
                return img_path

    img_url = f"{base_url.rstrip('/')}/{image_name}"
    tmp_path = img_path.with_suffix(".img.part")
    req_img = urllib.request.Request(img_url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req_img, timeout=timeout_sec) as resp, tmp_path.open("wb") as out_fp:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                out_fp.write(chunk)
        with tmp_path.open("rb") as fp:
            actual_sha = hashlib.file_digest(fp, "sha256").hexdigest().lower()
        if actual_sha != expected_sha:
            raise RuntimeError(f"cloud image SHA-256 mismatch: {actual_sha} != {expected_sha}")
        tmp_path.replace(img_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return img_path


def run_kvm_lifecycle(
    *,
    target_deb: Path,
    expected_package: str,
    expected_target_version: str,
    offline_deps_dir: Path,
    base_cloud_image: Path,
    prior_deb: Path | None = None,
    memory_mb: int = 2048,
    cpus: int = 2,
    timeout_sec: int = 240,
) -> LifecycleResult:
    """Execute L4 or L5 lifecycle verification inside an offline sandboxed QEMU/KVM VM."""
    if not base_cloud_image.is_file():
        raise FileNotFoundError(f"missing Ubuntu base cloud image: {base_cloud_image}")
    for tool in ("qemu-system-x86_64", "qemu-img", "xorriso"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"required host tool not found in PATH: {tool}")

    t0 = time.monotonic()
    tmp_dir = Path(tempfile.mkdtemp(prefix="aur_l4_kvm_"))
    try:
        disk_path = tmp_dir / "disk.qcow2"
        subprocess.run(
            [
                "qemu-img",
                "create",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(base_cloud_image.resolve()),
                str(disk_path),
                "12G",
            ],
            check=True,
            capture_output=True,
        )

        # Prepare read-only payload ISO containing target .deb, optional prior .deb, and deps/
        payload_src = tmp_dir / "payload_src"
        payload_deps = payload_src / "deps"
        payload_deps.mkdir(parents=True)
        target_name = "target.deb"
        shutil.copy2(target_deb, payload_src / target_name)
        prior_name: str | None = None
        if prior_deb is not None:
            prior_name = "prior.deb"
            shutil.copy2(prior_deb, payload_src / prior_name)
        for f in offline_deps_dir.iterdir():
            if f.is_file():
                try:
                    (payload_deps / f.name).hardlink_to(f)
                except OSError:
                    shutil.copy2(f, payload_deps / f.name)

        payload_iso = tmp_dir / "payload.iso"
        subprocess.run(
            [
                "xorriso",
                "-as",
                "mkisofs",
                "-quiet",
                "-V",
                "PAYLOAD",
                "-J",
                "-r",
                "-o",
                str(payload_iso),
                str(payload_src),
            ],
            check=True,
            capture_output=True,
        )

        # Build cloud-init seed ISO with isolated static TEST-NET-1 IP (instant networkd ready)
        seed_dir = tmp_dir / "seed"
        seed_dir.mkdir()
        (seed_dir / "meta-data").write_text(
            f"instance-id: verify-{expected_package}-{int(time.time())}\nlocal-hostname: verify-vm\n",
            encoding="utf-8",
        )
        (seed_dir / "network-config").write_text(
            "version: 2\n"
            "ethernets:\n"
            "  ens3:\n"
            "    match:\n"
            '      name: "en*"\n'
            "    addresses: [192.0.2.5/24]\n"
            "    dhcp4: false\n"
            "    dhcp6: false\n"
            "    accept-ra: false\n",
            encoding="utf-8",
        )

        guest_script = build_guest_lifecycle_script(
            target_deb_name=target_name,
            prior_deb_name=prior_name,
            mount_device="/dev/vdc",
            redirect_tty="/dev/ttyS1",
            poweroff_at_end=True,
        )
        # Standard cloud-init executable user-data script runs cleanly at cloud-final stage
        (seed_dir / "user-data").write_text(guest_script, encoding="utf-8")

        seed_iso = tmp_dir / "seed.iso"
        subprocess.run(
            [
                "xorriso",
                "-as",
                "mkisofs",
                "-quiet",
                "-V",
                "cidata",
                "-J",
                "-r",
                "-o",
                str(seed_iso),
                str(seed_dir / "user-data"),
                str(seed_dir / "meta-data"),
                str(seed_dir / "network-config"),
            ],
            check=True,
            capture_output=True,
        )

        boot_log = tmp_dir / "boot.log"
        console_log = tmp_dir / "console.log"
        boot_log.write_bytes(b"")
        console_log.write_bytes(b"")

        qemu_cmd = [
            "qemu-system-x86_64",
            "-enable-kvm",
            "-cpu",
            "host",
            "-smp",
            str(cpus),
            "-m",
            str(memory_mb),
            "-nodefaults",
            "-display",
            "none",
            "-no-reboot",
            "-netdev",
            "hubport,id=nic0,hubid=0",
            "-device",
            "virtio-net-pci,netdev=nic0",
            "-serial",
            f"file:{boot_log}",
            "-serial",
            f"file:{console_log}",
            "-drive",
            f"if=virtio,cache=unsafe,format=qcow2,file={disk_path}",
            "-drive",
            f"if=virtio,format=raw,readonly=on,file={seed_iso}",
            "-drive",
            f"if=virtio,format=raw,readonly=on,file={payload_iso}",
            "-sandbox",
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        ]
        try:
            subprocess.run(qemu_cmd, timeout=timeout_sec, capture_output=True)
        except subprocess.TimeoutExpired:
            pass

        console_text = console_log.read_text(encoding="utf-8", errors="replace")
        if not console_text.strip():
            boot_tail = boot_log.read_text(encoding="utf-8", errors="replace")[-1500:]
            console_text = f"__CONSOLE_EMPTY__\n{boot_tail}"

        return parse_lifecycle_output(
            console_text,
            backend="kvm",
            expected_package=expected_package,
            expected_target_version=expected_target_version,
            is_upgrade=(prior_deb is not None),
            duration_sec=time.monotonic() - t0,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
