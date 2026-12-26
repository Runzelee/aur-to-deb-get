"""Pure-Python Debian ar archive header and RFC-822 control metadata parser."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import VALID_DEB_PACKAGE_RE


@dataclass(frozen=True)
class ArHeaderSummary:
    """Structural summary of a Debian .deb ar archive prefix."""

    is_valid_ar: bool
    control_member: str = ""
    control_end_offset: int | None = None
    data_member: str = ""


@dataclass(frozen=True)
class DebControlMeta:
    """Normalized metadata extracted from a .deb control stanza."""

    package_raw: str
    package_lower: str
    has_uppercase: bool
    is_valid_package_name: bool
    version: str
    architecture: str
    maintainer: str
    homepage: str
    section: str
    depends: str
    description_summary: str


def parse_ar_header(prefix: bytes) -> ArHeaderSummary:
    """Inspect the ar archive header prefix of a .deb file without unpacking payloads."""
    if not prefix.startswith(b"!<arch>\n"):
        return ArHeaderSummary(is_valid_ar=False)

    pos = 8
    n = len(prefix)
    control_member = ""
    control_end: int | None = None
    data_member = ""

    while pos + 60 <= n:
        hdr = prefix[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            break
        name = hdr[0:16].decode("ascii", errors="replace").strip().rstrip("/")
        size_raw = hdr[48:58].decode("ascii", errors="replace").strip()
        try:
            size = int(size_raw)
        except ValueError:
            break
        body_start = pos + 60
        body_end = body_start + size
        if name.startswith("control.tar"):
            control_member = name
            control_end = body_end
        elif name.startswith("data.tar"):
            data_member = name
        pos = body_end + (body_end % 2)
        if body_end > n:
            break

    return ArHeaderSummary(
        is_valid_ar=True,
        control_member=control_member,
        control_end_offset=control_end,
        data_member=data_member,
    )


def parse_deb_control(raw_control: str) -> DebControlMeta:
    """Parse dpkg-deb -f output into normalized DebControlMeta."""
    fields: dict[str, str] = {}
    first_desc = ""
    current_key: str | None = None

    for line in raw_control.splitlines():
        if not line:
            continue
        if line[0] in (" ", "\t") and current_key is not None:
            fields[current_key] = fields[current_key] + " " + line.strip()
        elif ":" in line:
            key, val = line.split(":", 1)
            current_key = key.strip()
            val_s = val.strip()
            fields[current_key] = val_s
            if current_key == "Description" and not first_desc:
                first_desc = val_s

    pkg_raw = fields.get("Package", "").strip()
    pkg_lower = pkg_raw.lower()
    return DebControlMeta(
        package_raw=pkg_raw,
        package_lower=pkg_lower,
        has_uppercase=bool(pkg_raw and pkg_raw != pkg_lower),
        is_valid_package_name=bool(VALID_DEB_PACKAGE_RE.fullmatch(pkg_lower)),
        version=fields.get("Version", "").strip(),
        architecture=fields.get("Architecture", "").strip(),
        maintainer=fields.get("Maintainer", "").strip(),
        homepage=fields.get("Homepage", "").strip(),
        section=fields.get("Section", "").strip(),
        depends=fields.get("Depends", "").strip(),
        description_summary=first_desc,
    )


def versions_diverge(aur_version: str, deb_version: str) -> bool:
    """Return True if upstream AUR version and .deb control Version appear inconsistent."""
    aur_up = (aur_version or "").rsplit("-", 1)[0].split(":", 1)[-1].strip()
    deb_up = (deb_version or "").split(":", 1)[-1].strip()
    if not aur_up or not deb_up:
        return False
    return (not deb_up.startswith(aur_up)) and (aur_up not in deb_up)
