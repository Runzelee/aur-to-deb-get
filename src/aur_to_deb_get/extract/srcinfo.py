"""Pure static .SRCINFO parser for extracting native .deb sources without running PKGBUILD."""

from __future__ import annotations

import collections
from dataclasses import dataclass
import re
import urllib.parse

from ..models import ALL_CHECKSUM_ALGOS, ChecksumInfo, select_strongest_checksum

GITHUB_RELEASE_RE = re.compile(
    r"^https?://github\.com/([^/]+/[^/]+)/releases/download/",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ExtractedDebSource:
    """Single HTTP(S) .deb source entry extracted statically from .SRCINFO."""

    pkgbase: str
    srcinfo_version: str
    description: str
    website: str
    src_slot: str
    alias: str
    url: str
    scheme: str
    domain: str
    domain_category: str
    is_github_release: bool
    github_repo: str
    checks: dict[str, str]
    strongest_checksum: ChecksumInfo
    supports_x86_64_or_any: bool
    is_x86_slot: bool


def extract_github_release_repo(url: str) -> str:
    """Return lowercase 'owner/repo' if url points to a GitHub Releases download asset."""
    m = GITHUB_RELEASE_RE.match(url or "")
    return m.group(1).lower() if m else ""


def classify_domain(host: str) -> str:
    """Categorize download host into coarse hosting classes."""
    h = (host or "").lower()
    if not h:
        return "unknown"
    if h in ("github.com", "objects.githubusercontent.com", "codeload.github.com") or h.endswith(".github.io"):
        return "github"
    if h == "gitlab.com" or h.startswith("gitlab."):
        return "gitlab"
    if h in ("codeberg.org", "gitea.com", "bitbucket.org"):
        return "git_forge"
    if "sourceforge.net" in h or "sf.net" in h:
        return "sourceforge"
    if h in (
        "archive.ubuntu.com",
        "security.ubuntu.com",
        "deb.debian.org",
        "ftp.debian.org",
        "launchpad.net",
        "ppa.launchpadcontent.net",
    ):
        return "distro_repo"
    if any(
        token in h
        for token in (
            "amazonaws.com",
            "cloudfront.net",
            "storage.googleapis.com",
            "digitaloceanspaces.com",
            "r2.dev",
            "blob.core.windows.net",
            "aliyuncs.com",
            "myqcloud.com",
            "qiniucdn.com",
            "cdn.",
            "dl.",
            "download.",
            "downloads.",
            "releases.",
        )
    ):
        return "vendor_or_cdn"
    return "vendor_direct"


def parse_srcinfo_global(srcinfo_text: str) -> dict[str, list[str]]:
    """Parse only the pkgbase global section of a .SRCINFO file (stop at first pkgname)."""
    fields: dict[str, list[str]] = collections.defaultdict(list)
    for line in srcinfo_text.splitlines():
        if line.startswith("pkgname = "):
            break
        s = line.strip()
        if " = " in s:
            k, v = s.split(" = ", 1)
            fields[k].append(v)
        elif s.endswith(" ="):
            fields[s[:-2]].append("")
    return fields


def extract_deb_sources(
    srcinfo_text: str,
    *,
    x86_only: bool = True,
) -> list[ExtractedDebSource]:
    """Extract all HTTP(S) .deb source entries from a .SRCINFO payload."""
    d = parse_srcinfo_global(srcinfo_text)
    pkgbase = d["pkgbase"][0] if d.get("pkgbase") else ""
    arches = set(d.get("arch", []))
    supports_x86 = bool(arches & {"x86_64", "any"})
    if x86_only and not supports_x86:
        return []

    pkgver = d["pkgver"][0] if d.get("pkgver") else ""
    pkgrel = d["pkgrel"][0] if d.get("pkgrel") else ""
    epoch = d["epoch"][0] if d.get("epoch") else ""
    if epoch and epoch != "0":
        srcinfo_version = f"{epoch}:{pkgver}-{pkgrel}" if pkgver and pkgrel else ""
    else:
        srcinfo_version = f"{pkgver}-{pkgrel}" if pkgver and pkgrel else ""

    description = d["pkgdesc"][0] if d.get("pkgdesc") else ""
    website = d["url"][0] if d.get("url") else ""

    source_keys = sorted(k for k in d.keys() if k == "source" or k.startswith("source_"))
    extracted: list[ExtractedDebSource] = []

    for sk in source_keys:
        suf = sk[len("source") :]
        is_x86_slot = suf in ("", "_x86_64")
        if x86_only and not is_x86_slot:
            continue
        src_list = d[sk]
        for idx, raw_entry in enumerate(src_list):
            alias, _, url = raw_entry.rpartition("::")
            try:
                parsed = urllib.parse.urlsplit(url)
            except ValueError:
                continue
            scheme = (parsed.scheme or "").lower()
            if scheme not in ("http", "https"):
                continue
            path_l = (parsed.path or "").lower()
            alias_l = alias.lower()
            if not (alias_l.endswith(".deb") or path_l.endswith(".deb")):
                continue

            checks: dict[str, str] = {}
            for algo in ALL_CHECKSUM_ALGOS:
                sums = d.get(f"{algo}sums{suf}", [])
                if len(sums) == len(src_list) and sums[idx] and sums[idx].upper() != "SKIP":
                    checks[algo] = sums[idx]

            domain = (parsed.hostname or "").lower()
            gh_repo = extract_github_release_repo(url)
            extracted.append(
                ExtractedDebSource(
                    pkgbase=pkgbase,
                    srcinfo_version=srcinfo_version,
                    description=description,
                    website=website,
                    src_slot=suf or "generic",
                    alias=alias,
                    url=url,
                    scheme=scheme,
                    domain=domain,
                    domain_category=classify_domain(domain),
                    is_github_release=bool(gh_repo),
                    github_repo=gh_repo,
                    checks=checks,
                    strongest_checksum=select_strongest_checksum(checks),
                    supports_x86_64_or_any=supports_x86,
                    is_x86_slot=is_x86_slot,
                )
            )
    return extracted
