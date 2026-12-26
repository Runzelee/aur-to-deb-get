"""Static .SRCINFO parser and native .deb source extractor."""

from .srcinfo import (
    ExtractedDebSource,
    classify_domain,
    extract_deb_sources,
    extract_github_release_repo,
    parse_srcinfo_global,
)

__all__ = [
    "ExtractedDebSource",
    "classify_domain",
    "extract_deb_sources",
    "extract_github_release_repo",
    "parse_srcinfo_global",
]
