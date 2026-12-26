"""JSON API index exporter for client-agnostic consumption."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from ..models import PackageRecord


def export_json_index(
    records: list[PackageRecord],
    output_path: Path | str,
    *,
    generated_at_utc: str | None = None,
) -> Path:
    """Export declarative package records to a deterministic JSON catalog file."""
    ts = generated_at_utc or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {
        "schema_version": 1,
        "generated_at_utc": ts,
        "package_count": len(records),
        "packages": [
            {
                "name": r.name,
                "raw_name": r.raw_name,
                "architecture": r.architecture,
                "version": r.version,
                "pretty_name": r.pretty_name,
                "summary": r.summary,
                "website": r.website,
                "source": {
                    "provider": r.source.provider,
                    "pkgbase": r.source.pkgbase,
                    "aur_version": r.source.aur_version,
                    "commit_hash": r.source.commit_hash,
                    "type": r.source.source_type,
                    "url": r.source.url,
                    "domain": r.source.domain,
                    "is_github_release": r.source.is_github_release,
                    "github_repo": r.source.github_repo,
                },
                "checksum": {
                    "algorithm": r.checksum.algorithm,
                    "value": r.checksum.value,
                    "strength": r.checksum.strength,
                },
                "upstream": {
                    "vendor": r.upstream.vendor,
                    "channel": r.upstream.channel,
                    "policy_id": r.upstream.policy_id,
                    "commits_1y": r.upstream.commits_1y,
                    "popularity": round(r.upstream.popularity, 6),
                    "num_votes": r.upstream.num_votes,
                    "pkgbase_cluster_size": r.upstream.pkgbase_cluster_size,
                },
                "verification": {
                    "ubuntu_2404": r.verification.ubuntu_2404,
                    "ubuntu_2604": r.verification.ubuntu_2604,
                    "level": r.verification.level,
                    "verified_at": r.verification.verified_at,
                },
            }
            for r in sorted(records, key=lambda x: x.name)
        ],
    }
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    return out
