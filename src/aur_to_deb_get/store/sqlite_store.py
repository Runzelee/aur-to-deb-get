"""SQLite adapter for reading v0.1 full-scan databases and incremental state."""

from __future__ import annotations

from dataclasses import dataclass
import datetime as dt
import json
from pathlib import Path
import sqlite3


@dataclass(frozen=True)
class CandidateEntry:
    """Single parsed .deb source entry joined from SQLite prior to deduplication."""

    entry_id: int
    pkgbase: str
    rep_name: str
    popularity: float
    num_votes: int
    has_maintainer: bool
    is_out_of_date: bool
    aur_version: str
    srcinfo_version: str
    commit_hash: str
    description: str
    aur_website: str
    url: str
    scheme: str
    domain: str
    domain_category: str
    is_github_release: bool
    checks: dict[str, str]
    checksum_strength: str
    probe_status: str
    parse_ok: bool
    package_raw: str
    package_lower: str
    has_uppercase_pkg: bool
    deb_version: str
    deb_arch: str
    deb_maintainer: str
    deb_homepage: str
    apt_sim_ok: bool | None
    apt_fail_cat: str
    apt_simulated_at: int | None
    commits_1y: int


class SqliteStore:
    """Read-only or read-write interface to the aur-to-deb-get SQLite store."""

    def __init__(self, db_path: Path | str, read_only: bool = True) -> None:
        self.db_path = Path(db_path)
        self.read_only = read_only

    def _connect(self) -> sqlite3.Connection:
        if self.read_only:
            uri = f"file:{self.db_path.resolve()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=30)
        else:
            conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    def get_overview_stats(self) -> dict[str, int | str]:
        """Return high-level scan counts from the SQLite database."""
        with self._connect() as conn:
            meta = dict(conn.execute("SELECT key, value FROM scan_meta").fetchall())
            total_bases, active_bases = conn.execute(
                """
                SELECT COUNT(*),
                       SUM(CASE WHEN has_maintainer=1 AND is_out_of_date=0 THEN 1 ELSE 0 END)
                FROM aur_pkgbases
                """
            ).fetchone()
            deb_bases, deb_entries, deb_urls = conn.execute(
                """
                SELECT COUNT(DISTINCT pkgbase), COUNT(*), COUNT(DISTINCT url)
                FROM src_entries
                WHERE is_http_deb_x86=1 AND has_maintainer=1 AND is_out_of_date=0
                """
            ).fetchone()
            parsed_ok = conn.execute(
                """
                SELECT COUNT(DISTINCT e.url)
                FROM src_entries e
                JOIN deb_controls c ON e.url = c.url
                WHERE e.is_http_deb_x86=1 AND e.has_maintainer=1 AND e.is_out_of_date=0
                  AND c.parse_ok=1
                """
            ).fetchone()[0]
            apt_tested, apt_ok, apt_uniq_ok = conn.execute(
                """
                SELECT COUNT(*),
                       SUM(CASE WHEN sim_ok=1 THEN 1 ELSE 0 END),
                       COUNT(DISTINCT CASE WHEN sim_ok=1 THEN package_lower END)
                FROM apt_simulations
                """
            ).fetchone()
        return {
            "meta_sha256": meta.get("meta_sha256", ""),
            "total_pkgbases": int(total_bases or 0),
            "active_pkgbases": int(active_bases or 0),
            "active_deb_pkgbases": int(deb_bases or 0),
            "active_deb_entries": int(deb_entries or 0),
            "active_deb_unique_urls": int(deb_urls or 0),
            "parsed_control_urls": int(parsed_ok or 0),
            "apt_tested_entries": int(apt_tested or 0),
            "apt_passed_entries": int(apt_ok or 0),
            "apt_passed_unique_packages": int(apt_uniq_ok or 0),
        }

    def load_active_parsed_entries(self) -> list[CandidateEntry]:
        """Load all maintained, up-to-date x86_64/any entries with parsed .deb control metadata."""
        sql = """
        SELECT
            e.entry_id, e.pkgbase, e.rep_name, e.popularity, e.num_votes,
            e.has_maintainer, e.is_out_of_date, e.aur_version, e.srcinfo_version,
            COALESCE(b.commit_hash, '') AS commit_hash,
            COALESCE(ap.description, '') AS description,
            COALESCE(ap.url, '') AS aur_website,
            e.url, e.scheme, e.domain, e.domain_category, e.is_github_release,
            e.checks_json, e.checksum_strength,
            COALESCE(p.status, 'unprobed') AS probe_status,
            COALESCE(c.parse_ok, 0) AS parse_ok,
            COALESCE(c.package_raw, '') AS package_raw,
            COALESCE(c.package_lower, '') AS package_lower,
            COALESCE(c.has_uppercase_pkg, 0) AS has_uppercase_pkg,
            COALESCE(c.version, '') AS deb_version,
            COALESCE(c.architecture, '') AS deb_arch,
            COALESCE(c.maintainer, '') AS deb_maintainer,
            COALESCE(c.homepage, '') AS deb_homepage,
            a.sim_ok AS apt_sim_ok,
            COALESCE(a.failure_category, '') AS apt_fail_cat,
            a.simulated_at AS apt_simulated_at,
            COALESCE(u.commits_1y, 0) AS commits_1y
        FROM src_entries e
        JOIN deb_controls c ON e.url = c.url
        LEFT JOIN url_probes p ON e.url = p.url
        LEFT JOIN apt_simulations a ON e.entry_id = a.entry_id
        LEFT JOIN update_stats u ON e.pkgbase = u.pkgbase
        LEFT JOIN aur_pkgbases b ON e.pkgbase = b.pkgbase
        LEFT JOIN aur_packages ap ON e.rep_name = ap.name
        WHERE e.is_http_deb_x86 = 1
          AND e.has_maintainer = 1
          AND e.is_out_of_date = 0
          AND c.parse_ok = 1
        ORDER BY e.popularity DESC, e.num_votes DESC, e.pkgbase ASC, e.entry_id ASC
        """
        results: list[CandidateEntry] = []
        with self._connect() as conn:
            for r in conn.execute(sql):
                try:
                    checks = json.loads(r["checks_json"] or "{}")
                except json.JSONDecodeError:
                    checks = {}
                results.append(
                    CandidateEntry(
                        entry_id=int(r["entry_id"]),
                        pkgbase=str(r["pkgbase"]),
                        rep_name=str(r["rep_name"] or r["pkgbase"]),
                        popularity=float(r["popularity"] or 0.0),
                        num_votes=int(r["num_votes"] or 0),
                        has_maintainer=bool(r["has_maintainer"]),
                        is_out_of_date=bool(r["is_out_of_date"]),
                        aur_version=str(r["aur_version"] or ""),
                        srcinfo_version=str(r["srcinfo_version"] or ""),
                        commit_hash=str(r["commit_hash"] or ""),
                        description=str(r["description"] or ""),
                        aur_website=str(r["aur_website"] or ""),
                        url=str(r["url"]),
                        scheme=str(r["scheme"] or ""),
                        domain=str(r["domain"] or ""),
                        domain_category=str(r["domain_category"] or ""),
                        is_github_release=bool(r["is_github_release"]),
                        checks=checks,
                        checksum_strength=str(r["checksum_strength"] or "none"),
                        probe_status=str(r["probe_status"] or ""),
                        parse_ok=bool(r["parse_ok"]),
                        package_raw=str(r["package_raw"] or ""),
                        package_lower=str(r["package_lower"] or ""),
                        has_uppercase_pkg=bool(r["has_uppercase_pkg"]),
                        deb_version=str(r["deb_version"] or ""),
                        deb_arch=str(r["deb_arch"] or ""),
                        deb_maintainer=str(r["deb_maintainer"] or ""),
                        deb_homepage=str(r["deb_homepage"] or ""),
                        apt_sim_ok=(None if r["apt_sim_ok"] is None else bool(r["apt_sim_ok"])),
                        apt_fail_cat=str(r["apt_fail_cat"] or ""),
                        apt_simulated_at=(None if r["apt_simulated_at"] is None else int(r["apt_simulated_at"])),
                        commits_1y=int(r["commits_1y"] or 0),
                    )
                )
        return results

    @staticmethod
    def format_utc_iso(unix_ts: int | None) -> str:
        """Convert a UNIX timestamp to a UTC ISO-8601 string."""
        if not unix_ts:
            return ""
        return dt.datetime.fromtimestamp(unix_ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
