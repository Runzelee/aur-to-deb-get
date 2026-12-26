"""SQLite persistence layer for full-scan and incremental metadata databases."""

from .sqlite_store import CandidateEntry, SqliteStore

__all__ = ["CandidateEntry", "SqliteStore"]
