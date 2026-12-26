"""Unit tests for incremental AUR metadata sync delta planning."""

from aur_to_deb_get.sync import AurPackageBaseMeta, compute_delta


def _meta(pb: str, lm: int, *, active: bool = True) -> AurPackageBaseMeta:
    return AurPackageBaseMeta(
        pkgbase=pb,
        rep_name=pb,
        version="1.0-1",
        popularity=1.0,
        num_votes=1,
        has_maintainer=active,
        is_out_of_date=False,
        first_submitted=1700000000,
        last_modified=lm,
    )


def test_compute_delta_detects_added_updated_removed_and_unchanged():
    existing = {"pkg-a": 100, "pkg-b": 200, "pkg-old": 300}
    fresh = [
        _meta("pkg-a", 100),
        _meta("pkg-b", 250),
        _meta("pkg-new", 400),
        _meta("pkg-orphan", 500, active=False),
    ]
    delta = compute_delta(existing, fresh, active_only=True)
    assert delta.added == ("pkg-new",)
    assert delta.updated == ("pkg-b",)
    assert delta.removed == ("pkg-old",)
    assert delta.unchanged_count == 1
