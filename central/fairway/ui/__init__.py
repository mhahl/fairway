"""Fairway Web Console UI modular blueprint package."""

from ._helpers import (
    RANGE_SECONDS,
    country_flag,
    domain_of,
    fmt_bytes,
    fmt_compact,
    fmt_dur,
    fmt_num,
    fmt_ts,
    fmt_ttl,
    fmt_utc,
    human_action,
    preview_feed_impact,
    ui_bp,
)

# Register all route modules onto ui_bp
from . import (  # noqa: E402, F401
    activity,
    alerts,
    blocklists,
    decisions,
    detectors,
    engines,
    overview,
    pow,
    settings,
)

__all__ = [
    'RANGE_SECONDS',
    'country_flag',
    'domain_of',
    'fmt_bytes',
    'fmt_compact',
    'fmt_dur',
    'fmt_num',
    'fmt_ts',
    'fmt_ttl',
    'fmt_utc',
    'human_action',
    'preview_feed_impact',
    'ui_bp',
]
