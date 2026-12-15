"""KavachScan Pro Max — 24/7 Watchtower helpers (additive, v4.6.0).

Pure logic only: scheduling decisions and score/finding diffing. All SQLite
access stays in main.py so the existing DB layer remains untouched.
"""

from __future__ import annotations

from datetime import datetime, timedelta


def _parse_ts(value: str) -> datetime | None:
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text).replace(tzinfo=None)
    except Exception:
        return None


def is_due(last_checked_at: str, interval_hours: int, now: datetime | None = None) -> bool:
    """Return True when a target is due for its next periodic deep audit."""
    last = _parse_ts(last_checked_at)
    if last is None:
        return True
    current = now or datetime.utcnow()
    try:
        hours = max(1, min(int(interval_hours or 24), 720))
    except Exception:
        hours = 24
    return current - last >= timedelta(hours=hours)


def score_delta(previous_score: int, current_score: int) -> dict:
    """Score change with an explicit direction flag for dashboard rendering."""
    try:
        prev = int(previous_score)
        cur = int(current_score)
    except Exception:
        prev, cur = 100, 100
    delta = cur - prev
    return {
        "previous": prev,
        "current": cur,
        "delta": delta,
        "direction": "up" if delta > 0 else ("down" if delta < 0 else "flat"),
        "label": f"{'+' if delta > 0 else ''}{delta}",
    }


def diff_findings(previous_findings: list[dict], current_findings: list[dict]) -> dict:
    """Compare two finding lists and surface regressions / remediated items."""

    def key_of(f: dict) -> str:
        return (
            f"{str(f.get('title_en', '')).strip().lower()}|"
            f"{str(f.get('exact_location', '')).strip().lower()}"
        )

    prev = {key_of(f): f for f in (previous_findings or []) if isinstance(f, dict)}
    curr = {key_of(f): f for f in (current_findings or []) if isinstance(f, dict)}
    new_keys = set(curr) - set(prev)
    fixed_keys = set(prev) - set(curr)

    regressions = []
    for k in sorted(new_keys):
        f = curr[k]
        regressions.append(
            {
                "title_en": str(f.get("title_en", ""))[:180],
                "severity": str(f.get("severity", "Medium")),
                "exact_location": str(f.get("exact_location", ""))[:220],
            }
        )
    return {
        "new_count": len(regressions),
        "fixed_count": len(fixed_keys),
        "new_findings": regressions[:40],
        "fixed_titles": [str(prev[k].get("title_en", ""))[:180] for k in sorted(fixed_keys)][:40],
    }


def exposed_alerts(previous_count: int, current_count: int) -> dict:
    try:
        prev = max(0, int(previous_count or 0))
        cur = max(0, int(current_count or 0))
    except Exception:
        prev, cur = 0, 0
    added = max(0, cur - prev)
    return {
        "previous": prev,
        "current": cur,
        "new_exposed_keys": added,
        "alert": added > 0,
    }
