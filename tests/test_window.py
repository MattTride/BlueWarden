from datetime import datetime, timedelta
from random import Random
from types import SimpleNamespace

from bluewarden.rules.window import first_window


def test_window_matches_exhaustive_search_with_ties_and_unsorted_input():
    rng = Random(42)
    for _ in range(250):
        times = [datetime(2026, 1, 1) + timedelta(seconds=rng.randrange(30))
                 for _ in range(rng.randrange(45))]
        seconds, threshold = rng.randrange(8), rng.randrange(1, 10)
        expected = []
        for end in sorted(times):
            group = sorted(t for t in times if end - timedelta(seconds=seconds) <= t <= end)
            if len(group) >= threshold:
                expected = group
                break
        events = [SimpleNamespace(timestamp=t) for t in times]
        assert [e.timestamp for e in first_window(events, seconds, threshold)] == expected
