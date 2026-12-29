"""Find the first matching inclusive time window in a single pass after sorting."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Protocol, TypeVar


class Timed(Protocol):
    timestamp: datetime


T = TypeVar("T", bound=Timed)


def first_window(events: list[T], seconds: int, threshold: int) -> list[T]:
    """Sort this group's events in place, keeping all ties at the end timestamp."""
    events.sort(key=lambda event: event.timestamp)
    if seconds < 0 or threshold < 1:
        raise ValueError("Expected a non-negative window and a positive threshold")
    width = timedelta(seconds=seconds)
    left = 0
    for right, event in enumerate(events):
        while event.timestamp - events[left].timestamp > width:
            left += 1
        if right - left + 1 >= threshold:
            stop = right + 1
            while stop < len(events) and events[stop].timestamp == event.timestamp:
                stop += 1
            return events[left:stop]
    return []
