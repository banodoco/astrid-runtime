"""Wake local readers to recheck durable state under the store's mutex."""
from __future__ import annotations

import threading


class CommittedChanges:
    def __init__(self, mutex):
        # Condition.wait releases every recursive acquisition, including the
        # HTTP dispatch guard, then restores them before the next predicate.
        self.condition = threading.Condition(mutex)
        self.closed = False

    def committed(self) -> None:
        with self.condition:
            self.condition.notify_all()

    def close(self) -> None:
        with self.condition:
            if not self.closed:
                self.closed = True
                self.condition.notify_all()
