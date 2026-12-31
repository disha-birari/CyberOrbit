"""Size-limited dict so per-host history cannot grow without bound."""
from collections import OrderedDict


class BoundedDict(OrderedDict):
    """Drops the least recently used key once `max_size` is exceeded."""

    def __init__(self, max_size: int = 20_000):
        super().__init__()
        self.max_size = max_size

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self.move_to_end(key)
        while len(self) > self.max_size:
            del self[next(iter(self))]

    def setdefault(self, key, default=None):
        if key in self:
            self.move_to_end(key)
            return self[key]
        self[key] = default
        return default
