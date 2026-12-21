"""Thread-safe bounded pub/sub event bus for SSE streaming."""
import queue
import threading
from typing import Any, Dict, List, Tuple


class EventBus:
    """Broadcasts typed JSON events to bounded per-subscriber queues."""

    def __init__(self, max_queue_size: int = 500):
        self.max_queue_size = max_queue_size
        self._lock = threading.Lock()
        self._subscribers: List[queue.Queue] = []

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=self.max_queue_size)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def publish(self, event_type: str, data: Dict[str, Any]) -> None:
        item: Tuple[str, Dict[str, Any]] = (event_type, data)
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(item)
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(item)
                except queue.Full:
                    pass
