
import asyncio
from fastapi import WebSocket


class LiveMonitor:
    def __init__(self):
        self.connections = set()
        self.loop = None
        self.lock = asyncio.Lock()

    def set_loop(self, loop):
        self.loop = loop

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        async with self.lock:
            self.connections.add(websocket)

    async def disconnect(self, websocket: WebSocket):
        async with self.lock:
            self.connections.discard(websocket)

    async def broadcast(self, event):
        async with self.lock:
            clients = list(self.connections)

        disconnected = []

        for websocket in clients:
            try:
                await websocket.send_json({
                    "type": "new_event",
                    "data": event
                })
            except Exception:
                disconnected.append(websocket)

        if disconnected:
            async with self.lock:
                for websocket in disconnected:
                    self.connections.discard(websocket)

    def publish(self, event):
        if self.loop is None or self.loop.is_closed():
            return

        try:
            asyncio.run_coroutine_threadsafe(
                self.broadcast(event),
                self.loop
            )
        except RuntimeError:
            pass


live_monitor = LiveMonitor()


def publish_event(event):
    live_monitor.publish(event)
