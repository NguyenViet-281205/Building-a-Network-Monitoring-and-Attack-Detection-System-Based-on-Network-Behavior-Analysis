"""
WebSocket Manager
Manages WebSocket connections for real-time alert broadcasting.
Thread-safe bridge between sync IDS thread and async FastAPI.
"""

import asyncio
import json
from typing import List
from fastapi import WebSocket


class WebSocketManager:
    """
    Manages active WebSocket connections and provides
    thread-safe broadcasting from the sync IDS loop.
    """

    def __init__(self):
        self._connections: List[WebSocket] = []
        self._loop: asyncio.AbstractEventLoop = None
        self._queue: asyncio.Queue = None

    def set_event_loop(self, loop: asyncio.AbstractEventLoop):
        """Set the asyncio event loop (called from API server startup)."""
        self._loop = loop
        self._queue = asyncio.Queue()

    async def connect(self, websocket: WebSocket):
        """Accept a new WebSocket connection."""
        await websocket.accept()
        self._connections.append(websocket)
        print(f"WebSocket client connected. Total: {len(self._connections)}")

    def disconnect(self, websocket: WebSocket):
        """Remove a disconnected WebSocket."""
        if websocket in self._connections:
            self._connections.remove(websocket)
        print(f"WebSocket client disconnected. Total: {len(self._connections)}")

    def broadcast_sync(self, alert_dict: dict):
        """
        Thread-safe broadcast from the sync IDS thread.
        Schedules the broadcast on the asyncio event loop.
        """
        if self._loop is None or self._loop.is_closed():
            return
        try:
            asyncio.run_coroutine_threadsafe(
                self._broadcast_async(alert_dict), self._loop
            )
        except Exception as e:
            print(f"WebSocket schedule error: {e}")

    async def _broadcast_async(self, alert_dict: dict):
        """Send alert to all connected WebSocket clients."""
        if not self._connections:
            return

        message = json.dumps({
            "type": "new_alert",
            "data": alert_dict
        })

        disconnected = []
        for ws in self._connections:
            try:
                await ws.send_text(message)
            except Exception:
                disconnected.append(ws)

        for ws in disconnected:
            self.disconnect(ws)

    async def send_initial_data(self, websocket: WebSocket, recent_alerts: list):
        """Send initial batch of recent alerts to a newly connected client."""
        try:
            await websocket.send_text(json.dumps({
                "type": "initial_alerts",
                "data": recent_alerts
            }))
        except Exception:
            pass
