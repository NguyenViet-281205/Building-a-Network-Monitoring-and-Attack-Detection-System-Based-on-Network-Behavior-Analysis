"""
API Server
FastAPI application with REST endpoints and WebSocket for the IDS Dashboard.
"""

import asyncio
import os
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

from AlertManager.models import AlertStatus
from Api.websocket_manager import WebSocketManager

# ─── Global references (set by app.py at startup) ─────
alert_manager = None
ws_manager = WebSocketManager()


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""

    app = FastAPI(
        title="IDS Alert API",
        description="Intrusion Detection System — Alert Management API",
        version="1.0.0",
    )

    # CORS — allow Dashboard to connect
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ─── Startup Event ────────────────────────────────
    @app.on_event("startup")
    async def on_startup():
        loop = asyncio.get_event_loop()
        ws_manager.set_event_loop(loop)
        print("API Server started. Dashboard available at http://localhost:8000")

    # ─── WebSocket Endpoint ───────────────────────────
    @app.websocket("/ws/alerts")
    async def websocket_alerts(websocket: WebSocket):
        await ws_manager.connect(websocket)
        try:
            # Send recent alerts on connect
            if alert_manager:
                recent = alert_manager.get_recent_alerts(50)
                await ws_manager.send_initial_data(websocket, recent)

            # Keep connection alive — listen for client messages
            while True:
                data = await websocket.receive_text()
                # Client can send ping or other commands
                if data == "ping":
                    await websocket.send_text('{"type":"pong"}')
        except WebSocketDisconnect:
            ws_manager.disconnect(websocket)
        except Exception:
            ws_manager.disconnect(websocket)

    # ─── REST: Alerts ─────────────────────────────────
    @app.get("/api/alerts")
    async def get_alerts(
        alert_type: Optional[str] = Query(None),
        severity: Optional[int] = Query(None),
        status: Optional[int] = Query(None),
        search: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
    ):
        if not alert_manager:
            raise HTTPException(503, "AlertManager not initialized")
        return alert_manager.get_alerts(
            alert_type=alert_type,
            severity=severity,
            status=status,
            search=search,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/alerts/{alert_id}")
    async def get_alert(alert_id: str):
        if not alert_manager:
            raise HTTPException(503, "AlertManager not initialized")
        result = alert_manager.get_alert_by_id(alert_id)
        if result is None:
            raise HTTPException(404, "Alert not found")
        return result

    class StatusUpdate(BaseModel):
        status: int  # 0=NEW, 1=ACKNOWLEDGED, 2=RESOLVED

    @app.patch("/api/alerts/{alert_id}/status")
    async def update_alert_status(alert_id: str, body: StatusUpdate):
        if not alert_manager:
            raise HTTPException(503, "AlertManager not initialized")
        try:
            new_status = AlertStatus(body.status)
        except ValueError:
            raise HTTPException(400, "Invalid status. Use 0, 1, or 2.")
        ok = alert_manager.update_alert_status(alert_id, new_status)
        if not ok:
            raise HTTPException(404, "Alert not found")
        return {"message": "Status updated", "alert_id": alert_id, "status": new_status.name}

    # ─── REST: Statistics ─────────────────────────────
    @app.get("/api/stats/summary")
    async def get_stats_summary():
        if not alert_manager:
            raise HTTPException(503, "AlertManager not initialized")
        return alert_manager.get_statistics()

    @app.get("/api/stats/timeline")
    async def get_stats_timeline(
        hours: int = Query(24, ge=1, le=168),
        bucket_minutes: int = Query(10, ge=1, le=60),
    ):
        if not alert_manager:
            raise HTTPException(503, "AlertManager not initialized")
        return alert_manager.get_timeline(hours, bucket_minutes)

    # ─── REST: System ─────────────────────────────────
    @app.get("/api/system/status")
    async def get_system_status():
        if not alert_manager:
            return {"status": "initializing"}
        return alert_manager.get_system_status()

    # ─── Serve Dashboard Static Files ─────────────────
    dashboard_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "Dashboard")
    if os.path.isdir(dashboard_dir):
        @app.get("/")
        async def serve_dashboard():
            return FileResponse(os.path.join(dashboard_dir, "index.html"))

        app.mount("/static", StaticFiles(directory=dashboard_dir), name="dashboard")

    return app
