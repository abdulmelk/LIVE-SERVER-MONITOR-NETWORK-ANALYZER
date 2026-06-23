"""
WebSocket Events - أحداث الوقت الفعلي عبر SocketIO
يبث البيانات كل ثانية لجميع العملاء المتصلين
"""

import time
import threading
import logging
from flask_socketio import emit
from app import socketio
from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)

_broadcaster_thread = None
_broadcaster_lock = threading.Lock()


def _broadcast_loop(app):
    """Background thread that pushes data to all connected clients every second"""
    with app.app_context():
        tick = 0
        while True:
            try:
                metrics   = shared_state.get_metrics()
                net       = shared_state.get_network_data()
                alerts    = shared_state.get_alerts(8)
                race      = shared_state.get_race_stats()
                threads   = shared_state.get_thread_status()
                sim       = shared_state.get_simulation_status()

                # ---- metrics (includes net_recv_kb_s / net_sent_kb_s) ----
                socketio.emit("metrics_update", metrics)

                # ---- network summary ----
                socketio.emit("network_update", {
                    "connection_count": len(net["connections"]),
                    "top_ips":          net["top_ips"],
                    "top_ports":        net["top_ports"],
                    "top_protocols":    net["top_protocols"],
                    "bandwidth_in":     net["bandwidth_in"],
                    "bandwidth_out":    net["bandwidth_out"],
                    "requests_per_second": net["requests_per_second"],
                })

                # ---- alerts ----
                socketio.emit("alerts_update", {
                    "alerts": alerts,
                    "count":  len(shared_state.security_alerts),
                })

                # ---- sync / threads / simulation ----
                socketio.emit("sync_update",       race)
                socketio.emit("threads_update",    threads)
                socketio.emit("simulation_update", sim)

                # ---- history charts every 5 ticks ----
                if tick % 5 == 0:
                    socketio.emit("history_update", {
                        "cpu":      list(shared_state.cpu_history)[-30:],
                        "ram":      list(shared_state.ram_history)[-30:],
                        "net_sent": list(shared_state.net_sent_history)[-30:],
                        "net_recv": list(shared_state.net_recv_history)[-30:],
                    })

                tick += 1

            except Exception as e:
                logger.error(f"Broadcast error: {e}")

            time.sleep(1.0)


def start_broadcaster(app):
    """Start the WebSocket broadcast thread (idempotent)"""
    global _broadcaster_thread
    with _broadcaster_lock:
        if _broadcaster_thread is None or not _broadcaster_thread.is_alive():
            _broadcaster_thread = threading.Thread(
                target=_broadcast_loop,
                args=(app,),
                name="BroadcastThread",
                daemon=True
            )
            _broadcaster_thread.start()
            logger.info("WebSocket broadcaster started")


# ==================== SocketIO Event Handlers ====================

@socketio.on("connect")
def on_connect():
    logger.info("Client connected")
    shared_state.add_log("INFO", "system", "🔌 عميل جديد اتصل بـ WebSocket", "SocketIO")
    emit("metrics_update",    shared_state.get_metrics())
    emit("sync_update",       shared_state.get_race_stats())
    emit("simulation_update", shared_state.get_simulation_status())
    emit("threads_update",    shared_state.get_thread_status())


@socketio.on("disconnect")
def on_disconnect():
    logger.info("Client disconnected")
    shared_state.add_log("INFO", "system", "🔌 عميل قطع الاتصال", "SocketIO")


@socketio.on("request_logs")
def on_request_logs(data):
    limit    = data.get("limit", 100)    if data else 100
    category = data.get("category","all") if data else "all"
    level    = data.get("level","all")    if data else "all"
    logs = shared_state.get_logs(limit, category, level)
    emit("logs_response", {"logs": logs})


@socketio.on("request_processes")
def on_request_processes():
    emit("processes_response", {"processes": shared_state.get_processes()[:100]})


@socketio.on("request_connections")
def on_request_connections():
    net = shared_state.get_network_data()
    emit("connections_response", {"connections": net["connections"][:100]})
