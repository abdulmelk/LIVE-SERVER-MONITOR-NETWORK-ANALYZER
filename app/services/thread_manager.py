"""
Thread Manager - مدير جميع الـ Threads
"""

import logging
from app.services.metrics_thread import MetricsThread
from app.services.network_thread import NetworkThread
from app.services.process_thread import ProcessThread
from app.services.security_thread import SecurityThread
from app.services.simulation_thread import SimulationThread
# ── Mini-SIEM extension threads (new, additive only) ──────────────────────
from app.services.process_history_thread import ProcessHistoryThread
from app.services.file_monitor_thread import FileMonitorThread

logger = logging.getLogger(__name__)

_threads = {}


def start_all_threads(app=None):
    """Start all background threads.

    `app`: Flask application instance, required only by the new
    ProcessHistoryThread / FileMonitorThread (they need app_context()
    for DB access from a background thread). Existing threads do not
    use it — passing None preserves the original behaviour exactly.
    """
    global _threads

    thread_classes = {
        "metrics": (MetricsThread, {"interval": 1.0}),
        "network": (NetworkThread, {"interval": 1.5}),
        "process": (ProcessThread, {"interval": 3.0}),
        "security": (SecurityThread, {"interval": 2.0}),
        "simulation": (SimulationThread, {"interval": 0.5}),
    }

    for name, (cls, kwargs) in thread_classes.items():
        if name not in _threads or not _threads[name].is_alive():
            t = cls(**kwargs)
            t.start()
            _threads[name] = t
            logger.info(f"Started thread: {name}")

    # ── Mini-SIEM extension threads — only started if app is provided ──────
    if app is not None:
        try:
            from config.settings import config as _cfg_map
            cfg = app.config

            siem_thread_classes = {
                "process_history": (
                    ProcessHistoryThread,
                    {"app": app, "interval": cfg.get("PROCESS_HISTORY_INTERVAL", 5.0)},
                ),
                "file_monitor": (
                    FileMonitorThread,
                    {
                        "app": app,
                        "watch_paths": cfg.get("FILE_MONITOR_PATHS", []),
                        "interval": cfg.get("FILE_MONITOR_INTERVAL", 5.0),
                        "hash_max_size_mb": cfg.get("FILE_HASH_MAX_SIZE_MB", 10),
                        "max_files_per_scan": cfg.get("FILE_MONITOR_MAX_FILES_PER_SCAN", 5000),
                    },
                ),
            }

            for name, (cls, kwargs) in siem_thread_classes.items():
                if name not in _threads or not _threads[name].is_alive():
                    t = cls(**kwargs)
                    t.start()
                    _threads[name] = t
                    logger.info(f"Started thread: {name}")
        except Exception as e:
            # Never let the new feature break startup of the existing system
            logger.error(f"Mini-SIEM threads failed to start (non-fatal): {e}")

    logger.info("All threads started")


def stop_all_threads():
    """Stop all threads gracefully"""
    for name, t in _threads.items():
        try:
            t.stop()
            t.join(timeout=3)
            logger.info(f"Stopped thread: {name}")
        except Exception as e:
            logger.error(f"Error stopping {name}: {e}")
    _threads.clear()


def get_thread_health():
    """Return health status of all threads"""
    return {
        name: {
            "alive": t.is_alive(),
            "name": t.name,
        }
        for name, t in _threads.items()
    }
