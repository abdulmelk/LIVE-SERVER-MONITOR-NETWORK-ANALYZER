"""
Shared State Manager - مدير الحالة المشتركة بين الـ Threads
يدعم Safe Mode (مع Locks) و Unsafe Mode (بدون Locks)
"""

import threading
import time
import collections
import logging
from typing import Any, Dict, List

# Module-level logger — writes to the root handler configured in app/__init__.py
_sys_logger = logging.getLogger(__name__)


class SharedState:
    """
    الحالة المشتركة بين جميع الـ Threads.
    - Safe Mode: يستخدم Locks لحماية البيانات
    - Unsafe Mode: بدون Locks لإظهار مشاكل Race Condition
    """

    def __init__(self):
        # Mode control
        self._safe_mode = True
        self._mode_lock = threading.Lock()  # هذا الـ lock دائماً موجود
        
        # Locks (only used in safe mode)
        self._metrics_lock = threading.RLock()
        self._network_lock = threading.RLock()
        self._process_lock = threading.RLock()
        self._alerts_lock = threading.RLock()
        self._logs_lock = threading.RLock()
        self._security_lock = threading.RLock()
        
        # ==================== METRICS ====================
        self.system_metrics: Dict = {
            "cpu_percent": 0.0,
            "cpu_per_core": [],
            "ram_percent": 0.0,
            "ram_used_mb": 0.0,
            "ram_total_mb": 0.0,
            "ram_available_mb": 0.0,
            "disk_percent": 0.0,
            "disk_used_gb": 0.0,
            "disk_total_gb": 0.0,
            "disk_read_mb_s": 0.0,
            "disk_write_mb_s": 0.0,
            "net_sent_mb_s": 0.0,
            "net_recv_mb_s": 0.0,
            "load_avg": [0.0, 0.0, 0.0],
            "uptime_seconds": 0,
            "temperature": None,
            "timestamp": time.time(),
        }
        
        # History charts
        self.cpu_history: collections.deque = collections.deque(maxlen=60)
        self.ram_history: collections.deque = collections.deque(maxlen=60)
        self.net_sent_history: collections.deque = collections.deque(maxlen=60)
        self.net_recv_history: collections.deque = collections.deque(maxlen=60)
        
        # ==================== NETWORK ====================
        self.network_connections: List[Dict] = []
        self.top_ips: Dict = {}
        self.top_ports: Dict = {}
        self.top_protocols: Dict = {}
        self.requests_per_second: float = 0.0
        self.bandwidth_in_mb_s: float = 0.0
        self.bandwidth_out_mb_s: float = 0.0
        
        # ==================== PROCESSES ====================
        self.processes: List[Dict] = []
        
        # ==================== SECURITY ====================
        self.security_alerts: collections.deque = collections.deque(maxlen=200)
        self.blacklisted_ips: set = set()
        self.whitelisted_ips: set = set()
        self.port_scan_tracker: Dict = {}    # ip -> [timestamps]
        self.connection_tracker: Dict = {}   # ip -> count
        self.suspicious_ips: set = set()
        
        # ==================== LOGS ====================
        self.live_logs: collections.deque = collections.deque(maxlen=500)
        
        # ==================== SIMULATION ====================
        self.simulation_active: bool = False
        self.simulation_modules: Dict = {
            "cpu": False,
            "ram": False,
            "network": False,
            "connections": False,
            "requests": False,
            "delay": False,
        }
        self.simulation_intensity: str = "medium"  # low, medium, high
        self._simulation_lock = threading.RLock()
        # Hardware info (collected once)
        self.hardware_info: Dict = {}
        self.mac_addresses: Dict = {}   # iface -> mac
        self.blacklisted_macs: set = set()
        
        # Security detection flags (can be toggled from UI)
        self.detect_port_scan: bool = True
        self.detect_brute_force: bool = True
        self.detect_traffic_spikes: bool = True
        self.detect_realtime: bool = True

        # ==================== ALERT SOUND SETTINGS ====================
        self.alert_sound_enabled: bool = True
        self.alert_sound_interval_sec: int = 30      # interval between periodic alerts
        self.alert_sound_duration_sec: float = 1.0   # duration of each beep
        self.alert_unsafe_mode_enabled: bool = True  # sound on unsafe mode
        self.alert_unsafe_duration_sec: float = 5.0  # duration of unsafe warning
        self.alert_last_played: float = 0.0          # timestamp of last sound
        
        # ==================== RACE CONDITION TRACKING ====================
        self.race_conditions_detected: int = 0
        self.data_corruptions: int = 0
        self.lost_updates: int = 0
        self.thread_conflicts: int = 0
        self.last_race_event: str = ""
        self._race_lock = threading.Lock()
        
        # ==================== THREAD STATUS ====================
        # كل Thread يحمل الآن مجموعة موسّعة من الإحصائيات لدعم صفحة Thread Inspector.
        # الحقول الأصلية (running/last_update/updates) محفوظة كما هي تماماً؛
        # الحقول الجديدة (started_at/errors_count/last_error/db_writes) إضافية فقط.
        _base_status = lambda running=False: {
            "running": running,
            "last_update": 0,
            "updates": 0,
            "started_at": None,
            "errors_count": 0,
            "last_error": None,
            "db_writes": 0,
        }
        self.thread_status: Dict = {
            "metrics":    _base_status(),
            "network":    _base_status(),
            "process":    _base_status(),
            "security":   _base_status(),
            # FIX: Logging uses Python's built-in logging system (not a separate Thread).
            # Mark as running=True immediately; updated each time add_log() is called.
            "logging":    {**_base_status(running=True), "last_update": time.time(), "started_at": time.time()},
            "simulation": _base_status(),
            # ── Mini-SIEM extension threads (new, additive only) ──────────
            "process_history": _base_status(),
            "file_monitor":     _base_status(),
        }

    # ==================== MODE CONTROL ====================

    @property
    def safe_mode(self) -> bool:
        with self._mode_lock:
            return self._safe_mode

    @safe_mode.setter
    def safe_mode(self, value: bool):
        with self._mode_lock:
            self._safe_mode = value

    def _acquire_lock(self, lock: threading.RLock):
        """Acquire lock only in safe mode"""
        if self._safe_mode:
            lock.acquire()

    def _release_lock(self, lock: threading.RLock):
        """Release lock only in safe mode"""
        if self._safe_mode:
            try:
                lock.release()
            except RuntimeError:
                pass

    # ==================== METRICS ACCESS ====================

    def update_metrics(self, data: Dict):
        self._acquire_lock(self._metrics_lock)
        try:
            # Simulate race condition in unsafe mode
            if not self._safe_mode:
                time.sleep(0.0001)  # tiny delay to increase race probability
            
            old_cpu = self.system_metrics.get("cpu_percent", 0)
            self.system_metrics.update(data)
            self.system_metrics["timestamp"] = time.time()
            
            # Track history
            self.cpu_history.append({
                "t": int(time.time() * 1000),
                "v": data.get("cpu_percent", 0)
            })
            self.ram_history.append({
                "t": int(time.time() * 1000),
                "v": data.get("ram_percent", 0)
            })
            self.net_sent_history.append({
                "t": int(time.time() * 1000),
                "v": data.get("net_sent_mb_s", 0)
            })
            self.net_recv_history.append({
                "t": int(time.time() * 1000),
                "v": data.get("net_recv_mb_s", 0)
            })
            
            # Unsafe mode: simulate data corruption
            if not self._safe_mode and old_cpu > 0:
                import random
                if random.random() < 0.05:  # 5% chance
                    self._simulate_data_corruption("metrics", "cpu_percent")
                    
        finally:
            self._release_lock(self._metrics_lock)

    def get_metrics(self) -> Dict:
        self._acquire_lock(self._metrics_lock)
        try:
            return dict(self.system_metrics)
        finally:
            self._release_lock(self._metrics_lock)

    # ==================== NETWORK ACCESS ====================

    def update_network(self, connections: List, top_ips: Dict, top_ports: Dict):
        self._acquire_lock(self._network_lock)
        try:
            if not self._safe_mode:
                time.sleep(0.0001)
            self.network_connections = connections[:100]  # limit to 100
            self.top_ips = top_ips
            self.top_ports = top_ports
        finally:
            self._release_lock(self._network_lock)

    def get_network_data(self) -> Dict:
        self._acquire_lock(self._network_lock)
        try:
            return {
                "connections": list(self.network_connections),
                "top_ips": dict(self.top_ips),
                "top_ports": dict(self.top_ports),
                "top_protocols": dict(self.top_protocols),
                "bandwidth_in": self.bandwidth_in_mb_s,
                "bandwidth_out": self.bandwidth_out_mb_s,
                "requests_per_second": self.requests_per_second,
                "mac_addresses": dict(self.mac_addresses),
            }
        finally:
            self._release_lock(self._network_lock)

    # ==================== PROCESS ACCESS ====================

    def update_processes(self, processes: List):
        self._acquire_lock(self._process_lock)
        try:
            self.processes = processes
        finally:
            self._release_lock(self._process_lock)

    def get_processes(self) -> List:
        self._acquire_lock(self._process_lock)
        try:
            return list(self.processes)
        finally:
            self._release_lock(self._process_lock)

    # ==================== ALERTS/SECURITY ====================

    def add_alert(self, alert: Dict):
        self._acquire_lock(self._alerts_lock)
        try:
            alert["id"] = int(time.time() * 1000)
            alert["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S")
            self.security_alerts.appendleft(alert)
        finally:
            self._release_lock(self._alerts_lock)

    def get_alerts(self, limit: int = 50) -> List:
        self._acquire_lock(self._alerts_lock)
        try:
            return list(self.security_alerts)[:limit]
        finally:
            self._release_lock(self._alerts_lock)

    # ==================== LOGS ====================

    def add_log(self, level: str, category: str, message: str, thread_name: str = ""):
        self._acquire_lock(self._logs_lock)
        try:
            import threading as th
            tname = thread_name or th.current_thread().name
            entry = {
                "id": int(time.time() * 1000000),
                "timestamp": time.strftime("%H:%M:%S"),
                "level": level,
                "category": category,
                "thread": tname,
                "message": message,
            }
            self.live_logs.appendleft(entry)
        finally:
            self._release_lock(self._logs_lock)

        # ── FIX 3a: Forward every entry to the Python logging system ───────
        # This ensures messages reach the FileHandler configured in app/__init__.py
        # and appear in logs/app.log on disk.
        log_msg = f"[{category}] ({tname}) {message}"
        lvl_upper = level.upper()
        if lvl_upper == "ERROR":
            _sys_logger.error(log_msg)
        elif lvl_upper == "WARNING":
            _sys_logger.warning(log_msg)
        elif lvl_upper == "DEBUG":
            _sys_logger.debug(log_msg)
        else:
            _sys_logger.info(log_msg)

        # ── FIX 3b: Persist to AppLog DB (best-effort, never raises) ────────
        try:
            from app import db
            from app.models import AppLog
            log_row = AppLog(
                level=level,
                category=category,
                thread_name=tname,
                message=message,
            )
            db.session.add(log_row)
            db.session.commit()
        except Exception:
            # DB may not be available in all contexts (background threads
            # before app context, failed flush, missing table on first run).
            # Always rollback so the session stays usable, then silently skip.
            # The deque (RAM) and file handler are the primary persistence layers.
            try:
                from app import db as _db
                _db.session.rollback()
            except Exception:
                pass

        # ── FIX 3c: Keep the 'logging' thread_status alive ──────────────────
        self.thread_status["logging"]["running"] = True
        self.thread_status["logging"]["last_update"] = time.time()
        self.thread_status["logging"]["updates"] += 1

    def get_logs(self, limit: int = 100, category: str = None, level: str = None) -> List:
        self._acquire_lock(self._logs_lock)
        try:
            logs = list(self.live_logs)
            if category and category != "all":
                logs = [l for l in logs if l["category"] == category]
            if level and level != "all":
                logs = [l for l in logs if l["level"] == level]
            return logs[:limit]
        finally:
            self._release_lock(self._logs_lock)

    # ==================== SIMULATION ====================

    def start_simulation(self, modules: List[str], intensity: str):
        self._acquire_lock(self._simulation_lock)
        try:
            self.simulation_active = True
            self.simulation_intensity = intensity
            for m in modules:
                if m in self.simulation_modules:
                    self.simulation_modules[m] = True
        finally:
            self._release_lock(self._simulation_lock)

    def stop_simulation(self):
        self._acquire_lock(self._simulation_lock)
        try:
            self.simulation_active = False
            for k in self.simulation_modules:
                self.simulation_modules[k] = False
        finally:
            self._release_lock(self._simulation_lock)

    def get_simulation_status(self) -> Dict:
        self._acquire_lock(self._simulation_lock)
        try:
            return {
                "active": self.simulation_active,
                "modules": dict(self.simulation_modules),
                "intensity": self.simulation_intensity,
            }
        finally:
            self._release_lock(self._simulation_lock)

    # ==================== THREAD STATUS ====================

    def update_thread_status(self, thread_name: str, running: bool):
        st = self.thread_status[thread_name]
        st["running"] = running
        st["last_update"] = time.time()
        st["updates"] += 1
        if running and st.get("started_at") is None:
            st["started_at"] = time.time()
        if not running:
            # الـ Thread توقف — نُصفّر started_at لحساب running-time بشكل صحيح لاحقاً
            st["started_at"] = None

    def record_thread_error(self, thread_name: str, error_message: str):
        """تسجيل خطأ حدث داخل Thread معيّن — يُستخدم في Thread Inspector"""
        st = self.thread_status.get(thread_name)
        if st is None:
            return
        st["errors_count"] = st.get("errors_count", 0) + 1
        st["last_error"] = {"message": str(error_message)[:500], "timestamp": time.time()}

    def record_db_write(self, thread_name: str, count: int = 1):
        """تسجيل عدد كتابات DB التي أجراها Thread معيّن — يُستخدم في Thread Inspector"""
        st = self.thread_status.get(thread_name)
        if st is None:
            return
        st["db_writes"] = st.get("db_writes", 0) + count

    def get_thread_status(self) -> Dict:
        return dict(self.thread_status)

    # ==================== RACE CONDITION SIMULATION ====================

    def _simulate_data_corruption(self, resource: str, field: str):
        """Intentionally corrupt data to demonstrate race conditions"""
        with self._race_lock:
            self.data_corruptions += 1
            self.last_race_event = f"Data corruption in {resource}.{field}"
            
        self.add_log(
            "WARNING", "thread",
            f"⚠️ Race Condition: تلف بيانات في {resource}.{field} | Data Corruption Detected",
            "UnsafeThread"
        )

    def report_race_condition(self, description: str):
        with self._race_lock:
            self.race_conditions_detected += 1
            self.last_race_event = description
        self.add_log("ERROR", "thread", f"🔴 Race Condition: {description}", "RaceDetector")

    def report_lost_update(self, description: str):
        with self._race_lock:
            self.lost_updates += 1
        self.add_log("WARNING", "thread", f"🟡 Lost Update: {description}", "RaceDetector")

    def get_race_stats(self) -> Dict:
        with self._race_lock:
            return {
                "race_conditions": self.race_conditions_detected,
                "data_corruptions": self.data_corruptions,
                "lost_updates": self.lost_updates,
                "thread_conflicts": self.thread_conflicts,
                "last_event": self.last_race_event,
                "safe_mode": self._safe_mode,
            }


# Global singleton
shared_state = SharedState()

