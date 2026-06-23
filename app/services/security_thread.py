"""
Security Analyzer Thread - Thread تحليل الأمان
يكتشف: Port Scanning / Brute Force / Traffic Spikes / Suspicious Activity
"""

import threading
import time
import collections
import logging
from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)

# Thresholds
PORT_SCAN_THRESHOLD = 10          # ports scanned from one IP
BRUTE_FORCE_THRESHOLD = 20        # connections from one IP
TRAFFIC_SPIKE_THRESHOLD = 50.0    # MB/s
CONNECTION_FLOOD_THRESHOLD = 100  # total connections spike


class SecurityThread(threading.Thread):
    """Thread الأمان - يحلل البيانات باستمرار"""

    def __init__(self, interval: float = 2.0):
        super().__init__(name="SecurityThread", daemon=True)
        self.interval = interval
        self._stop_event = threading.Event()
        
        # Tracking
        self._ip_ports: dict = collections.defaultdict(set)       # ip -> set of ports
        self._ip_conns: dict = collections.defaultdict(int)       # ip -> connection count
        self._ip_timestamps: dict = collections.defaultdict(list) # ip -> [timestamps]
        self._prev_total_conns: int = 0
        self._prev_bandwidth: float = 0.0
        self._alert_cooldown: dict = {}                           # ip -> last_alert_time

    def _can_alert(self, key: str, cooldown: float = 30.0) -> bool:
        """Prevent alert spam"""
        now = time.time()
        last = self._alert_cooldown.get(key, 0)
        if now - last > cooldown:
            self._alert_cooldown[key] = now
            return True
        return False

    def _analyze_connections(self, connections):
        """Analyze connections for suspicious patterns"""
        self._ip_ports.clear()
        self._ip_conns.clear()
        
        for conn in connections:
            remote_ip = conn.get("remote_ip", "")
            remote_port = conn.get("remote_port", 0)
            
            if not remote_ip or remote_ip in ("*", "0.0.0.0", "::1", "127.0.0.1"):
                continue

            self._ip_conns[remote_ip] += 1
            if remote_port and remote_port > 0:
                self._ip_ports[remote_ip].add(remote_port)

        blacklist = shared_state.blacklisted_ips

        # Port scanning detection
        for ip, ports in self._ip_ports.items():
            if ip in blacklist:
                continue
            if not shared_state.detect_port_scan:
                continue
            if len(ports) >= PORT_SCAN_THRESHOLD:
                if self._can_alert(f"portscan_{ip}"):
                    alert = {
                        "type": "port_scan",
                        "severity": "high",
                        "source_ip": ip,
                        "title": "🔍 اكتشاف Port Scanning",
                        "description": f"IP {ip} يفحص {len(ports)} منفذاً مختلفاً",
                        "ports_scanned": len(ports),
                    }
                    shared_state.add_alert(alert)
                    shared_state.suspicious_ips.add(ip)
                    shared_state.add_log(
                        "WARNING", "security",
                        f"🔍 Port Scan من {ip}: {len(ports)} منافذ",
                        "SecurityThread"
                    )

        # Brute force / connection flood per IP
        for ip, count in self._ip_conns.items():
            if ip in blacklist:
                continue
            if not shared_state.detect_brute_force:
                continue
            if count >= BRUTE_FORCE_THRESHOLD:
                if self._can_alert(f"brute_{ip}"):
                    alert = {
                        "type": "brute_force",
                        "severity": "critical",
                        "source_ip": ip,
                        "title": "🔨 هجوم Brute Force محتمل",
                        "description": f"IP {ip} له {count} اتصال نشط في وقت واحد",
                        "connection_count": count,
                    }
                    shared_state.add_alert(alert)
                    shared_state.add_log(
                        "ERROR", "security",
                        f"🔨 Brute Force محتمل من {ip}: {count} اتصال",
                        "SecurityThread"
                    )

    def _analyze_traffic(self, metrics):
        """Detect traffic spikes"""
        net_recv = metrics.get("net_recv_mb_s", 0)
        net_sent = metrics.get("net_sent_mb_s", 0)
        total = net_recv + net_sent

        if total > TRAFFIC_SPIKE_THRESHOLD and shared_state.detect_traffic_spikes:
            if self._can_alert("traffic_spike", 60):
                alert = {
                    "type": "traffic_spike",
                    "severity": "medium",
                    "source_ip": "ALL",
                    "title": "📈 ارتفاع مفاجئ في حركة المرور",
                    "description": f"إجمالي الشبكة: {total:.2f} MB/s (IN: {net_recv:.2f} + OUT: {net_sent:.2f})",
                    "total_mb_s": round(total, 2),
                }
                shared_state.add_alert(alert)
                shared_state.add_log(
                    "WARNING", "security",
                    f"📈 Traffic Spike: {total:.2f} MB/s",
                    "SecurityThread"
                )

    def _analyze_connection_flood(self, connections):
        """Detect sudden connection count spikes"""
        total = len(connections)
        prev = self._prev_total_conns
        
        if prev > 0 and total > prev * 2 and total > CONNECTION_FLOOD_THRESHOLD:
            if self._can_alert("conn_flood", 20):
                alert = {
                    "type": "connection_flood",
                    "severity": "high",
                    "source_ip": "MULTIPLE",
                    "title": "🌊 فيضان اتصالات",
                    "description": f"الاتصالات قفزت من {prev} إلى {total}",
                    "total_connections": total,
                }
                shared_state.add_alert(alert)
                shared_state.add_log(
                    "WARNING", "security",
                    f"🌊 Connection Flood: {prev} → {total}",
                    "SecurityThread"
                )

        self._prev_total_conns = total

    def run(self):
        shared_state.update_thread_status("security", True)
        shared_state.add_log("INFO", "thread", "🛡️ SecurityThread بدأ العمل", "SecurityThread")
        logger.info("SecurityThread started")

        while not self._stop_event.is_set():
            try:
                net_data = shared_state.get_network_data()
                metrics = shared_state.get_metrics()
                connections = net_data.get("connections", [])

                self._analyze_connections(connections)
                self._analyze_traffic(metrics)
                self._analyze_connection_flood(connections)

                shared_state.update_thread_status("security", True)

            except Exception as e:
                logger.error(f"SecurityThread error: {e}")
                shared_state.add_log("ERROR", "security", f"خطأ في SecurityThread: {e}", "SecurityThread")

            self._stop_event.wait(self.interval)

        shared_state.update_thread_status("security", False)
        shared_state.add_log("WARNING", "thread", "🔴 SecurityThread توقف", "SecurityThread")

    def stop(self):
        self._stop_event.set()
