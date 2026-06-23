"""
Network Monitor Thread - Thread مراقبة الشبكة
يراقب: الاتصالات / IP / Ports / Protocols / Bandwidth / MAC Addresses
"""

import threading
import time
import socket
import psutil
import logging
import collections
from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)


def _resolve_protocol(conn):
    if conn.type == socket.SOCK_STREAM:
        return "TCP"
    elif conn.type == socket.SOCK_DGRAM:
        return "UDP"
    return "OTHER"


def _format_addr(addr):
    if addr is None:
        return {"ip": "*", "port": 0}
    return {
        "ip": addr.ip if hasattr(addr, "ip") else str(addr[0]),
        "port": addr.port if hasattr(addr, "port") else int(addr[1]),
    }


def collect_mac_addresses():
    """جمع MAC Addresses لجميع الواجهات"""
    macs = {}
    try:
        addrs = psutil.net_if_addrs()
        for iface, addr_list in addrs.items():
            for addr in addr_list:
                if addr.family == psutil.AF_LINK:
                    macs[iface] = addr.address
    except Exception:
        pass
    return macs


def collect_network():
    """Collect network connections, MAC addresses, and stats"""
    connections_raw = []

    try:
        conns = psutil.net_connections(kind="all")
    except (psutil.AccessDenied, Exception):
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            conns = []

    ip_counter = collections.Counter()
    port_counter = collections.Counter()
    protocol_counter = collections.Counter()

    for c in conns:
        try:
            proto = _resolve_protocol(c)
            laddr = _format_addr(c.laddr)
            raddr = _format_addr(c.raddr) if c.raddr else {"ip": "*", "port": 0}

            conn_data = {
                "pid": c.pid or 0,
                "status": c.status or "NONE",
                "protocol": proto,
                "local_ip": laddr["ip"],
                "local_port": laddr["port"],
                "remote_ip": raddr["ip"],
                "remote_port": raddr["port"],
            }
            connections_raw.append(conn_data)

            if raddr["ip"] and raddr["ip"] not in ("*", "0.0.0.0", "127.0.0.1", "::1"):
                ip_counter[raddr["ip"]] += 1
            if raddr["port"] and raddr["port"] > 0:
                port_counter[raddr["port"]] += 1
            protocol_counter[proto] += 1

        except Exception:
            continue

    # Add process names
    pid_names = {}
    try:
        for proc in psutil.process_iter(["pid", "name"]):
            pid_names[proc.info["pid"]] = proc.info["name"]
    except Exception:
        pass

    for c in connections_raw:
        c["process"] = pid_names.get(c["pid"], "unknown")

    # Collect MAC addresses
    mac_addresses = collect_mac_addresses()

    # Simulation overlay
    sim = shared_state.get_simulation_status()
    if sim["active"] and sim["modules"].get("connections"):
        import random
        extra = {"low": 10, "medium": 30, "high": 80}.get(sim["intensity"], 20)
        for i in range(extra):
            connections_raw.append({
                "pid": 0,
                "status": "ESTABLISHED",
                "protocol": "TCP",
                "local_ip": "0.0.0.0",
                "local_port": 80,
                "remote_ip": f"192.168.{random.randint(0,255)}.{random.randint(1,254)}",
                "remote_port": random.randint(1024, 65535),
                "process": "[simulation]",
            })

    top_ips = dict(ip_counter.most_common(10))
    top_ports = dict(port_counter.most_common(10))
    top_protocols = dict(protocol_counter.most_common(5))

    return connections_raw, top_ips, top_ports, top_protocols, mac_addresses


class NetworkThread(threading.Thread):
    def __init__(self, interval: float = 1.5):
        super().__init__(name="NetworkThread", daemon=True)
        self.interval = interval
        self._stop_event = threading.Event()

    def run(self):
        shared_state.update_thread_status("network", True)
        shared_state.add_log("INFO", "thread", "🌐 NetworkThread بدأ العمل", "NetworkThread")

        update_count = 0
        while not self._stop_event.is_set():
            try:
                connections, top_ips, top_ports, top_protocols, mac_addresses = collect_network()

                if not shared_state.safe_mode:
                    time.sleep(0.002)
                    import random
                    if len(connections) > 0 and random.random() < 0.03:
                        shared_state.report_race_condition(
                            "NetworkThread vs MetricsThread: تضارب في تحديث بيانات الشبكة"
                        )

                shared_state.update_network(connections, top_ips, top_ports)

                # Update additional network data
                shared_state._acquire_lock(shared_state._network_lock)
                try:
                    shared_state.top_protocols = top_protocols
                    shared_state.mac_addresses = mac_addresses
                finally:
                    shared_state._release_lock(shared_state._network_lock)

                shared_state.update_thread_status("network", True)
                update_count += 1
                if update_count % 20 == 0:
                    shared_state.add_log("INFO", "network",
                        f"🌐 اتصالات نشطة: {len(connections)} | IPs مميزة: {len(top_ips)}",
                        "NetworkThread")

            except Exception as e:
                logger.error(f"NetworkThread error: {e}")
                shared_state.add_log("ERROR", "network", f"خطأ في NetworkThread: {e}", "NetworkThread")

            self._stop_event.wait(self.interval)

        shared_state.update_thread_status("network", False)
        shared_state.add_log("WARNING", "thread", "🔴 NetworkThread توقف", "NetworkThread")

    def stop(self):
        self._stop_event.set()
