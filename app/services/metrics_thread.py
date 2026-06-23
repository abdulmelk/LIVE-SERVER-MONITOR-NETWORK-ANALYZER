"""
System Metrics Thread - Thread مراقبة موارد النظام
يجمع: CPU / RAM / Disk / Network / Temperature / Hardware Info
"""

import threading
import time
import platform
import socket
import subprocess
import psutil
import logging
from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)

_prev_disk_io = None
_prev_net_io = None
_prev_time = None
_hw_info_cache = None  # يُجمع مرة واحدة فقط


def collect_hardware_info():
    """جمع معلومات الهاردوير الكاملة - تُجمع مرة واحدة"""
    info = {}

    # ---- CPU ----
    try:
        info["cpu_brand"] = platform.processor() or "N/A"
        info["cpu_arch"] = platform.machine()
        info["cpu_physical_cores"] = psutil.cpu_count(logical=False) or 1
        info["cpu_logical_cores"] = psutil.cpu_count(logical=True) or 1
        freq = psutil.cpu_freq()
        info["cpu_freq_max_mhz"] = round(freq.max, 0) if freq else 0
        info["cpu_freq_cur_mhz"] = round(freq.current, 0) if freq else 0
    except Exception:
        info.setdefault("cpu_brand", "N/A")

    # ---- RAM ----
    try:
        ram = psutil.virtual_memory()
        info["ram_total_gb"] = round(ram.total / (1024**3), 2)
        swap = psutil.swap_memory()
        info["swap_total_gb"] = round(swap.total / (1024**3), 2)
    except Exception:
        pass

    # ---- Disks ----
    disks = []
    try:
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                disks.append({
                    "device": part.device,
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "total_gb": round(usage.total / (1024**3), 2),
                    "used_gb": round(usage.used / (1024**3), 2),
                    "free_gb": round(usage.free / (1024**3), 2),
                    "percent": usage.percent,
                })
            except Exception:
                continue
    except Exception:
        pass
    info["disks"] = disks

    # ---- Network Interfaces ----
    net_ifaces = []
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        for iface, addr_list in addrs.items():
            iface_data = {"name": iface, "ipv4": "", "ipv6": "", "mac": "", "speed_mb": 0, "is_up": False}
            for addr in addr_list:
                if addr.family == socket.AF_INET:
                    iface_data["ipv4"] = addr.address
                elif addr.family == socket.AF_INET6:
                    iface_data["ipv6"] = addr.address.split("%")[0]
                elif addr.family == psutil.AF_LINK:
                    iface_data["mac"] = addr.address
            if iface in stats:
                st = stats[iface]
                iface_data["is_up"] = st.isup
                iface_data["speed_mb"] = st.speed
            net_ifaces.append(iface_data)
    except Exception:
        pass
    info["net_interfaces"] = net_ifaces

    # ---- OS ----
    info["os_name"] = platform.system()
    info["os_version"] = platform.version()
    info["os_release"] = platform.release()
    info["hostname"] = platform.node()
    info["python_version"] = platform.python_version()

    # ---- Boot time ----
    try:
        info["boot_time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(psutil.boot_time()))
    except Exception:
        info["boot_time"] = "N/A"

    return info


def collect_metrics():
    """Collect all system metrics once"""
    global _prev_disk_io, _prev_net_io, _prev_time, _hw_info_cache

    now = time.time()
    dt = now - _prev_time if _prev_time else 1.0
    _prev_time = now

    # CPU
    cpu_percent = psutil.cpu_percent(interval=None)
    try:
        cpu_per_core = psutil.cpu_percent(percpu=True)
    except Exception:
        cpu_per_core = [cpu_percent]

    # CPU freq live
    try:
        freq = psutil.cpu_freq()
        cpu_freq_cur = round(freq.current, 0) if freq else 0
    except Exception:
        cpu_freq_cur = 0

    # RAM
    ram = psutil.virtual_memory()
    try:
        swap = psutil.swap_memory()
        swap_percent = swap.percent
        swap_used_mb = round(swap.used / (1024**2), 1)
        swap_total_mb = round(swap.total / (1024**2), 1)
    except Exception:
        swap_percent = swap_used_mb = swap_total_mb = 0.0

    # Disk usage (root)
    try:
        disk = psutil.disk_usage("/")
        disk_percent = disk.percent
        disk_used_gb = disk.used / (1024**3)
        disk_total_gb = disk.total / (1024**3)
        disk_free_gb = disk.free / (1024**3)
    except Exception:
        disk_percent = disk_used_gb = disk_total_gb = disk_free_gb = 0.0

    # Per-disk I/O
    disk_read_mb_s = disk_write_mb_s = 0.0
    try:
        curr_disk = psutil.disk_io_counters()
        if curr_disk and _prev_disk_io:
            disk_read_mb_s = max(0, (curr_disk.read_bytes - _prev_disk_io.read_bytes) / dt / (1024**2))
            disk_write_mb_s = max(0, (curr_disk.write_bytes - _prev_disk_io.write_bytes) / dt / (1024**2))
        _prev_disk_io = curr_disk
    except Exception:
        pass

    # Network I/O - total + per-interface
    net_sent_mb_s = net_recv_mb_s = 0.0
    net_sent_total_gb = net_recv_total_gb = 0.0
    try:
        curr_net = psutil.net_io_counters()
        if curr_net and _prev_net_io:
            net_sent_mb_s = max(0, (curr_net.bytes_sent - _prev_net_io.bytes_sent) / dt / (1024**2))
            net_recv_mb_s = max(0, (curr_net.bytes_recv - _prev_net_io.bytes_recv) / dt / (1024**2))
        net_sent_total_gb = round(curr_net.bytes_sent / (1024**3), 3) if curr_net else 0
        net_recv_total_gb = round(curr_net.bytes_recv / (1024**3), 3) if curr_net else 0
        _prev_net_io = curr_net
    except Exception:
        pass

    # Per-interface bandwidth
    net_interfaces_bw = {}
    try:
        per_nic = psutil.net_io_counters(pernic=True)
        for iface, c in per_nic.items():
            net_interfaces_bw[iface] = {
                "sent_gb": round(c.bytes_sent / (1024**3), 3),
                "recv_gb": round(c.bytes_recv / (1024**3), 3),
                "packets_sent": c.packets_sent,
                "packets_recv": c.packets_recv,
            }
    except Exception:
        pass

    # Load average
    try:
        load_avg = list(psutil.getloadavg())
    except Exception:
        load_avg = [0.0, 0.0, 0.0]

    # Uptime
    try:
        uptime_seconds = int(time.time() - psutil.boot_time())
    except Exception:
        uptime_seconds = 0

    # Temperatures
    temperatures = {}
    temperature = None
    try:
        temps = psutil.sensors_temperatures()
        if temps:
            for sensor_name, entries in temps.items():
                temperatures[sensor_name] = [{"label": e.label, "current": e.current, "high": e.high, "critical": e.critical} for e in entries]
                if temperature is None and entries:
                    temperature = entries[0].current
    except Exception:
        pass

    # Battery
    battery = None
    try:
        b = psutil.sensors_battery()
        if b:
            battery = {"percent": b.percent, "plugged": b.power_plugged, "secs_left": b.secsleft}
    except Exception:
        pass

    # Simulation overlay
    sim = shared_state.get_simulation_status()
    if sim["active"]:
        import random
        boost = {"low": 0.3, "medium": 0.6, "high": 0.9}.get(sim["intensity"], 0.5)
        if sim["modules"].get("cpu"):
            cpu_percent = min(100, cpu_percent + boost * 40 + random.uniform(-5, 5))
        ram_percent_sim = min(100, ram.percent + (boost * 20 if sim["modules"].get("ram") else 0))
        if sim["modules"].get("network"):
            net_sent_mb_s += boost * 5 + random.uniform(0, 2)
            net_recv_mb_s += boost * 8 + random.uniform(0, 3)
    else:
        ram_percent_sim = ram.percent

    return {
        # CPU
        "cpu_percent": round(cpu_percent, 1),
        "cpu_per_core": [round(c, 1) for c in cpu_per_core[:16]],
        "cpu_freq_cur_mhz": cpu_freq_cur,
        # RAM
        "ram_percent": round(ram_percent_sim, 1),
        "ram_used_mb": round(ram.used / (1024**2), 1),
        "ram_total_mb": round(ram.total / (1024**2), 1),
        "ram_available_mb": round(ram.available / (1024**2), 1),
        "ram_buffers_mb": round(getattr(ram, 'buffers', 0) / (1024**2), 1),
        "ram_cached_mb": round(getattr(ram, 'cached', 0) / (1024**2), 1),
        "swap_percent": round(swap_percent, 1),
        "swap_used_mb": swap_used_mb,
        "swap_total_mb": swap_total_mb,
        # Disk
        "disk_percent": round(disk_percent, 1),
        "disk_used_gb": round(disk_used_gb, 2),
        "disk_total_gb": round(disk_total_gb, 2),
        "disk_free_gb": round(disk_free_gb, 2),
        "disk_read_mb_s": round(disk_read_mb_s, 3),
        "disk_write_mb_s": round(disk_write_mb_s, 3),
        # Network
        "net_sent_mb_s": round(net_sent_mb_s, 3),
        "net_recv_mb_s": round(net_recv_mb_s, 3),
        "net_sent_kb_s": round(net_sent_mb_s * 1024, 1),
        "net_recv_kb_s": round(net_recv_mb_s * 1024, 1),
        "net_sent_total_gb": net_sent_total_gb,
        "net_recv_total_gb": net_recv_total_gb,
        "net_interfaces_bw": net_interfaces_bw,
        # System
        "load_avg": [round(x, 2) for x in load_avg],
        "uptime_seconds": uptime_seconds,
        "temperature": temperature,
        "temperatures": temperatures,
        "battery": battery,
        "platform": platform.system(),
        "hostname": platform.node(),
    }


class MetricsThread(threading.Thread):
    def __init__(self, interval: float = 1.0):
        super().__init__(name="MetricsThread", daemon=True)
        self.interval = interval
        self._stop_event = threading.Event()

    def run(self):
        global _prev_disk_io, _prev_net_io, _prev_time, _hw_info_cache
        shared_state.update_thread_status("metrics", True)
        shared_state.add_log("INFO", "thread", "🟢 MetricsThread بدأ العمل", "MetricsThread")

        try:
            _prev_disk_io = psutil.disk_io_counters()
            _prev_net_io = psutil.net_io_counters()
        except Exception:
            pass
        _prev_time = time.time()
        psutil.cpu_percent(interval=None)

        # Collect hardware info once
        _hw_info_cache = collect_hardware_info()
        shared_state.hardware_info = _hw_info_cache

        update_count = 0
        while not self._stop_event.is_set():
            try:
                metrics = collect_metrics()
                shared_state.update_metrics(metrics)
                shared_state.update_thread_status("metrics", True)
                update_count += 1
                if update_count % 30 == 0:
                    shared_state.add_log("INFO", "system",
                        f"📊 CPU: {metrics['cpu_percent']}% | RAM: {metrics['ram_percent']}% | Disk: {metrics['disk_percent']}%",
                        "MetricsThread")
            except Exception as e:
                logger.error(f"MetricsThread error: {e}")
                shared_state.add_log("ERROR", "system", f"خطأ في MetricsThread: {e}", "MetricsThread")
            self._stop_event.wait(self.interval)

        shared_state.update_thread_status("metrics", False)
        shared_state.add_log("WARNING", "thread", "🔴 MetricsThread توقف", "MetricsThread")

    def stop(self):
        self._stop_event.set()
