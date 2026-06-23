"""
Simulation Thread - محرك المحاكاة التعليمية
⚠️ للأغراض التعليمية فقط - داخل النظام المحلي
"""

import threading
import time
import math
import logging
from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)


class SimulationThread(threading.Thread):
    """Thread محاكاة ضغط الخادم - تعليمي فقط"""

    def __init__(self, interval: float = 0.5):
        super().__init__(name="SimulationThread", daemon=True)
        self.interval = interval
        self._stop_event = threading.Event()
        self._cpu_workers = []
        self._ram_chunks = []

    def _cpu_worker(self, stop_event, intensity):
        """Worker thread for CPU stress simulation"""
        intensity_map = {"low": 0.3, "medium": 0.6, "high": 0.95}
        load = intensity_map.get(intensity, 0.5)
        while not stop_event.is_set():
            # Busy loop for `load` fraction of time
            start = time.time()
            duration = 0.1
            while time.time() - start < duration * load:
                _ = sum(i * i for i in range(1000))
            time.sleep(duration * (1 - load))

    def _start_cpu_stress(self, intensity):
        """Start CPU stress workers"""
        self._stop_cpu_workers()
        import os
        cores = min(os.cpu_count() or 1, 2)  # max 2 cores to be safe
        for _ in range(cores):
            stop_ev = threading.Event()
            t = threading.Thread(target=self._cpu_worker, args=(stop_ev, intensity), daemon=True)
            self._cpu_workers.append((t, stop_ev))
            t.start()
        shared_state.add_log("WARNING", "simulation", f"🔥 CPU Stress بدأ (intensity: {intensity})", "SimulationThread")

    def _stop_cpu_workers(self):
        for t, ev in self._cpu_workers:
            ev.set()
        self._cpu_workers.clear()

    def _start_ram_stress(self, intensity):
        """Allocate RAM chunks"""
        self._stop_ram_stress()
        intensity_map = {"low": 50, "medium": 150, "high": 300}
        mb = intensity_map.get(intensity, 100)
        try:
            chunk = bytearray(mb * 1024 * 1024)
            self._ram_chunks.append(chunk)
            shared_state.add_log("WARNING", "simulation", f"💾 RAM Stress بدأ ({mb} MB)", "SimulationThread")
        except MemoryError:
            shared_state.add_log("ERROR", "simulation", "فشل تخصيص RAM - الذاكرة غير كافية", "SimulationThread")

    def _stop_ram_stress(self):
        self._ram_chunks.clear()

    def run(self):
        shared_state.update_thread_status("simulation", True)
        shared_state.add_log("INFO", "thread", "🧪 SimulationThread بدأ العمل", "SimulationThread")

        prev_active = False
        prev_modules = {}

        while not self._stop_event.is_set():
            try:
                sim = shared_state.get_simulation_status()
                active = sim["active"]
                modules = sim["modules"]
                intensity = sim["intensity"]

                # Start/stop CPU stress
                cpu_now = modules.get("cpu", False)
                cpu_prev = prev_modules.get("cpu", False)
                if cpu_now and not cpu_prev:
                    self._start_cpu_stress(intensity)
                elif not cpu_now and cpu_prev:
                    self._stop_cpu_workers()

                # Start/stop RAM stress
                ram_now = modules.get("ram", False)
                ram_prev = prev_modules.get("ram", False)
                if ram_now and not ram_prev:
                    self._start_ram_stress(intensity)
                elif not ram_now and ram_prev:
                    self._stop_ram_stress()

                # Stop all if simulation deactivated
                if not active and prev_active:
                    self._stop_cpu_workers()
                    self._stop_ram_stress()
                    shared_state.add_log("INFO", "simulation", "✅ المحاكاة توقفت بالكامل", "SimulationThread")

                prev_active = active
                prev_modules = dict(modules)

                if active:
                    shared_state.update_thread_status("simulation", True)
                    # Log network simulation status
                    if modules.get("requests"):
                        intensity_map = {"low": 100, "medium": 500, "high": 1000}
                        rps = intensity_map.get(intensity, 300)
                        shared_state.add_log(
                            "INFO", "simulation",
                            f"📡 محاكاة طلبات: ~{rps} طلب/ثانية (تعليمي فقط)",
                            "SimulationThread"
                        )

            except Exception as e:
                logger.error(f"SimulationThread error: {e}")

            self._stop_event.wait(self.interval)

        self._stop_cpu_workers()
        self._stop_ram_stress()
        shared_state.update_thread_status("simulation", False)

    def stop(self):
        self._stop_event.set()
