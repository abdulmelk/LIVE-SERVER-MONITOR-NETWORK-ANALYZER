"""
Process History Thread - Thread تسجيل تاريخ العمليات والاتصالات
==================================================================
ميزة جديدة (Mini-SIEM Extension) — لا تعدّل أي Thread موجود.

يقرأ هذا الـ Thread البيانات التي يجمعها ProcessThread و NetworkThread
الموجودين فعلاً (عبر shared_state) ويُسجّلها بشكل دائم في قاعدة البيانات:

  - ProcessHistory : بداية/نهاية كل عملية + مدتها + إجمالي bytes
  - ProcessConnection : كل اتصال (remote_ip:port:protocol) منسوب لعملية معينة

المنهجية:
  1. كل دورة (افتراضياً كل 5 ثوانٍ) يقرأ shared_state.get_processes()
     و shared_state.get_network_data()["connections"]
  2. لكل PID نشط حالياً:
       - إن لم يكن مسجلاً بعد → إنشاء صف ProcessHistory جديد (is_active=True)
       - إن كان مسجلاً → تحديث last_seen + peak_cpu/mem + تراكم bytes
  3. لكل PID كان نشطاً في الدورة السابقة ولم يعد ضمن العمليات الحالية
     → إغلاق الصف: end_time = الآن, duration_seconds = end-start, is_active=False
  4. لكل اتصال شبكي حالي → upsert في ProcessConnection (نفس remote_ip+port+protocol+pid)
     مع تحديث last_seen وتراكم bytes منسوبة من نسبة استهلاك العملية للشبكة
     (نفس منهجية process_thread.py التناسبية — بيانات حقيقية وليست وهمية)

القيود المُلتزَم بها:
  - لا تعديل على ProcessThread أو NetworkThread أو SharedState
  - Thread مستقل بالكامل، daemon=True، يتوقف بأمان عبر stop()
  - معالجة أخطاء شاملة لكل عملية DB لمنع تسرب استثناء يوقف الـ Thread كاملاً
"""

import threading
import time
import logging
from datetime import datetime

from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)

# فاصل افتراضي لتسجيل العمليات في DB — أبطأ من ProcessThread (3 ثوانٍ)
# عمداً، لأن DB writes أثقل من تحديث RAM، ولا حاجة لدقة الثانية في السجل التاريخي
DEFAULT_INTERVAL = 5.0


def _safe_round(value, default=0):
    try:
        return round(value)
    except Exception:
        return default


class ProcessHistoryThread(threading.Thread):
    """Thread تسجيل تاريخ العمليات والاتصالات في قاعدة البيانات"""

    def __init__(self, app=None, interval: float = DEFAULT_INTERVAL):
        super().__init__(name="ProcessHistoryThread", daemon=True)
        self.app = app
        self.interval = interval
        self._stop_event = threading.Event()

        # ذاكرة محلية: pid -> process_history.id (لتجنب استعلام DB لكل عملية كل دورة)
        self._active_pid_to_row_id: dict = {}
        # ذاكرة محلية لمفاتيح الاتصالات المُسجَّلة: (process_history_id, remote_ip, port, proto) -> connection.id
        self._conn_cache: dict = {}

    # ------------------------------------------------------------------
    def _sync_processes(self, db, ProcessHistory):
        """مطابقة العمليات الحالية مع السجل في DB: فتح/تحديث/إغلاق الصفوف"""
        processes = shared_state.get_processes()
        current_pids = set()

        now = datetime.utcnow()

        for p in processes:
            pid = p.get("pid")
            if pid is None:
                continue
            current_pids.add(pid)

            net_recv_kb = p.get("net_recv_kb", 0) or 0
            net_sent_kb = p.get("net_sent_kb", 0) or 0
            cpu = p.get("cpu_percent", 0) or 0
            mem = p.get("memory_percent", 0) or 0

            row_id = self._active_pid_to_row_id.get(pid)

            try:
                if row_id is None:
                    # عملية جديدة لم تُسجَّل بعد في هذه الجلسة → أنشئ صفاً جديداً
                    row = ProcessHistory(
                        pid=pid,
                        process_name=p.get("name", "unknown"),
                        username=p.get("username", "unknown"),
                        start_time=now,
                        end_time=None,
                        is_active=True,
                        total_bytes_sent=int(net_sent_kb * 1024),
                        total_bytes_received=int(net_recv_kb * 1024),
                        peak_cpu_percent=cpu,
                        peak_memory_percent=mem,
                        last_seen=now,
                    )
                    db.session.add(row)
                    db.session.flush()  # للحصول على row.id فوراً دون commit كامل
                    self._active_pid_to_row_id[pid] = row.id
                else:
                    row = ProcessHistory.query.get(row_id)
                    if row is None:
                        # الصف حُذف خارجياً بطريقة ما — أعد إنشاءه
                        self._active_pid_to_row_id.pop(pid, None)
                        continue
                    row.last_seen = now
                    row.total_bytes_sent = (row.total_bytes_sent or 0) + int(net_sent_kb * 1024)
                    row.total_bytes_received = (row.total_bytes_received or 0) + int(net_recv_kb * 1024)
                    row.peak_cpu_percent = max(row.peak_cpu_percent or 0, cpu)
                    row.peak_memory_percent = max(row.peak_memory_percent or 0, mem)

            except Exception as e:
                logger.error(f"ProcessHistoryThread: خطأ في تحديث PID {pid}: {e}")
                continue

        # إغلاق العمليات التي توقفت (كانت نشطة، الآن غير موجودة في القائمة الحالية)
        ended_pids = set(self._active_pid_to_row_id.keys()) - current_pids
        for pid in ended_pids:
            row_id = self._active_pid_to_row_id.pop(pid, None)
            if row_id is None:
                continue
            try:
                row = ProcessHistory.query.get(row_id)
                if row and row.is_active:
                    row.end_time = now
                    row.is_active = False
                    if row.start_time:
                        row.duration_seconds = int((now - row.start_time).total_seconds())
                    shared_state.add_log(
                        "INFO", "system",
                        f"📋 انتهت العملية: {row.process_name} (PID: {pid}) — المدة: {row.duration_seconds}s",
                        "ProcessHistoryThread"
                    )
            except Exception as e:
                logger.error(f"ProcessHistoryThread: خطأ في إغلاق PID {pid}: {e}")

        try:
            db.session.commit()
            shared_state.record_db_write("process_history", len(current_pids) + len(ended_pids))
        except Exception as e:
            logger.error(f"ProcessHistoryThread: فشل commit للعمليات: {e}")
            shared_state.record_thread_error("process_history", str(e))
            try:
                db.session.rollback()
            except Exception:
                pass

    # ------------------------------------------------------------------
    def _sync_connections(self, db, ProcessConnection):
        """تسجيل/تحديث اتصالات الشبكة المنسوبة لكل عملية نشطة"""
        net_data = shared_state.get_network_data()
        connections = net_data.get("connections", [])
        processes = {p["pid"]: p for p in shared_state.get_processes() if p.get("pid")}

        now = datetime.utcnow()
        seen_keys = set()

        for conn in connections:
            pid = conn.get("pid", 0)
            if not pid or pid not in self._active_pid_to_row_id:
                continue

            remote_ip = conn.get("remote_ip", "")
            remote_port = conn.get("remote_port", 0)
            protocol = conn.get("protocol", "TCP")

            if not remote_ip or remote_ip in ("*", "0.0.0.0", "::1", "127.0.0.1"):
                continue

            row_id = self._active_pid_to_row_id[pid]
            key = (row_id, remote_ip, remote_port, protocol)
            seen_keys.add(key)

            # نسبة استهلاك الشبكة لهذه العملية (نفس البيانات المعروضة في الواجهة، حقيقية)
            proc_info = processes.get(pid, {})
            recv_kb = proc_info.get("net_recv_kb", 0) or 0
            sent_kb = proc_info.get("net_sent_kb", 0) or 0
            num_conns_for_pid = max(1, proc_info.get("net_conns", 1) or 1)
            # توزيع تناسبي إضافي على مستوى الاتصال الواحد (إن كان للعملية أكثر من اتصال)
            recv_bytes_delta = int((recv_kb * 1024) / num_conns_for_pid)
            sent_bytes_delta = int((sent_kb * 1024) / num_conns_for_pid)

            try:
                conn_id = self._conn_cache.get(key)
                if conn_id is None:
                    existing = ProcessConnection.query.filter_by(
                        process_history_id=row_id,
                        remote_ip=remote_ip,
                        remote_port=remote_port,
                        protocol=protocol,
                    ).first()
                    if existing:
                        conn_id = existing.id
                        self._conn_cache[key] = conn_id
                        existing.last_seen = now
                        existing.bytes_sent = (existing.bytes_sent or 0) + sent_bytes_delta
                        existing.bytes_received = (existing.bytes_received or 0) + recv_bytes_delta
                    else:
                        new_conn = ProcessConnection(
                            process_history_id=row_id,
                            pid=pid,
                            remote_ip=remote_ip,
                            remote_port=remote_port,
                            protocol=protocol,
                            first_seen=now,
                            last_seen=now,
                            bytes_sent=sent_bytes_delta,
                            bytes_received=recv_bytes_delta,
                        )
                        db.session.add(new_conn)
                        db.session.flush()
                        self._conn_cache[key] = new_conn.id
                else:
                    row = ProcessConnection.query.get(conn_id)
                    if row:
                        row.last_seen = now
                        row.bytes_sent = (row.bytes_sent or 0) + sent_bytes_delta
                        row.bytes_received = (row.bytes_received or 0) + recv_bytes_delta

            except Exception as e:
                logger.error(f"ProcessHistoryThread: خطأ في تحديث اتصال {key}: {e}")
                continue

        try:
            db.session.commit()
            shared_state.record_db_write("process_history", len(seen_keys))
        except Exception as e:
            logger.error(f"ProcessHistoryThread: فشل commit للاتصالات: {e}")
            shared_state.record_thread_error("process_history", str(e))
            try:
                db.session.rollback()
            except Exception:
                pass

        # تنظيف الكاش من المفاتيح القديمة لمنع تضخم الذاكرة (memory leak prevention)
        if len(self._conn_cache) > 5000:
            self._conn_cache = {k: v for k, v in self._conn_cache.items() if k in seen_keys}

    # ------------------------------------------------------------------
    def run(self):
        shared_state.update_thread_status("process_history", True)
        shared_state.add_log("INFO", "thread", "📋 ProcessHistoryThread بدأ العمل", "ProcessHistoryThread")
        logger.info("ProcessHistoryThread started")

        if self.app is None:
            logger.error("ProcessHistoryThread: لم يُمرَّر Flask app instance — الـ Thread سيتوقف")
            shared_state.add_log(
                "ERROR", "system",
                "❌ ProcessHistoryThread: لا يمكن العمل بدون Flask app context",
                "ProcessHistoryThread"
            )
            shared_state.update_thread_status("process_history", False)
            return

        # الانتظار قليلاً لإعطاء ProcessThread فرصة لجمع أول دفعة بيانات
        time.sleep(2)

        update_count = 0
        while not self._stop_event.is_set():
            try:
                from app import db
                from app.models import ProcessHistory, ProcessConnection

                with self.app.app_context():
                    self._sync_processes(db, ProcessHistory)
                    self._sync_connections(db, ProcessConnection)

                shared_state.update_thread_status("process_history", True)
                update_count += 1
                if update_count % 12 == 0:  # كل ~60 ثانية بفاصل 5 ثوانٍ
                    shared_state.add_log(
                        "INFO", "system",
                        f"📋 تتبع العمليات: {len(self._active_pid_to_row_id)} عملية نشطة في السجل",
                        "ProcessHistoryThread"
                    )

            except Exception as e:
                logger.error(f"ProcessHistoryThread error: {e}")
                shared_state.add_log("ERROR", "system", f"خطأ في ProcessHistoryThread: {e}", "ProcessHistoryThread")
                shared_state.record_thread_error("process_history", str(e))

            self._stop_event.wait(self.interval)

        shared_state.update_thread_status("process_history", False)
        shared_state.add_log("WARNING", "thread", "🔴 ProcessHistoryThread توقف", "ProcessHistoryThread")

    def stop(self):
        self._stop_event.set()
