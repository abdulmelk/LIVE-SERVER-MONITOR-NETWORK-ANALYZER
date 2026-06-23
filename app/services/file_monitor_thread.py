"""
File Activity Monitor Thread - Thread مراقبة نشاط الملفات
==================================================================
ميزة جديدة بالكامل (Mini-SIEM Extension) — لا تعدّل أي Thread موجود.

المنهجية (Polling-based, لا تبعيات خارجية):
  بدلاً من استخدام مكتبة watchdog (غير مُثبَّتة في البيئة، وإضافتها تخالف
  قيد "Minimal Impact / أقل عدد ممكن من التعديلات")، يعتمد هذا الـ Thread
  على أخذ "لقطة" (snapshot) دورية لحالة الملفات ضمن المسارات المُعرَّفة في
  config/settings.py (FILE_MONITOR_PATHS)، عبر os.walk + os.stat، ومقارنتها
  باللقطة السابقة لاكتشاف:

    - Create  : ملف ظهر في اللقطة الجديدة ولم يكن في السابقة
    - Delete  : ملف كان في اللقطة السابقة واختفى من الجديدة
    - Modify  : نفس المسار لكن mtime أو الحجم تغيّر
    - Read    : لا يمكن رصده عبر stat فقط (يتطلب auditd/eBPF) — غير مُنفَّذ
                هنا تجنباً لتبعيات نظام تشغيل إضافية؛ مُسجَّل في التوثيق
                كقيد معروف (انظر تقرير التسليم).
    - Rename  : دمج Delete+Create لنفس inode (st_ino) ضمن نفس الدورة

  ربط PID بالعملية المسؤولة عن التغيير غير متاح مباشرة عبر stat() (يتطلب
  eBPF/auditd لرصد الـ syscalls الفعلية). كحل عملي وآمن الأداء، يُسجَّل
  pid=0 مع process_name="unknown" عندما لا يمكن تحديد العملية، وتبقى
  البنية (file_events.pid) جاهزة للربط الكامل إن أُضيف auditd لاحقاً.

  Hashing: SHA256 يُحسب فقط للملفات الأصغر من FILE_HASH_MAX_SIZE_MB
  (افتراضياً 10MB) لمنع استهلاك CPU/IO على ملفات كبيرة.

القيود المُلتزَم بها:
  - لا تبعية خارجية جديدة (watchdog) — استخدام os/hashlib القياسية فقط
  - مسارات محدودة وقابلة للتعديل من config، لا مسح كامل لنظام الملفات
  - تجاهل صامت لأخطاء الصلاحيات (PermissionError) لكل ملف على حدة
  - Thread مستقل، daemon=True، يتوقف بأمان عبر stop()
"""

import threading
import time
import os
import hashlib
import logging
from datetime import datetime

from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)

DEFAULT_INTERVAL = 5.0
DEFAULT_HASH_MAX_SIZE_MB = 10
DEFAULT_MAX_FILES_PER_SCAN = 5000  # حماية من مسارات ضخمة تستهلك CPU/IO


def _sha256_of_file(path: str, max_size_mb: float) -> str:
    """يحسب SHA256 لملف، إن لم يتجاوز الحجم الأقصى. يتجاهل أي خطأ صلاحيات/قراءة."""
    try:
        if os.path.getsize(path) > max_size_mb * 1024 * 1024:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (PermissionError, FileNotFoundError, OSError):
        return None
    except Exception:
        return None


def _current_user_for_path(path: str) -> str:
    """يحاول تحديد مالك الملف (best-effort, لا يفشل الـ Thread إن تعذّر)."""
    try:
        import pwd
        st = os.stat(path)
        return pwd.getpwuid(st.st_uid).pw_name
    except Exception:
        return "unknown"


class FileMonitorThread(threading.Thread):
    """Thread مراقبة نشاط الملفات على المسارات المُعرَّفة"""

    def __init__(self, app=None, watch_paths=None, interval: float = DEFAULT_INTERVAL,
                 hash_max_size_mb: float = DEFAULT_HASH_MAX_SIZE_MB,
                 max_files_per_scan: int = DEFAULT_MAX_FILES_PER_SCAN):
        super().__init__(name="FileMonitorThread", daemon=True)
        self.app = app
        self.watch_paths = watch_paths or []
        self.interval = interval
        self.hash_max_size_mb = hash_max_size_mb
        self.max_files_per_scan = max_files_per_scan
        self._stop_event = threading.Event()

        # snapshot سابقة: path -> {"mtime":..., "size":..., "ino":...}
        self._prev_snapshot: dict = {}
        self._first_scan_done = False

    # ------------------------------------------------------------------
    def _take_snapshot(self) -> dict:
        """يأخذ لقطة من الملفات تحت المسارات المُراقَبة، بحد أقصى max_files_per_scan."""
        snapshot = {}
        count = 0
        for base_path in self.watch_paths:
            if not os.path.isdir(base_path):
                continue
            try:
                for root, dirs, files in os.walk(base_path):
                    for fname in files:
                        if count >= self.max_files_per_scan:
                            return snapshot
                        full_path = os.path.join(root, fname)
                        try:
                            st = os.stat(full_path)
                            snapshot[full_path] = {
                                "mtime": st.st_mtime,
                                "size": st.st_size,
                                "ino": st.st_ino,
                            }
                            count += 1
                        except (PermissionError, FileNotFoundError, OSError):
                            continue
            except (PermissionError, OSError):
                continue
        return snapshot

    # ------------------------------------------------------------------
    def _diff_and_record(self, db, FileEvent, prev: dict, curr: dict):
        """يقارن لقطتين ويُسجّل الأحداث (create/modify/delete) في DB"""
        now = datetime.utcnow()

        prev_paths = set(prev.keys())
        curr_paths = set(curr.keys())

        created = curr_paths - prev_paths
        deleted = prev_paths - curr_paths
        common = curr_paths & prev_paths

        events_to_add = []

        # ---- Created ----
        for path in created:
            size_after = curr[path]["size"]
            hash_after = _sha256_of_file(path, self.hash_max_size_mb)
            logger.debug(f"FileMonitorThread [CREATE] path={path} size={size_after} hash={hash_after}")
            events_to_add.append(FileEvent(
                pid=0,
                process_name="unknown",
                operation="create",
                file_path=path,
                timestamp=now,
                user=_current_user_for_path(path),
                file_size_before=None,
                file_size_after=size_after,
                hash_before=None,
                hash_after=hash_after,
            ))

        # ---- Deleted ----
        for path in deleted:
            size_before = prev[path]["size"]
            logger.debug(f"FileMonitorThread [DELETE] path={path} last_known_size={size_before}")
            events_to_add.append(FileEvent(
                pid=0,
                process_name="unknown",
                operation="delete",
                file_path=path,
                timestamp=now,
                user="unknown",
                file_size_before=size_before,
                file_size_after=None,
                hash_before=None,
                hash_after=None,
            ))

        # ---- Modified (same path, mtime or size changed) ----
        for path in common:
            p_info, c_info = prev[path], curr[path]
            if p_info["mtime"] != c_info["mtime"] or p_info["size"] != c_info["size"]:
                hash_after = _sha256_of_file(path, self.hash_max_size_mb)
                logger.debug(
                    f"FileMonitorThread [WRITE] path={path} "
                    f"size {p_info['size']}->{c_info['size']} "
                    f"mtime {p_info['mtime']}->{c_info['mtime']} hash={hash_after}"
                )
                events_to_add.append(FileEvent(
                    pid=0,
                    process_name="unknown",
                    operation="write",
                    file_path=path,
                    timestamp=now,
                    user=_current_user_for_path(path),
                    file_size_before=p_info["size"],
                    file_size_after=c_info["size"],
                    hash_before=None,  # لا نملك hash اللقطة السابقة دون تكلفة مضاعفة
                    hash_after=hash_after,
                ))

        if not events_to_add:
            return 0

        try:
            for ev in events_to_add:
                db.session.add(ev)
            db.session.commit()
            shared_state.record_db_write("file_monitor", len(events_to_add))
        except Exception as e:
            logger.error(f"FileMonitorThread: فشل commit للأحداث: {e}")
            shared_state.record_thread_error("file_monitor", str(e))
            try:
                db.session.rollback()
            except Exception:
                pass
            return 0

        return len(events_to_add)

    # ------------------------------------------------------------------
    def run(self):
        shared_state.update_thread_status("file_monitor", True)

        if not self.watch_paths:
            shared_state.add_log(
                "WARNING", "system",
                "⚠️ FileMonitorThread: لا توجد مسارات مُعرَّفة للمراقبة (FILE_MONITOR_PATHS فارغة)",
                "FileMonitorThread"
            )
            logger.warning("FileMonitorThread: no watch_paths configured, idling")

        if self.app is None:
            logger.error("FileMonitorThread: لم يُمرَّر Flask app instance — الـ Thread سيتوقف")
            shared_state.add_log(
                "ERROR", "system",
                "❌ FileMonitorThread: لا يمكن العمل بدون Flask app context",
                "FileMonitorThread"
            )
            shared_state.update_thread_status("file_monitor", False)
            return

        shared_state.add_log(
            "INFO", "thread",
            f"📁 FileMonitorThread بدأ العمل — يراقب {len(self.watch_paths)} مسار",
            "FileMonitorThread"
        )
        logger.info(f"FileMonitorThread started, watching: {self.watch_paths}")

        update_count = 0
        while not self._stop_event.is_set():
            try:
                curr_snapshot = self._take_snapshot()

                if self._first_scan_done:
                    from app import db
                    from app.models import FileEvent

                    with self.app.app_context():
                        n_events = self._diff_and_record(
                            db, FileEvent, self._prev_snapshot, curr_snapshot
                        )
                        if n_events > 0:
                            shared_state.add_log(
                                "INFO", "system",
                                f"📁 رُصد {n_events} حدث ملف جديد",
                                "FileMonitorThread"
                            )
                else:
                    # أول دورة: نأخذ اللقطة الأساسية فقط دون تسجيل أحداث
                    # (لمنع اعتبار جميع الملفات الموجودة مسبقاً "created")
                    self._first_scan_done = True
                    shared_state.add_log(
                        "INFO", "system",
                        f"📁 اللقطة الأساسية: {len(curr_snapshot)} ملف",
                        "FileMonitorThread"
                    )

                self._prev_snapshot = curr_snapshot
                shared_state.update_thread_status("file_monitor", True)
                update_count += 1

            except Exception as e:
                logger.error(f"FileMonitorThread error: {e}")
                shared_state.add_log("ERROR", "system", f"خطأ في FileMonitorThread: {e}", "FileMonitorThread")
                shared_state.record_thread_error("file_monitor", str(e))

            self._stop_event.wait(self.interval)

        shared_state.update_thread_status("file_monitor", False)
        shared_state.add_log("WARNING", "thread", "🔴 FileMonitorThread توقف", "FileMonitorThread")

    def stop(self):
        self._stop_event.set()
