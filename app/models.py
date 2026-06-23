"""
Database Models - نماذج قاعدة البيانات
"""

from datetime import datetime
from app import db


class MetricSnapshot(db.Model):
    __tablename__ = "metric_snapshots"
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    cpu_percent = db.Column(db.Float, default=0.0)
    ram_percent = db.Column(db.Float, default=0.0)
    ram_used_mb = db.Column(db.Float, default=0.0)
    disk_percent = db.Column(db.Float, default=0.0)
    disk_read_mb = db.Column(db.Float, default=0.0)
    disk_write_mb = db.Column(db.Float, default=0.0)
    net_sent_mb = db.Column(db.Float, default=0.0)
    net_recv_mb = db.Column(db.Float, default=0.0)
    load_avg_1 = db.Column(db.Float, default=0.0)
    load_avg_5 = db.Column(db.Float, default=0.0)
    
    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "cpu_percent": self.cpu_percent,
            "ram_percent": self.ram_percent,
            "ram_used_mb": self.ram_used_mb,
            "disk_percent": self.disk_percent,
            "net_sent_mb": self.net_sent_mb,
            "net_recv_mb": self.net_recv_mb,
        }


class SecurityEvent(db.Model):
    __tablename__ = "security_events"
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    event_type = db.Column(db.String(64), nullable=False, index=True)  # port_scan, brute_force, spike
    severity = db.Column(db.String(16), default="medium")  # low, medium, high, critical
    source_ip = db.Column(db.String(64))
    description = db.Column(db.Text)
    is_resolved = db.Column(db.Boolean, default=False)
    
    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "description": self.description,
            "is_resolved": self.is_resolved,
        }


class BlacklistedIP(db.Model):
    __tablename__ = "blacklisted_ips"
    
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(64), unique=True, nullable=False)
    reason = db.Column(db.String(256))
    added_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def to_dict(self):
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "reason": self.reason,
            "added_at": self.added_at.isoformat(),
        }


class WhitelistedIP(db.Model):
    __tablename__ = "whitelisted_ips"
    
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(64), unique=True, nullable=False)
    note = db.Column(db.String(256))
    added_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "note": self.note,
            "added_at": self.added_at.isoformat(),
        }


class AppLog(db.Model):
    __tablename__ = "app_logs"
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    level = db.Column(db.String(16), default="INFO")
    category = db.Column(db.String(64), default="system")  # system, network, security, simulation, thread
    thread_name = db.Column(db.String(64))
    message = db.Column(db.Text)
    
    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "level": self.level,
            "category": self.category,
            "thread_name": self.thread_name,
            "message": self.message,
        }


# ============================================================================
# Mini-SIEM extension models (Process History / Network Correlation / Files)
# Added as new, independent tables. No existing table or column was modified.
# ============================================================================

class ProcessHistory(db.Model):
    """
    سجل دائم لكل عملية لوحظت في النظام: بداية، نهاية، ومجمل استهلاك الشبكة
    خلال فترة تشغيلها. يُستخدم PID + start_time كمعرف فريد للتمييز بين
    عمليات مختلفة تشترك في نفس PID (إعادة استخدام PID من نظام التشغيل).
    """
    __tablename__ = "process_history"

    id = db.Column(db.Integer, primary_key=True)
    pid = db.Column(db.Integer, nullable=False, index=True)
    process_name = db.Column(db.String(256), index=True)
    username = db.Column(db.String(128))

    start_time = db.Column(db.DateTime, index=True)
    end_time = db.Column(db.DateTime, nullable=True, index=True)
    duration_seconds = db.Column(db.Integer, default=0)

    is_active = db.Column(db.Boolean, default=True, index=True)

    total_bytes_sent = db.Column(db.BigInteger, default=0)
    total_bytes_received = db.Column(db.BigInteger, default=0)

    peak_cpu_percent = db.Column(db.Float, default=0.0)
    peak_memory_percent = db.Column(db.Float, default=0.0)

    last_seen = db.Column(db.DateTime, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "pid": self.pid,
            "process_name": self.process_name,
            "username": self.username,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "duration_seconds": self.duration_seconds,
            "is_active": self.is_active,
            "total_bytes_sent": self.total_bytes_sent,
            "total_bytes_received": self.total_bytes_received,
            "peak_cpu_percent": self.peak_cpu_percent,
            "peak_memory_percent": self.peak_memory_percent,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


class ProcessConnection(db.Model):
    """
    اتصال شبكي واحد منسوب لعملية محددة (process_history_id) مع تجميع
    bytes الفعلية المرصودة وأول/آخر ظهور لهذا الاتصال (remote_ip:port:protocol).
    """
    __tablename__ = "process_connections"

    id = db.Column(db.Integer, primary_key=True)
    process_history_id = db.Column(
        db.Integer, db.ForeignKey("process_history.id"), nullable=False, index=True
    )
    pid = db.Column(db.Integer, nullable=False, index=True)

    remote_ip = db.Column(db.String(64), index=True)
    remote_port = db.Column(db.Integer, index=True)
    protocol = db.Column(db.String(16), default="TCP")

    first_seen = db.Column(db.DateTime, index=True)
    last_seen = db.Column(db.DateTime, index=True)

    bytes_sent = db.Column(db.BigInteger, default=0)
    bytes_received = db.Column(db.BigInteger, default=0)

    def to_dict(self):
        return {
            "id": self.id,
            "process_history_id": self.process_history_id,
            "pid": self.pid,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "protocol": self.protocol,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
        }


class FileEvent(db.Model):
    """
    حدث تفاعل واحد بين عملية وملف: قراءة / كتابة / إنشاء / حذف / إعادة تسمية.
    مرتبط بالعملية عبر PID (Correlation Key) ليتيح الربط مع الشبكة لاحقاً
    باستخدام الزمن المشترك (timestamp window).
    """
    __tablename__ = "file_events"

    id = db.Column(db.Integer, primary_key=True)
    pid = db.Column(db.Integer, nullable=False, index=True)
    process_name = db.Column(db.String(256), index=True)

    operation = db.Column(db.String(16), nullable=False, index=True)  # read/write/create/delete/rename
    file_path = db.Column(db.Text, nullable=False)

    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    user = db.Column(db.String(128))

    file_size_before = db.Column(db.BigInteger, nullable=True)
    file_size_after = db.Column(db.BigInteger, nullable=True)

    hash_before = db.Column(db.String(64), nullable=True)  # SHA256 hex digest
    hash_after = db.Column(db.String(64), nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "pid": self.pid,
            "process_name": self.process_name,
            "operation": self.operation,
            "file_path": self.file_path,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "user": self.user,
            "file_size_before": self.file_size_before,
            "file_size_after": self.file_size_after,
            "hash_before": self.hash_before,
            "hash_after": self.hash_after,
        }
