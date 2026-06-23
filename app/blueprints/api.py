"""
REST API Blueprint - نقاط نهاية API
"""

import time
import signal
import psutil
from flask import Blueprint, jsonify, request, current_app
from app.services.shared_state import shared_state
from app import limiter, db

api_bp = Blueprint("api", __name__)


# ==================== SYSTEM METRICS ====================

@api_bp.route("/metrics")
def get_metrics():
    return jsonify(shared_state.get_metrics())


@api_bp.route("/metrics/history")
def get_metrics_history():
    return jsonify({
        "cpu": list(shared_state.cpu_history),
        "ram": list(shared_state.ram_history),
        "net_sent": list(shared_state.net_sent_history),
        "net_recv": list(shared_state.net_recv_history),
    })


@api_bp.route("/hardware")
def get_hardware():
    """معلومات الهاردوير الكاملة"""
    return jsonify(shared_state.hardware_info or {})


# ==================== NETWORK ====================

@api_bp.route("/network")
def get_network():
    return jsonify(shared_state.get_network_data())


@api_bp.route("/network/connections")
def get_connections():
    data = shared_state.get_network_data()
    limit = request.args.get("limit", 50, type=int)
    return jsonify(data["connections"][:limit])


@api_bp.route("/network/mac")
def get_mac_addresses():
    """جميع MAC Addresses"""
    return jsonify({
        "interfaces": shared_state.mac_addresses,
        "blacklisted": list(shared_state.blacklisted_macs),
    })


@api_bp.route("/network/mac/blacklist", methods=["POST"])
@limiter.limit("30/minute")
def blacklist_mac():
    data = request.get_json() or {}
    mac = data.get("mac", "").strip().upper()
    if not mac:
        return jsonify({"error": "MAC مطلوب"}), 400
    shared_state.blacklisted_macs.add(mac)
    shared_state.add_log("WARNING", "security", f"🚫 تم حظر MAC: {mac}", "API")
    return jsonify({"status": "ok", "mac": mac})


@api_bp.route("/network/mac/blacklist/<path:mac>", methods=["DELETE"])
def unblacklist_mac(mac):
    shared_state.blacklisted_macs.discard(mac.upper())
    shared_state.add_log("INFO", "security", f"✅ تم إلغاء حظر MAC: {mac}", "API")
    return jsonify({"status": "ok"})


# ==================== PROCESSES ====================

@api_bp.route("/processes")
def get_processes():
    search = request.args.get("search", "").lower()
    processes = shared_state.get_processes()
    if search:
        processes = [p for p in processes if search in p["name"].lower()]
    limit = request.args.get("limit", 50, type=int)
    return jsonify(processes[:limit])


@api_bp.route("/processes/<int:pid>/kill", methods=["POST"])
@limiter.limit("20/minute")
def kill_process(pid):
    """إنهاء عملية بواسطة PID"""
    # Security: prevent killing system-critical processes
    PROTECTED_PIDS = {1, 0}
    if pid in PROTECTED_PIDS:
        return jsonify({"error": "لا يمكن إنهاء هذه العملية - محمية من النظام"}), 403

    try:
        proc = psutil.Process(pid)
        proc_name = proc.name()
        data = request.get_json() or {}
        force = data.get("force", False)

        if force:
            proc.kill()   # SIGKILL
            method = "SIGKILL"
        else:
            proc.terminate()  # SIGTERM
            method = "SIGTERM"

        shared_state.add_log(
            "WARNING", "system",
            f"🔴 تم إنهاء العملية: {proc_name} (PID: {pid}) بـ {method}",
            "API"
        )
        return jsonify({"status": "ok", "pid": pid, "name": proc_name, "method": method})

    except psutil.NoSuchProcess:
        return jsonify({"error": f"العملية {pid} غير موجودة"}), 404
    except psutil.AccessDenied:
        return jsonify({"error": f"رفض الوصول - صلاحيات غير كافية لإنهاء PID {pid}"}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@api_bp.route("/processes/<int:pid>")
def get_process_detail(pid):
    """تفاصيل عملية محددة"""
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            return jsonify({
                "pid": pid,
                "name": proc.name(),
                "status": proc.status(),
                "cpu_percent": proc.cpu_percent(interval=0.1),
                "memory_percent": round(proc.memory_percent(), 2),
                "memory_mb": round(proc.memory_info().rss / (1024**2), 1),
                "username": proc.username(),
                "cmdline": " ".join(proc.cmdline()[:10]),
                "num_threads": proc.num_threads(),
                "create_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(proc.create_time())),
                "connections": len(proc.connections()),
                "open_files": len(proc.open_files()),
            })
    except psutil.NoSuchProcess:
        return jsonify({"error": "العملية غير موجودة"}), 404
    except psutil.AccessDenied:
        return jsonify({"error": "رفض الوصول"}), 403


# ==================== SECURITY ====================

@api_bp.route("/security/alerts")
def get_alerts():
    limit = request.args.get("limit", 50, type=int)
    return jsonify(shared_state.get_alerts(limit))


@api_bp.route("/security/alerts/<int:alert_id>/resolve", methods=["POST"])
def resolve_alert(alert_id):
    """وضع علامة على التنبيه كمحلول"""
    for alert in shared_state.security_alerts:
        if alert.get("id") == alert_id:
            alert["resolved"] = True
            break
    return jsonify({"status": "ok"})


@api_bp.route("/security/alerts/clear", methods=["POST"])
def clear_alerts():
    """مسح جميع التنبيهات"""
    shared_state.security_alerts.clear()
    shared_state.add_log("INFO", "security", "🗑️ تم مسح جميع التنبيهات", "API")
    return jsonify({"status": "ok"})


@api_bp.route("/security/blacklist", methods=["GET"])
def get_blacklist():
    return jsonify(list(shared_state.blacklisted_ips))


@api_bp.route("/security/blacklist", methods=["POST"])
@limiter.limit("30/minute")
def add_to_blacklist():
    data = request.get_json()
    ip = data.get("ip", "").strip()
    reason = data.get("reason", "يدوي")
    if not ip:
        return jsonify({"error": "IP مطلوب"}), 400
    shared_state.blacklisted_ips.add(ip)
    shared_state.add_log("INFO", "security", f"🚫 حظر IP: {ip} | السبب: {reason}", "API")
    return jsonify({"status": "ok", "ip": ip})


@api_bp.route("/security/blacklist/<ip>", methods=["DELETE"])
def remove_from_blacklist(ip):
    shared_state.blacklisted_ips.discard(ip)
    shared_state.add_log("INFO", "security", f"✅ رُفع حظر IP: {ip}", "API")
    return jsonify({"status": "ok"})


@api_bp.route("/security/whitelist", methods=["GET"])
def get_whitelist():
    return jsonify(list(shared_state.whitelisted_ips))


@api_bp.route("/security/whitelist", methods=["POST"])
def add_to_whitelist():
    data = request.get_json()
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "IP مطلوب"}), 400
    shared_state.whitelisted_ips.add(ip)
    return jsonify({"status": "ok", "ip": ip})


@api_bp.route("/security/whitelist/<ip>", methods=["DELETE"])
def remove_from_whitelist(ip):
    shared_state.whitelisted_ips.discard(ip)
    return jsonify({"status": "ok"})


@api_bp.route("/security/suspicious")
def get_suspicious():
    return jsonify(list(shared_state.suspicious_ips))


@api_bp.route("/security/suspicious/<ip>/clear", methods=["POST"])
def clear_suspicious(ip):
    shared_state.suspicious_ips.discard(ip)
    return jsonify({"status": "ok"})


# ==================== LOGS ====================

@api_bp.route("/logs")
def get_logs():
    limit = request.args.get("limit", 100, type=int)
    category = request.args.get("category", "all")
    level = request.args.get("level", "all")
    return jsonify(shared_state.get_logs(limit, category, level))


# ==================== SIMULATION ====================

@api_bp.route("/simulation/status")
def simulation_status():
    return jsonify(shared_state.get_simulation_status())


@api_bp.route("/simulation/start", methods=["POST"])
@limiter.limit("20/minute")
def start_simulation():
    data = request.get_json() or {}
    modules = data.get("modules", ["cpu"])
    intensity = data.get("intensity", "medium")
    if intensity not in ("low", "medium", "high"):
        intensity = "medium"
    shared_state.start_simulation(modules, intensity)
    shared_state.add_log("WARNING", "simulation",
        f"🧪 المحاكاة بدأت: {modules} | الشدة: {intensity} (تعليمي فقط)", "API")
    return jsonify({"status": "started", "modules": modules, "intensity": intensity})


@api_bp.route("/simulation/stop", methods=["POST"])
def stop_simulation():
    shared_state.stop_simulation()
    shared_state.add_log("INFO", "simulation", "✅ المحاكاة توقفت", "API")
    return jsonify({"status": "stopped"})


# ==================== SYNCHRONIZATION ====================

@api_bp.route("/sync/mode")
def get_sync_mode():
    return jsonify({"safe_mode": shared_state.safe_mode, "race_stats": shared_state.get_race_stats()})


@api_bp.route("/sync/mode", methods=["POST"])
def set_sync_mode():
    data = request.get_json() or {}
    mode = data.get("safe_mode", True)
    shared_state.safe_mode = mode
    shared_state.add_log("WARNING" if not mode else "INFO", "thread",
        f"🔄 وضع التشغيل: {'Safe Mode 🔒' if mode else 'Unsafe Mode ⚠️'}", "API")
    return jsonify({"status": "ok", "safe_mode": mode})


# ==================== THREAD STATUS ====================

@api_bp.route("/threads")
def get_threads():
    return jsonify(shared_state.get_thread_status())


# ==================== DASHBOARD SUMMARY ====================

@api_bp.route("/dashboard")
def get_dashboard():
    metrics = shared_state.get_metrics()
    net = shared_state.get_network_data()
    alerts = shared_state.get_alerts(10)
    sim = shared_state.get_simulation_status()
    race = shared_state.get_race_stats()
    threads = shared_state.get_thread_status()
    return jsonify({
        "metrics": metrics,
        "network": {
            "connection_count": len(net["connections"]),
            "top_ips": net["top_ips"],
            "top_ports": net["top_ports"],
            "top_protocols": net["top_protocols"],
            "bandwidth_in": net["bandwidth_in"],
            "bandwidth_out": net["bandwidth_out"],
        },
        "alerts": alerts,
        "alerts_count": len(shared_state.security_alerts),
        "simulation": sim,
        "sync": race,
        "threads": threads,
        "timestamp": int(time.time() * 1000),
    })


# ==================== SECURITY DETECTION SETTINGS ====================

@api_bp.route("/security/settings", methods=["GET"])
def get_security_settings():
    return jsonify({
        "detect_port_scan":      shared_state.detect_port_scan,
        "detect_brute_force":    shared_state.detect_brute_force,
        "detect_traffic_spikes": shared_state.detect_traffic_spikes,
        "detect_realtime":       shared_state.detect_realtime,
    })


@api_bp.route("/security/settings", methods=["POST"])
def update_security_settings():
    data = request.get_json() or {}
    for key in ("detect_port_scan","detect_brute_force","detect_traffic_spikes","detect_realtime"):
        if key in data:
            setattr(shared_state, key, bool(data[key]))
    shared_state.add_log("INFO","security",
        f"⚙️ إعدادات الكشف حُدِّثت: {data}", "API")
    return jsonify({"status": "ok"})


# ==================== ALERT SOUND SETTINGS ====================

@api_bp.route("/alerts/settings", methods=["GET"])
def get_alert_settings():
    return jsonify({
        "sound_enabled":          shared_state.alert_sound_enabled,
        "interval_sec":           shared_state.alert_sound_interval_sec,
        "duration_sec":           shared_state.alert_sound_duration_sec,
        "unsafe_mode_enabled":    shared_state.alert_unsafe_mode_enabled,
        "unsafe_duration_sec":    shared_state.alert_unsafe_duration_sec,
    })


@api_bp.route("/alerts/settings", methods=["POST"])
def update_alert_settings():
    data = request.get_json() or {}
    if "sound_enabled" in data:
        shared_state.alert_sound_enabled = bool(data["sound_enabled"])
    if "interval_sec" in data:
        v = int(data["interval_sec"])
        shared_state.alert_sound_interval_sec = max(5, min(3600, v))
    if "duration_sec" in data:
        v = float(data["duration_sec"])
        shared_state.alert_sound_duration_sec = max(0.1, min(30.0, v))
    if "unsafe_mode_enabled" in data:
        shared_state.alert_unsafe_mode_enabled = bool(data["unsafe_mode_enabled"])
    if "unsafe_duration_sec" in data:
        v = float(data["unsafe_duration_sec"])
        shared_state.alert_unsafe_duration_sec = max(0.5, min(60.0, v))
    shared_state.add_log("INFO", "system", f"🔔 إعدادات التنبيهات حُدِّثت: {data}", "API")
    return jsonify({"status": "ok"})


# ============================================================================
# Mini-SIEM Extension — Process History / Network Correlation / File Activity
# Purely additive read-only endpoints. None of the routes above were changed.
# ============================================================================

@api_bp.route("/siem/processes/history")
def siem_process_history():
    """قائمة العمليات المسجّلة في process_history (مع دعم تصفية is_active)"""
    from app.models import ProcessHistory

    active_only = request.args.get("active_only", "false").lower() == "true"
    limit = request.args.get("limit", 100, type=int)

    query = ProcessHistory.query
    if active_only:
        query = query.filter_by(is_active=True)
    records = query.order_by(ProcessHistory.start_time.desc()).limit(limit).all()
    return jsonify([r.to_dict() for r in records])


@api_bp.route("/siem/processes/<int:process_history_id>/connections")
def siem_process_connections(process_history_id):
    """جميع الاتصالات المنسوبة لعملية معيّنة (Correlation: PID -> Connections)"""
    from app.models import ProcessConnection

    limit = request.args.get("limit", 200, type=int)
    records = ProcessConnection.query.filter_by(
        process_history_id=process_history_id
    ).order_by(ProcessConnection.last_seen.desc()).limit(limit).all()
    return jsonify([r.to_dict() for r in records])


@api_bp.route("/siem/files/events")
def siem_file_events():
    """قائمة أحداث الملفات الأخيرة، مع دعم تصفية بـ pid / operation"""
    from app.models import FileEvent

    pid_filter = request.args.get("pid", type=int)
    operation = request.args.get("operation", "").strip().lower()
    limit = request.args.get("limit", 100, type=int)

    query = FileEvent.query
    if pid_filter:
        query = query.filter_by(pid=pid_filter)
    if operation in ("read", "write", "create", "delete", "rename"):
        query = query.filter_by(operation=operation)

    records = query.order_by(FileEvent.timestamp.desc()).limit(limit).all()
    return jsonify([r.to_dict() for r in records])


@api_bp.route("/siem/correlation/<int:pid>")
def siem_correlation_by_pid(pid):
    """
    Correlation Engine — يربط بيانات العملية + اتصالاتها + أحداث ملفاتها
    عبر PID المشترك، مع ترتيب زمني موحّد لكل الأحداث (Time Dimension).
    """
    from app.models import ProcessHistory, ProcessConnection, FileEvent

    history_records = ProcessHistory.query.filter_by(pid=pid).all()
    history_ids = [h.id for h in history_records]

    connections = []
    if history_ids:
        connections = ProcessConnection.query.filter(
            ProcessConnection.process_history_id.in_(history_ids)
        ).order_by(ProcessConnection.first_seen.asc()).limit(500).all()

    file_events = FileEvent.query.filter_by(pid=pid).order_by(
        FileEvent.timestamp.asc()
    ).limit(500).all()

    # دمج الأحداث في خط زمني واحد (Time Dimension correlation)
    timeline = []
    for c in connections:
        timeline.append({
            "type": "network",
            "timestamp": c.first_seen.isoformat() if c.first_seen else None,
            "detail": f"اتصال بـ {c.remote_ip}:{c.remote_port} ({c.protocol})",
        })
    for f in file_events:
        timeline.append({
            "type": "file",
            "timestamp": f.timestamp.isoformat() if f.timestamp else None,
            "detail": f"{f.operation} → {f.file_path}",
        })
    timeline.sort(key=lambda e: e["timestamp"] or "")

    return jsonify({
        "pid": pid,
        "process_history": [h.to_dict() for h in history_records],
        "connections": [c.to_dict() for c in connections],
        "file_events": [f.to_dict() for f in file_events],
        "timeline": timeline,
    })


# ============================================================================
# Process History Page — Summary, Paginated Table, Filters
# ============================================================================

@api_bp.route("/siem/processes/summary")
def siem_processes_summary():
    """Summary Cards لصفحة Process History"""
    from app.models import ProcessHistory, ProcessConnection
    from datetime import datetime, timedelta

    today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)

    active_count = ProcessHistory.query.filter_by(is_active=True).count()
    today_count = ProcessHistory.query.filter(ProcessHistory.start_time >= today_start).count()
    total_count = ProcessHistory.query.count()

    # SUM يُحسب عبر func.sum لتجنب تحميل كل الصفوف في الذاكرة
    sums = db.session.query(
        db.func.coalesce(db.func.sum(ProcessHistory.total_bytes_sent), 0),
        db.func.coalesce(db.func.sum(ProcessHistory.total_bytes_received), 0),
    ).one()
    total_upload, total_download = sums

    unique_ips = db.session.query(
        db.func.count(db.distinct(ProcessConnection.remote_ip))
    ).scalar() or 0

    total_connections = ProcessConnection.query.count()

    return jsonify({
        "active_processes": active_count,
        "processes_today": today_count,
        "total_records": total_count,
        "total_upload_bytes": int(total_upload or 0),
        "total_download_bytes": int(total_download or 0),
        "unique_remote_ips": unique_ips,
        "total_connections": total_connections,
    })


@api_bp.route("/siem/processes/list")
def siem_processes_list():
    """
    جدول العمليات مع Pagination وفلاتر (process_name, pid, time range, active/finished).
    يدعم: page, per_page, process_name, pid, start, end, status (active|finished|all)
    """
    from app.models import ProcessHistory, ProcessConnection
    from datetime import datetime

    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 25, type=int), 200)  # حد أقصى لمنع استعلام ضخم
    name_filter = request.args.get("process_name", "").strip()
    pid_filter = request.args.get("pid", type=int)
    status = request.args.get("status", "all").strip().lower()
    start = request.args.get("start")
    end = request.args.get("end")

    query = ProcessHistory.query
    if name_filter:
        query = query.filter(ProcessHistory.process_name.contains(name_filter))
    if pid_filter:
        query = query.filter(ProcessHistory.pid == pid_filter)
    if status == "active":
        query = query.filter_by(is_active=True)
    elif status == "finished":
        query = query.filter_by(is_active=False)
    if start:
        try:
            query = query.filter(ProcessHistory.start_time >= datetime.fromisoformat(start))
        except ValueError:
            pass
    if end:
        try:
            query = query.filter(ProcessHistory.start_time <= datetime.fromisoformat(end))
        except ValueError:
            pass

    query = query.order_by(ProcessHistory.start_time.desc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)

    items = []
    for r in pagination.items:
        conn_count = ProcessConnection.query.filter_by(process_history_id=r.id).count()
        ip_count = db.session.query(
            db.func.count(db.distinct(ProcessConnection.remote_ip))
        ).filter(ProcessConnection.process_history_id == r.id).scalar() or 0
        row = r.to_dict()
        row["connections_count"] = conn_count
        row["remote_ip_count"] = ip_count
        items.append(row)

    return jsonify({
        "items": items,
        "page": pagination.page,
        "per_page": per_page,
        "total": pagination.total,
        "pages": pagination.pages,
    })


@api_bp.route("/siem/processes/<int:process_history_id>/details")
def siem_process_details(process_history_id):
    """Process Details Drawer/Modal — كل الاتصالات + IPs + Ports + Protocols لعملية معينة"""
    from app.models import ProcessHistory, ProcessConnection

    proc = ProcessHistory.query.get(process_history_id)
    if proc is None:
        return jsonify({"error": "Process history record not found"}), 404

    connections = ProcessConnection.query.filter_by(
        process_history_id=process_history_id
    ).order_by(ProcessConnection.last_seen.desc()).all()

    return jsonify({
        "process": proc.to_dict(),
        "connections": [c.to_dict() for c in connections],
        "unique_ips": sorted(set(c.remote_ip for c in connections)),
        "unique_ports": sorted(set(c.remote_port for c in connections)),
        "protocols": sorted(set(c.protocol for c in connections)),
    })


# ============================================================================
# File Activity Page — Summary, Paginated Table, Filters, Details
# ============================================================================

@api_bp.route("/siem/files/summary")
def siem_files_summary():
    """Summary Cards لصفحة File Activity"""
    from app.models import FileEvent

    total = FileEvent.query.count()
    counts = {}
    for op in ("read", "write", "create", "delete", "rename"):
        counts[op] = FileEvent.query.filter_by(operation=op).count()

    return jsonify({
        "total_events": total,
        "reads": counts["read"],
        "writes": counts["write"],
        "creates": counts["create"],
        "deletes": counts["delete"],
        "renames": counts["rename"],
    })


@api_bp.route("/siem/files/list")
def siem_files_list():
    """
    جدول أحداث الملفات مع Pagination وفلاتر شاملة:
    operation, process_name, pid, file_name (يبحث ضمن file_path), time range
    """
    from app.models import FileEvent
    from datetime import datetime

    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 25, type=int), 200)
    operation = request.args.get("operation", "").strip().lower()
    process_name = request.args.get("process_name", "").strip()
    pid_filter = request.args.get("pid", type=int)
    file_name = request.args.get("file_name", "").strip()
    start = request.args.get("start")
    end = request.args.get("end")

    query = FileEvent.query
    if operation in ("read", "write", "create", "delete", "rename"):
        query = query.filter_by(operation=operation)
    if process_name:
        query = query.filter(FileEvent.process_name.contains(process_name))
    if pid_filter:
        query = query.filter_by(pid=pid_filter)
    if file_name:
        query = query.filter(FileEvent.file_path.contains(file_name))
    if start:
        try:
            query = query.filter(FileEvent.timestamp >= datetime.fromisoformat(start))
        except ValueError:
            pass
    if end:
        try:
            query = query.filter(FileEvent.timestamp <= datetime.fromisoformat(end))
        except ValueError:
            pass

    query = query.order_by(FileEvent.timestamp.desc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        "items": [r.to_dict() for r in pagination.items],
        "page": pagination.page,
        "per_page": per_page,
        "total": pagination.total,
        "pages": pagination.pages,
    })


@api_bp.route("/siem/files/<int:file_event_id>/details")
def siem_file_event_details(file_event_id):
    """
    File Event Details — تفاصيل حدث ملف واحد، مع محاولة ربطه بنشاط شبكي
    لنفس PID في نطاق زمني قريب (Network Correlation Dimension).
    """
    from app.models import FileEvent, ProcessHistory, ProcessConnection
    from datetime import timedelta

    ev = FileEvent.query.get(file_event_id)
    if ev is None:
        return jsonify({"error": "File event not found"}), 404

    related_process = None
    related_network = []

    if ev.pid:
        proc = ProcessHistory.query.filter_by(pid=ev.pid).order_by(
            ProcessHistory.start_time.desc()
        ).first()
        if proc:
            related_process = proc.to_dict()
            # نشاط شبكي قريب زمنياً من حدث الملف (±5 دقائق) لنفس العملية
            window_start = ev.timestamp - timedelta(minutes=5)
            window_end = ev.timestamp + timedelta(minutes=5)
            conns = ProcessConnection.query.filter(
                ProcessConnection.process_history_id == proc.id,
                ProcessConnection.last_seen >= window_start,
                ProcessConnection.last_seen <= window_end,
            ).limit(20).all()
            related_network = [c.to_dict() for c in conns]

    return jsonify({
        "event": ev.to_dict(),
        "related_process": related_process,
        "related_network": related_network,
    })


# ============================================================================
# Thread Inspector Page
# ============================================================================

@api_bp.route("/siem/threads/inspector")
def siem_threads_inspector():
    """
    بيانات تفصيلية لكل Thread — لا يُنشئ Threads جديدة، فقط يقرأ
    الإحصائيات المُجمَّعة فعلاً في shared_state.thread_status.
    """
    status = shared_state.get_thread_status()
    now = time.time()

    result = []
    for name, st in status.items():
        running_time = None
        if st.get("running") and st.get("started_at"):
            running_time = round(now - st["started_at"])

        last_activity_ago = None
        if st.get("last_update"):
            last_activity_ago = round(now - st["last_update"])

        result.append({
            "name": name,
            "running": st.get("running", False),
            "running_time_seconds": running_time,
            "last_activity_seconds_ago": last_activity_ago,
            "events_processed": st.get("updates", 0),
            "errors_count": st.get("errors_count", 0),
            "last_error": st.get("last_error"),
            "db_writes": st.get("db_writes", 0),
        })

    return jsonify(result)


# ============================================================================
# Dashboard Widgets
# ============================================================================

@api_bp.route("/siem/dashboard/widgets")
def siem_dashboard_widgets():
    """
    بيانات كل الـ Widgets المطلوبة للوحة الرئيسية في استجابة واحدة لتقليل
    عدد الطلبات: Recent Process Events, Recent File Events, Top Network
    Processes, Most Active Files, Database Statistics.
    """
    from app.models import ProcessHistory, FileEvent, ProcessConnection
    import os as _os

    recent_processes = ProcessHistory.query.order_by(
        ProcessHistory.last_seen.desc()
    ).limit(8).all()

    recent_files = FileEvent.query.order_by(
        FileEvent.timestamp.desc()
    ).limit(8).all()

    top_network = ProcessHistory.query.order_by(
        (ProcessHistory.total_bytes_sent + ProcessHistory.total_bytes_received).desc()
    ).limit(5).all()

    # أكثر الملفات تعديلاً: تجميع بحسب file_path
    most_active_files_raw = db.session.query(
        FileEvent.file_path,
        db.func.count(FileEvent.id).label("event_count")
    ).group_by(FileEvent.file_path).order_by(
        db.func.count(FileEvent.id).desc()
    ).limit(5).all()

    db_path = db.engine.url.database
    db_size_bytes = 0
    if db_path and _os.path.exists(db_path):
        db_size_bytes = _os.path.getsize(db_path)

    return jsonify({
        "recent_process_events": [p.to_dict() for p in recent_processes],
        "recent_file_events": [f.to_dict() for f in recent_files],
        "top_network_processes": [p.to_dict() for p in top_network],
        "most_active_files": [
            {"file_path": fp, "event_count": cnt} for fp, cnt in most_active_files_raw
        ],
        "database_stats": {
            "process_records": ProcessHistory.query.count(),
            "file_events": FileEvent.query.count(),
            "network_connections": ProcessConnection.query.count(),
            "database_size_bytes": db_size_bytes,
        },
    })


# ============================================================================
# Data Retention
# ============================================================================

@api_bp.route("/siem/retention/settings", methods=["GET"])
def get_retention_settings():
    return jsonify({
        "retention_days": current_app.config.get("DATA_RETENTION_DAYS", 30),
        "auto_cleanup": current_app.config.get("DATA_RETENTION_AUTO_CLEANUP", False),
    })


@api_bp.route("/siem/retention/settings", methods=["POST"])
def update_retention_settings():
    data = request.get_json() or {}
    if "retention_days" in data:
        valid_values = {0, 7, 30, 90}
        v = int(data["retention_days"])
        if v in valid_values:
            current_app.config["DATA_RETENTION_DAYS"] = v
    if "auto_cleanup" in data:
        current_app.config["DATA_RETENTION_AUTO_CLEANUP"] = bool(data["auto_cleanup"])
    shared_state.add_log("INFO", "system", f"⚙️ إعدادات الاحتفاظ بالبيانات حُدِّثت: {data}", "API")
    return jsonify({"status": "ok"})


@api_bp.route("/siem/retention/cleanup", methods=["POST"])
def trigger_retention_cleanup():
    """
    تنظيف يدوي فوري للسجلات الأقدم من retention_days (0 = غير محدود، لا حذف).
    لا يُشغّل Thread جديد — يُنفَّذ كعملية واحدة عند الطلب (manual trigger)،
    تماماً كما طُلب صراحة في القيود (لا Threads جديدة).
    """
    from app.models import ProcessHistory, ProcessConnection, FileEvent
    from datetime import datetime, timedelta

    retention_days = current_app.config.get("DATA_RETENTION_DAYS", 30)
    if retention_days <= 0:
        return jsonify({"status": "skipped", "reason": "retention is unlimited (0)"})

    cutoff = datetime.utcnow() - timedelta(days=retention_days)

    try:
        old_proc_ids = [
            r.id for r in ProcessHistory.query.filter(
                ProcessHistory.start_time < cutoff, ProcessHistory.is_active == False
            ).all()
        ]
        deleted_conns = 0
        if old_proc_ids:
            deleted_conns = ProcessConnection.query.filter(
                ProcessConnection.process_history_id.in_(old_proc_ids)
            ).delete(synchronize_session=False)

        deleted_procs = ProcessHistory.query.filter(
            ProcessHistory.start_time < cutoff, ProcessHistory.is_active == False
        ).delete(synchronize_session=False)

        deleted_files = FileEvent.query.filter(
            FileEvent.timestamp < cutoff
        ).delete(synchronize_session=False)

        db.session.commit()
        shared_state.add_log(
            "INFO", "system",
            f"🧹 تنظيف البيانات: حُذف {deleted_procs} عملية، {deleted_conns} اتصال، {deleted_files} حدث ملف",
            "API"
        )
        return jsonify({
            "status": "ok",
            "deleted_processes": deleted_procs,
            "deleted_connections": deleted_conns,
            "deleted_file_events": deleted_files,
            "cutoff_date": cutoff.isoformat(),
        })
    except Exception as e:
        db.session.rollback()
        shared_state.add_log("ERROR", "system", f"فشل تنظيف البيانات: {e}", "API")
        return jsonify({"error": str(e)}), 500
