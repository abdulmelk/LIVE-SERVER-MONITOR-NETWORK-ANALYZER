"""
Export Blueprint - نظام التصدير الموحّد (Mini-SIEM Extension)
==================================================================
ميزة جديدة بالكامل — لا تعدّل أي شيء في reports.py الموجود.

يُغطّي:
  - تصدير عملية واحدة (تاريخها + جميع اتصالاتها)
  - تصدير جميع العمليات المسجّلة
  - تصدير بنطاق زمني محدد (start/end كـ ISO datetime في query params)
  - تصدير أحداث الملفات (FileEvent) بنفس الصيغ

الصيغ المدعومة: csv, xlsx, json, pdf
يتم تمرير الصيغة عبر query param ?format=csv|xlsx|json|pdf (افتراضي: json)

كل الـ routes للقراءة فقط (GET) ولا تُعدّل أي بيانات.
"""

import io
import csv
import json
import time
from datetime import datetime

from flask import Blueprint, request, jsonify, send_file

export_bp = Blueprint("export", __name__)


# ============================================================================
# Helpers
# ============================================================================

def _parse_iso_datetime(value, default=None):
    """يحوّل نص ISO إلى datetime، مع تجاهل صامت للقيم غير الصالحة."""
    if not value:
        return default
    try:
        return datetime.fromisoformat(value)
    except (ValueError, TypeError):
        return default


def _rows_to_csv_response(headers, rows, filename):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(headers)
    for row in rows:
        writer.writerow(row)
    output.seek(0)
    return send_file(
        io.BytesIO(output.getvalue().encode("utf-8")),
        mimetype="text/csv",
        as_attachment=True,
        download_name=filename,
    )


def _rows_to_xlsx_response(headers, rows, filename, sheet_title="Export"):
    try:
        import openpyxl
        from openpyxl.styles import Font, PatternFill, Alignment
    except ImportError:
        return jsonify({"error": "openpyxl not installed"}), 500

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = sheet_title[:31]  # Excel sheet name limit

    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", fgColor="1a2035")

    ws.append(headers)
    for col_idx in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center")

    for row in rows:
        ws.append(row)

    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    return send_file(
        output,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        as_attachment=True,
        download_name=filename,
    )


def _rows_to_pdf_response(title, headers, rows, filename):
    try:
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib import colors
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet
    except ImportError:
        return jsonify({"error": "reportlab not installed"}), 500

    output = io.BytesIO()
    # استخدام landscape لاستيعاب جداول بأعمدة كثيرة (اتصالات/ملفات)
    doc = SimpleDocTemplate(output, pagesize=landscape(A4))
    styles = getSampleStyleSheet()
    elements = [
        Paragraph(title, styles["Title"]),
        Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", styles["Normal"]),
        Spacer(1, 12),
    ]

    data = [headers] + [[str(c) if c is not None else "" for c in row] for row in rows]
    if len(data) > 1000:
        # حماية من PDF ضخم جداً يستهلك ذاكرة — نقتصر على أول 1000 صف
        data = data[:1000]
        elements.append(Paragraph("Note: output truncated to first 1000 rows", styles["Normal"]))

    table = Table(data, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a2035")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f0f4ff")]),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
    ]))
    elements.append(table)

    doc.build(elements)
    output.seek(0)
    return send_file(
        output,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )


def _export_response(fmt, title, headers, rows, dict_rows, base_filename):
    """نقطة توحيد مخرجات أي تصدير: يوجّه للصيغة المطلوبة"""
    ts = int(time.time())
    fmt = (fmt or "json").lower()

    if fmt == "csv":
        return _rows_to_csv_response(headers, rows, f"{base_filename}_{ts}.csv")
    elif fmt == "xlsx":
        return _rows_to_xlsx_response(headers, rows, f"{base_filename}_{ts}.xlsx", sheet_title=base_filename)
    elif fmt == "pdf":
        return _rows_to_pdf_response(title, headers, rows, f"{base_filename}_{ts}.pdf")
    else:  # json (default)
        return jsonify({
            "title": title,
            "generated_at": datetime.utcnow().isoformat(),
            "count": len(dict_rows),
            "data": dict_rows,
        })


# ============================================================================
# Process History Export
# ============================================================================

@export_bp.route("/processes/all")
def export_all_processes():
    """تصدير جميع العمليات المسجّلة في process_history، مع دعم نطاق زمني اختياري"""
    from app.models import ProcessHistory

    fmt = request.args.get("format", "json")
    start = _parse_iso_datetime(request.args.get("start"))
    end = _parse_iso_datetime(request.args.get("end"))

    query = ProcessHistory.query
    if start:
        query = query.filter(ProcessHistory.start_time >= start)
    if end:
        query = query.filter(ProcessHistory.start_time <= end)

    records = query.order_by(ProcessHistory.start_time.desc()).limit(5000).all()

    headers = [
        "PID", "Process Name", "User", "Start Time", "End Time",
        "Duration (s)", "Active", "Bytes Sent", "Bytes Received",
        "Peak CPU %", "Peak RAM %", "Last Seen",
    ]
    rows = [
        [
            r.pid, r.process_name, r.username,
            r.start_time.isoformat() if r.start_time else "",
            r.end_time.isoformat() if r.end_time else "",
            r.duration_seconds, r.is_active,
            r.total_bytes_sent, r.total_bytes_received,
            r.peak_cpu_percent, r.peak_memory_percent,
            r.last_seen.isoformat() if r.last_seen else "",
        ]
        for r in records
    ]
    dict_rows = [r.to_dict() for r in records]

    return _export_response(fmt, "Live Server Monitor - All Processes Export",
                             headers, rows, dict_rows, "all_processes")


@export_bp.route("/processes/<int:process_history_id>")
def export_single_process(process_history_id):
    """تصدير عملية واحدة (بالـ process_history.id) مع جميع اتصالاتها"""
    from app.models import ProcessHistory, ProcessConnection

    fmt = request.args.get("format", "json")
    proc = ProcessHistory.query.get(process_history_id)
    if proc is None:
        return jsonify({"error": f"Process history record {process_history_id} not found"}), 404

    connections = ProcessConnection.query.filter_by(
        process_history_id=process_history_id
    ).order_by(ProcessConnection.last_seen.desc()).all()

    headers = [
        "Remote IP", "Remote Port", "Protocol",
        "First Seen", "Last Seen", "Bytes Sent", "Bytes Received",
    ]
    rows = [
        [
            c.remote_ip, c.remote_port, c.protocol,
            c.first_seen.isoformat() if c.first_seen else "",
            c.last_seen.isoformat() if c.last_seen else "",
            c.bytes_sent, c.bytes_received,
        ]
        for c in connections
    ]
    dict_rows = [c.to_dict() for c in connections]

    if fmt.lower() == "json":
        return jsonify({
            "process": proc.to_dict(),
            "connections": dict_rows,
            "connections_count": len(dict_rows),
        })

    title = f"Live Server Monitor - Process {proc.process_name} (PID {proc.pid}) Connections"
    return _export_response(fmt, title, headers, rows, dict_rows,
                             f"process_{proc.pid}_connections")


@export_bp.route("/connections/by-pid/<int:pid>")
def export_connections_by_pid(pid):
    """تصدير جميع الاتصالات لـ PID معيّن عبر كل سجلاته التاريخية (قد تتكرر العملية بنفس PID)"""
    from app.models import ProcessHistory, ProcessConnection

    fmt = request.args.get("format", "json")
    history_ids = [
        r.id for r in ProcessHistory.query.filter_by(pid=pid).all()
    ]
    if not history_ids:
        return jsonify({"error": f"No process history found for PID {pid}"}), 404

    connections = ProcessConnection.query.filter(
        ProcessConnection.process_history_id.in_(history_ids)
    ).order_by(ProcessConnection.last_seen.desc()).all()

    headers = [
        "Remote IP", "Remote Port", "Protocol",
        "First Seen", "Last Seen", "Bytes Sent", "Bytes Received",
    ]
    rows = [
        [
            c.remote_ip, c.remote_port, c.protocol,
            c.first_seen.isoformat() if c.first_seen else "",
            c.last_seen.isoformat() if c.last_seen else "",
            c.bytes_sent, c.bytes_received,
        ]
        for c in connections
    ]
    dict_rows = [c.to_dict() for c in connections]

    return _export_response(fmt, f"Live Server Monitor - PID {pid} Connections",
                             headers, rows, dict_rows, f"pid_{pid}_connections")


# ============================================================================
# File Activity Export
# ============================================================================

@export_bp.route("/files/events")
def export_file_events():
    """تصدير أحداث الملفات، مع دعم تصفية حسب نطاق زمني / عملية / مسار"""
    from app.models import FileEvent

    fmt = request.args.get("format", "json")
    start = _parse_iso_datetime(request.args.get("start"))
    end = _parse_iso_datetime(request.args.get("end"))
    pid_filter = request.args.get("pid", type=int)
    path_contains = request.args.get("path_contains", "").strip()
    operation = request.args.get("operation", "").strip().lower()

    query = FileEvent.query
    if start:
        query = query.filter(FileEvent.timestamp >= start)
    if end:
        query = query.filter(FileEvent.timestamp <= end)
    if pid_filter:
        query = query.filter(FileEvent.pid == pid_filter)
    if path_contains:
        query = query.filter(FileEvent.file_path.contains(path_contains))
    if operation in ("read", "write", "create", "delete", "rename"):
        query = query.filter(FileEvent.operation == operation)

    records = query.order_by(FileEvent.timestamp.desc()).limit(5000).all()

    headers = [
        "PID", "Process Name", "Operation", "File Path", "Timestamp",
        "User", "Size Before", "Size After", "Hash Before", "Hash After",
    ]
    rows = [
        [
            r.pid, r.process_name, r.operation, r.file_path,
            r.timestamp.isoformat() if r.timestamp else "",
            r.user, r.file_size_before, r.file_size_after,
            r.hash_before, r.hash_after,
        ]
        for r in records
    ]
    dict_rows = [r.to_dict() for r in records]

    return _export_response(fmt, "Live Server Monitor - File Activity Export",
                             headers, rows, dict_rows, "file_events")


# ============================================================================
# Time-range full export (Processes + Connections + File Events together)
# ============================================================================

@export_bp.route("/full")
def export_full_range():
    """تصدير شامل بنطاق زمني: عمليات + اتصالات + أحداث ملفات في استجابة واحدة.
    يدعم فقط JSON و XLSX (متعدد الجداول)؛ CSV/PDF تتطلب جدولاً واحداً فاستخدم
    نقاط النهاية المتخصصة أعلاه لتلك الصيغ."""
    from app.models import ProcessHistory, FileEvent

    fmt = request.args.get("format", "json")
    start = _parse_iso_datetime(request.args.get("start"))
    end = _parse_iso_datetime(request.args.get("end"))

    proc_query = ProcessHistory.query
    file_query = FileEvent.query
    if start:
        proc_query = proc_query.filter(ProcessHistory.start_time >= start)
        file_query = file_query.filter(FileEvent.timestamp >= start)
    if end:
        proc_query = proc_query.filter(ProcessHistory.start_time <= end)
        file_query = file_query.filter(FileEvent.timestamp <= end)

    processes = proc_query.order_by(ProcessHistory.start_time.desc()).limit(2000).all()
    file_events = file_query.order_by(FileEvent.timestamp.desc()).limit(2000).all()

    if fmt.lower() == "xlsx":
        try:
            import openpyxl
            from openpyxl.styles import Font, PatternFill, Alignment
        except ImportError:
            return jsonify({"error": "openpyxl not installed"}), 500

        wb = openpyxl.Workbook()
        header_font = Font(bold=True, color="FFFFFF")
        header_fill = PatternFill("solid", fgColor="1a2035")

        def _style_row(ws, row_idx, n_cols):
            for c in range(1, n_cols + 1):
                cell = ws.cell(row=row_idx, column=c)
                cell.font = header_font
                cell.fill = header_fill
                cell.alignment = Alignment(horizontal="center")

        ws1 = wb.active
        ws1.title = "Processes"
        ws1.append(["PID", "Name", "User", "Start", "End", "Duration(s)",
                    "Active", "BytesSent", "BytesRecv", "PeakCPU", "PeakRAM"])
        _style_row(ws1, 1, 11)
        for p in processes:
            ws1.append([
                p.pid, p.process_name, p.username,
                p.start_time.isoformat() if p.start_time else "",
                p.end_time.isoformat() if p.end_time else "",
                p.duration_seconds, p.is_active,
                p.total_bytes_sent, p.total_bytes_received,
                p.peak_cpu_percent, p.peak_memory_percent,
            ])

        ws2 = wb.create_sheet("FileEvents")
        ws2.append(["PID", "Process", "Operation", "Path", "Timestamp",
                    "User", "SizeBefore", "SizeAfter", "HashBefore", "HashAfter"])
        _style_row(ws2, 1, 10)
        for f in file_events:
            ws2.append([
                f.pid, f.process_name, f.operation, f.file_path,
                f.timestamp.isoformat() if f.timestamp else "",
                f.user, f.file_size_before, f.file_size_after,
                f.hash_before, f.hash_after,
            ])

        output = io.BytesIO()
        wb.save(output)
        output.seek(0)
        return send_file(
            output,
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            as_attachment=True,
            download_name=f"full_siem_export_{int(time.time())}.xlsx",
        )

    # Default: JSON
    return jsonify({
        "generated_at": datetime.utcnow().isoformat(),
        "range": {
            "start": start.isoformat() if start else None,
            "end": end.isoformat() if end else None,
        },
        "processes": [p.to_dict() for p in processes],
        "file_events": [f.to_dict() for f in file_events],
        "processes_count": len(processes),
        "file_events_count": len(file_events),
    })
