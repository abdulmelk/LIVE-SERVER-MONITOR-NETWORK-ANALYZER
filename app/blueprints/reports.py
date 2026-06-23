"""
Reports Blueprint - تقارير PDF / Excel / CSV (English only)
"""

import io
import csv
import time
from datetime import datetime
from flask import Blueprint, send_file, jsonify

reports_bp = Blueprint("reports", __name__)


def _get_snapshot():
    from app.services.shared_state import shared_state
    return {
        "metrics": shared_state.get_metrics(),
        "network": shared_state.get_network_data(),
        "alerts": shared_state.get_alerts(100),
        "processes": shared_state.get_processes()[:50],
        "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


# ==================== CSV REPORT ====================

@reports_bp.route("/csv/system")
def csv_system():
    snap = _get_snapshot()
    m = snap["metrics"]
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Report", "Live Server Monitor - System Report"])
    writer.writerow(["Generated At", snap["generated_at"]])
    writer.writerow([])
    writer.writerow(["Metric", "Value", "Unit"])
    writer.writerow(["CPU Usage", m.get("cpu_percent", 0), "%"])
    writer.writerow(["RAM Usage", m.get("ram_percent", 0), "%"])
    writer.writerow(["RAM Used", m.get("ram_used_mb", 0), "MB"])
    writer.writerow(["RAM Total", m.get("ram_total_mb", 0), "MB"])
    writer.writerow(["Disk Usage", m.get("disk_percent", 0), "%"])
    writer.writerow(["Disk Used", m.get("disk_used_gb", 0), "GB"])
    writer.writerow(["Net Sent", m.get("net_sent_mb_s", 0), "MB/s"])
    writer.writerow(["Net Received", m.get("net_recv_mb_s", 0), "MB/s"])
    writer.writerow(["Uptime", m.get("uptime_seconds", 0), "seconds"])
    output.seek(0)
    return send_file(
        io.BytesIO(output.getvalue().encode()),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"system_report_{int(time.time())}.csv"
    )


@reports_bp.route("/csv/processes")
def csv_processes():
    snap = _get_snapshot()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Live Server Monitor - Process Report"])
    writer.writerow(["Generated At", snap["generated_at"]])
    writer.writerow([])
    writer.writerow(["PID", "Name", "CPU %", "RAM %", "Status", "User", "Runtime", "Threads"])
    for p in snap["processes"]:
        writer.writerow([
            p.get("pid"), p.get("name"), p.get("cpu_percent"),
            p.get("memory_percent"), p.get("status"), p.get("username"),
            p.get("runtime"), p.get("threads"),
        ])
    output.seek(0)
    return send_file(
        io.BytesIO(output.getvalue().encode()),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"process_report_{int(time.time())}.csv"
    )


@reports_bp.route("/csv/security")
def csv_security():
    snap = _get_snapshot()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Live Server Monitor - Security Report"])
    writer.writerow(["Generated At", snap["generated_at"]])
    writer.writerow([])
    writer.writerow(["ID", "Timestamp", "Type", "Severity", "Source IP", "Description"])
    for a in snap["alerts"]:
        writer.writerow([
            a.get("id"), a.get("timestamp"), a.get("type"),
            a.get("severity"), a.get("source_ip"), a.get("description"),
        ])
    output.seek(0)
    return send_file(
        io.BytesIO(output.getvalue().encode()),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"security_report_{int(time.time())}.csv"
    )


# ==================== EXCEL REPORT ====================

@reports_bp.route("/excel/full")
def excel_full():
    try:
        import openpyxl
        from openpyxl.styles import Font, PatternFill, Alignment
    except ImportError:
        return jsonify({"error": "openpyxl not installed"}), 500

    snap = _get_snapshot()
    wb = openpyxl.Workbook()

    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", fgColor="1a2035")

    def style_header(ws, row, cols):
        for c in range(1, cols + 1):
            cell = ws.cell(row=row, column=c)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal="center")

    # Sheet 1: System
    ws1 = wb.active
    ws1.title = "System Metrics"
    ws1.append(["Live Server Monitor - System Report"])
    ws1.append(["Generated At", snap["generated_at"]])
    ws1.append([])
    ws1.append(["Metric", "Value", "Unit"])
    style_header(ws1, 4, 3)
    m = snap["metrics"]
    rows = [
        ["CPU Usage", m.get("cpu_percent", 0), "%"],
        ["RAM Usage", m.get("ram_percent", 0), "%"],
        ["RAM Used", m.get("ram_used_mb", 0), "MB"],
        ["RAM Total", m.get("ram_total_mb", 0), "MB"],
        ["Disk Usage", m.get("disk_percent", 0), "%"],
        ["Disk Used", m.get("disk_used_gb", 0), "GB"],
        ["Net Sent/s", m.get("net_sent_mb_s", 0), "MB/s"],
        ["Net Recv/s", m.get("net_recv_mb_s", 0), "MB/s"],
        ["Uptime", m.get("uptime_seconds", 0), "seconds"],
    ]
    for r in rows:
        ws1.append(r)

    # Sheet 2: Processes
    ws2 = wb.create_sheet("Processes")
    ws2.append(["PID", "Name", "CPU %", "RAM %", "Status", "User", "Runtime", "Threads"])
    style_header(ws2, 1, 8)
    for p in snap["processes"]:
        ws2.append([
            p.get("pid"), p.get("name"), p.get("cpu_percent"),
            p.get("memory_percent"), p.get("status"), p.get("username"),
            p.get("runtime"), p.get("threads"),
        ])

    # Sheet 3: Security
    ws3 = wb.create_sheet("Security Alerts")
    ws3.append(["Timestamp", "Type", "Severity", "Source IP", "Description"])
    style_header(ws3, 1, 5)
    for a in snap["alerts"]:
        ws3.append([
            a.get("timestamp"), a.get("type"), a.get("severity"),
            a.get("source_ip"), a.get("description"),
        ])

    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    return send_file(
        output,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        as_attachment=True,
        download_name=f"full_report_{int(time.time())}.xlsx"
    )


# ==================== PDF REPORT ====================

@reports_bp.route("/pdf/system")
def pdf_system():
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet
    except ImportError:
        return jsonify({"error": "reportlab not installed"}), 500

    snap = _get_snapshot()
    m = snap["metrics"]
    output = io.BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4)
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("Live Server Monitor - System Report", styles["Title"]))
    elements.append(Paragraph(f"Generated: {snap['generated_at']}", styles["Normal"]))
    elements.append(Spacer(1, 12))

    data = [["Metric", "Value", "Unit"]]
    rows = [
        ["CPU Usage", f"{m.get('cpu_percent', 0)}", "%"],
        ["RAM Usage", f"{m.get('ram_percent', 0)}", "%"],
        ["RAM Used", f"{m.get('ram_used_mb', 0)}", "MB"],
        ["RAM Total", f"{m.get('ram_total_mb', 0)}", "MB"],
        ["Disk Usage", f"{m.get('disk_percent', 0)}", "%"],
        ["Net Sent/s", f"{m.get('net_sent_mb_s', 0)}", "MB/s"],
        ["Net Recv/s", f"{m.get('net_recv_mb_s', 0)}", "MB/s"],
        ["Uptime", f"{m.get('uptime_seconds', 0)}", "seconds"],
        ["Hostname", m.get("hostname", "N/A"), ""],
        ["Platform", m.get("platform", "N/A"), ""],
    ]
    data.extend(rows)

    table = Table(data, colWidths=[200, 150, 100])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a2035")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f0f4ff")]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
    ]))
    elements.append(table)

    doc.build(elements)
    output.seek(0)
    return send_file(
        output,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"system_report_{int(time.time())}.pdf"
    )
