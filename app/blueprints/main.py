"""
Main Blueprint - يخدم الواجهة الرئيسية
"""

from flask import Blueprint, render_template, current_app
from app.services.thread_manager import start_all_threads

main_bp = Blueprint("main", __name__)

_threads_started = False


@main_bp.before_app_request
def ensure_threads():
    global _threads_started
    if not _threads_started:
        # FIX (Mini-SIEM extension): pass current_app so ProcessHistoryThread
        # and FileMonitorThread can create their own app_context() for DB
        # access from background threads. Existing threads ignore this param.
        start_all_threads(current_app._get_current_object())
        _threads_started = True


@main_bp.route("/")
def index():
    return render_template("dashboard.html")
