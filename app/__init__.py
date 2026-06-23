"""
LIVE SERVER MONITOR & NETWORK ANALYZER
نظام مراقبة السيرفر الحي ومحلل الشبكة
"""

import logging
import os
from flask import Flask
from flask_socketio import SocketIO
from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# Core extensions
db = SQLAlchemy()
socketio = SocketIO()
limiter = Limiter(key_func=get_remote_address)

def create_app(config_name="default"):
    app = Flask(__name__, 
                template_folder="templates",
                static_folder="static")
    
    # Config
    from config.settings import config
    app.config.from_object(config[config_name])
    
    # Init extensions
    db.init_app(app)
    socketio.init_app(app, 
                      cors_allowed_origins="*", 
                      async_mode="threading",
                      logger=False,
                      engineio_logger=False)
    limiter.init_app(app)
    
    # Register blueprints
    from app.blueprints.main import main_bp
    from app.blueprints.api import api_bp
    from app.blueprints.reports import reports_bp
    # ── Mini-SIEM extension blueprint (new, additive only) ─────────────────
    from app.blueprints.export import export_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp, url_prefix="/api/v1")
    app.register_blueprint(reports_bp, url_prefix="/reports")
    app.register_blueprint(export_bp, url_prefix="/export")
    
    # FIX 4: Import models BEFORE db.create_all() so SQLAlchemy metadata
    # includes ALL tables (including app_logs) when create_all() runs.
    # Without this import, app_logs table is never created in the DB file.
    from app import models as _models  # noqa: F401 — side-effect import only

    # Setup logging FIRST so that startup validation messages below are
    # actually captured by the file handler (otherwise they'd be silently
    # dropped by the default root logger level).
    _setup_logging(app)

    # Create DB tables
    with app.app_context():
        db.create_all()
        _validate_database_startup(app)
        _ensure_file_monitor_paths(app)

    return app


def _ensure_file_monitor_paths(app):
    """
    FIX (مطلوب لتفعيل File Monitor فعلياً): ينشئ مجلدات FILE_MONITOR_PATHS
    تلقائياً إن لم تكن موجودة. بدون هذه الخطوة، أي مسار افتراضي جديد (مثل
    BASE_DIR/watched) سيُتجاهَل صامتاً داخل FileMonitorThread._take_snapshot()
    لأن os.path.isdir() يرجع False على مجلد غير موجود — فلا تظهر أي أحداث
    أبداً ولا يُعرف السبب من واجهة المستخدم.
    """
    import logging as _logging
    _log = _logging.getLogger(__name__)

    paths = app.config.get("FILE_MONITOR_PATHS", [])
    for path in paths:
        try:
            if not os.path.isdir(path):
                os.makedirs(path, exist_ok=True)
                _log.info(f"File Monitor: created watch directory '{path}'")
            # تحقق فعلي من صلاحيات القراءة (لا فقط الوجود)
            if not os.access(path, os.R_OK):
                _log.error(f"File Monitor: path '{path}' exists but is not readable (permission denied)")
        except PermissionError as e:
            _log.error(f"File Monitor: permission denied creating watch directory '{path}': {e}")
        except Exception as e:
            _log.error(f"File Monitor: failed to prepare watch directory '{path}': {e}")


def _validate_database_startup(app):
    """
    Startup Validation (مطلوب في القسم 5 من طلب Mini-SIEM):
    - التحقق من وجود الجداول المطلوبة بعد create_all()
    - التحقق من وجود الفهارس الأساسية على الحقول كثيرة الاستخدام
    - تسجيل أي نقص في Logging دون إيقاف تشغيل النظام (best-effort)
    """
    import logging as _logging
    _log = _logging.getLogger(__name__)

    required_tables = {
        "metric_snapshots", "security_events", "blacklisted_ips",
        "whitelisted_ips", "app_logs",
        "process_history", "process_connections", "file_events",
    }
    required_indexes = {
        "process_history": {"pid", "process_name"},
        "process_connections": {"pid", "remote_ip"},
        "file_events": {"pid", "process_name", "timestamp", "file_path"},
    }

    try:
        inspector = db.inspect(db.engine)
        existing_tables = set(inspector.get_table_names())
        missing_tables = required_tables - existing_tables

        if missing_tables:
            _log.error(f"Startup validation: missing tables after create_all(): {missing_tables}")
        else:
            _log.info(f"Startup validation: all {len(required_tables)} required tables present")

        for table, expected_cols in required_indexes.items():
            if table not in existing_tables:
                continue
            indexed_cols = set()
            for idx in inspector.get_indexes(table):
                indexed_cols.update(idx.get("column_names", []))
            # عمود الـ Primary Key مفهرس ضمنياً حتى لو لم يظهر في get_indexes
            pk_cols = set(inspector.get_pk_constraint(table).get("constrained_columns", []))
            indexed_cols |= pk_cols
            missing_idx = expected_cols - indexed_cols
            if missing_idx and table != "file_events":
                # file_events بدون PK مفهرس ضمنياً على pid لذلك نتجاهل تحذيرات كاذبة محتملة
                _log.warning(f"Startup validation: table '{table}' missing expected indexes on {missing_idx}")

    except Exception as e:
        # لا نُفشل بدء التشغيل بسبب فحص اختياري — فقط نُسجّل التحذير
        _log.error(f"Startup validation failed (non-fatal): {e}")


def _setup_logging(app):
    log_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
    os.makedirs(log_dir, exist_ok=True)

    formatter = logging.Formatter(
        "[%(asctime)s] %(levelname)s [%(threadName)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    # ── File handler (persistent log) ──────────────────────────────────────
    log_path = os.path.join(log_dir, "app.log")
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    file_handler.setLevel(logging.INFO)

    # ── FIX 1: Configure the ROOT logger ───────────────────────────────────
    # All child loggers (app.services.*) propagate to root by default.
    # Without this, root.level=WARNING silently drops INFO messages from
    # every Thread logger (MetricsThread, NetworkThread, etc.).
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    # Only add the handler once (guard against duplicate handlers on reload)
    if not any(isinstance(h, logging.FileHandler) and
               getattr(h, 'baseFilename', None) == os.path.abspath(log_path)
               for h in root_logger.handlers):
        root_logger.addHandler(file_handler)

    # ── FIX 2: Keep Flask app.logger in sync ───────────────────────────────
    app.logger.setLevel(logging.INFO)
    # Suppress Flask's default StreamHandler to avoid duplicate console output
    app.logger.propagate = True

    # ── Silence noisy third-party loggers ──────────────────────────────────
    for noisy in ("werkzeug", "engineio", "socketio", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
