import os
import secrets

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class BaseConfig:
    SECRET_KEY = os.environ.get("SECRET_KEY", secrets.token_hex(32))
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{os.path.join(BASE_DIR, 'lsmon.db')}"
    
    # SocketIO
    SOCKETIO_PING_TIMEOUT = 10
    SOCKETIO_PING_INTERVAL = 5
    
    # Rate limiting
    RATELIMIT_DEFAULT = "200/minute"
    RATELIMIT_STORAGE_URL = "memory://"
    
    # App settings
    APP_NAME = "LIVE SERVER MONITOR"
    APP_VERSION = "2.0.0"
    
    # Thread settings
    METRICS_INTERVAL = 1.0      # seconds
    NETWORK_INTERVAL = 1.0
    PROCESS_INTERVAL = 3.0
    SECURITY_INTERVAL = 2.0
    
    # Safe mode default
    SAFE_MODE = True
    
    # Max log entries in memory
    MAX_LOG_ENTRIES = 500
    MAX_ALERTS = 200
    MAX_NETWORK_HISTORY = 60    # data points
    MAX_CPU_HISTORY = 60

    # ==================== MINI-SIEM EXTENSION (new, additive) ====================
    # Process History persistence interval (DB writes — slower than RAM updates)
    PROCESS_HISTORY_INTERVAL = 5.0

    # File Activity Monitoring (polling-based, no external dependency)
    # FIX: previously an empty list ([]) made the feature permanently inert
    # with no visible indication why the File Activity UI always showed
    # zero events. Default now points to a project-local 'watched' folder
    # (auto-created at startup — see app/__init__.py) so the feature works
    # out of the box. Override FILE_MONITOR_PATHS in production to point
    # at the real directories that need auditing.
    FILE_MONITOR_PATHS = [os.path.join(BASE_DIR, "watched")]
    FILE_MONITOR_INTERVAL = 5.0
    FILE_HASH_MAX_SIZE_MB = 10          # skip SHA256 for files larger than this
    FILE_MONITOR_MAX_FILES_PER_SCAN = 5000  # safety cap per directory walk

    # ==================== DATA RETENTION (new, additive) ====================
    # عدد الأيام للاحتفاظ بسجلات process_history / process_connections / file_events
    # قيمة 0 تعني "غير محدود" (لا حذف تلقائي)
    DATA_RETENTION_DAYS = 30
    DATA_RETENTION_AUTO_CLEANUP = False   # يجب تفعيله صريحاً من المستخدم
    DATA_RETENTION_CHECK_INTERVAL_HOURS = 24


class DevelopmentConfig(BaseConfig):
    DEBUG = True
    SQLALCHEMY_ECHO = False


class ProductionConfig(BaseConfig):
    DEBUG = False


config = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}
