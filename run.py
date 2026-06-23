"""
LIVE SERVER MONITOR & NETWORK ANALYZER
نظام مراقبة السيرفر الحي - نقطة الإطلاق

تشغيل: python run.py
"""

import os
import sys

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import create_app, socketio
from app.services import socketio_events  # register socket events
from app.services.socketio_events import start_broadcaster


def main():
    app = create_app("development")

    # Start WebSocket broadcaster
    start_broadcaster(app)

    print("\n" + "="*55)
    print("  ⚡ LIVE SERVER MONITOR & NETWORK ANALYZER")
    print("  مراقب السيرفر الحي ومحلل الشبكة")
    print("="*55)
    print(f"  🌐 الواجهة: http://localhost:5000")
    print(f"  📡 WebSocket: ws://localhost:5000")
    print(f"  📖 API: http://localhost:5000/api/v1/")
    print("="*55)
    print("  اضغط Ctrl+C للإيقاف")
    print("="*55 + "\n")

    socketio.run(
        app,
        host="0.0.0.0",
        port=5000,
        debug=False,
        use_reloader=False,
        allow_unsafe_werkzeug=True
    )


if __name__ == "__main__":
    main()
