# ⚡ LIVE SERVER MONITOR & NETWORK ANALYZER
## مراقب السيرفر الحي ومحلل الشبكة

نظام مراقبة سيرفرات احترافي مبني بـ Python + Flask، مشابه لـ Grafana / Zabbix مع واجهة عربية حديثة.

---

## 🚀 تشغيل المشروع

### المتطلبات
- Python 3.12+
- pip

### التثبيت

```bash
# 1. انتقل لمجلد المشروع
cd lsmon

# 2. ثبت المكتبات
pip install -r requirements.txt

# 3. شغّل التطبيق
python run.py
```

### الوصول
- الواجهة: http://localhost:5000
- API: http://localhost:5000/api/v1/

---

## 🏗️ هيكل المشروع

```
lsmon/
├── run.py                          # نقطة الإطلاق
├── requirements.txt
├── config/
│   └── settings.py                 # الإعدادات
├── app/
│   ├── __init__.py                 # Flask App Factory
│   ├── models.py                   # نماذج قاعدة البيانات
│   ├── blueprints/
│   │   ├── main.py                 # الواجهة الرئيسية
│   │   ├── api.py                  # REST API
│   │   └── reports.py              # التقارير PDF/Excel/CSV
│   ├── services/
│   │   ├── shared_state.py         # الحالة المشتركة (Safe/Unsafe)
│   │   ├── metrics_thread.py       # Thread مراقبة النظام
│   │   ├── network_thread.py       # Thread مراقبة الشبكة
│   │   ├── process_thread.py       # Thread مراقبة العمليات
│   │   ├── security_thread.py      # Thread تحليل الأمان
│   │   ├── simulation_thread.py    # Thread المحاكاة التعليمية
│   │   ├── thread_manager.py       # مدير الـ Threads
│   │   └── socketio_events.py      # أحداث WebSocket
│   └── templates/
│       └── dashboard.html          # الواجهة الكاملة
└── logs/                           # ملفات السجلات
```

---

## ✨ الميزات

### 📊 مراقبة النظام
- CPU / RAM / Disk / Network I/O في الوقت الفعلي
- رسوم بيانية مباشرة Live Charts
- مراقبة كل نواة معالج

### 🌐 مراقبة الشبكة
- جميع الاتصالات النشطة (TCP/UDP)
- أكثر IPs نشاطاً
- أكثر المنافذ استخداماً
- رصد حركة المرور

### 🛡️ وحدة الأمان
- كشف Port Scanning
- كشف Brute Force
- كشف Traffic Spikes
- قائمة سوداء / بيضاء للـ IPs

### ⚙️ مراقبة العمليات
- جميع العمليات الجارية مع PID / CPU / RAM
- بحث وتصفية

### 🔄 نظام Threads
- **Safe Mode**: Mutex Locks + RLock
- **Unsafe Mode**: إظهار Race Conditions تعليمياً

### 🧪 مختبر المحاكاة (تعليمي فقط)
- محاكاة ضغط CPU / RAM
- محاكاة تحميل الشبكة
- ⚠️ داخل النظام المحلي فقط

### 📈 التقارير
- CSV / Excel / PDF (بالإنجليزية)

---

## 🔌 API Endpoints

```
GET  /api/v1/metrics          - مقاييس النظام
GET  /api/v1/network          - بيانات الشبكة
GET  /api/v1/processes        - العمليات
GET  /api/v1/security/alerts  - التنبيهات الأمنية
GET  /api/v1/logs             - السجلات
GET  /api/v1/threads          - حالة الـ Threads
GET  /api/v1/dashboard        - كل البيانات دفعة واحدة

POST /api/v1/simulation/start - بدء المحاكاة
POST /api/v1/simulation/stop  - إيقاف المحاكاة
POST /api/v1/sync/mode        - تغيير وضع المزامنة

GET  /reports/csv/system      - تقرير CSV
GET  /reports/excel/full      - تقرير Excel
GET  /reports/pdf/system      - تقرير PDF
```

---

## ⚙️ التقنيات المستخدمة

| التقنية | الاستخدام |
|---------|-----------|
| Python 3.12 | اللغة الأساسية |
| Flask 3.x | إطار الويب |
| Flask-SocketIO | Real-Time WebSocket |
| SQLAlchemy + SQLite | قاعدة البيانات |
| psutil | مقاييس النظام |
| threading | إدارة الـ Threads |
| Bootstrap 5 | واجهة المستخدم |
| Chart.js | الرسوم البيانية |
| openpyxl | تقارير Excel |
| reportlab | تقارير PDF |

---

⚠️ **تنبيه**: المحاكاة للأغراض التعليمية فقط داخل النظام المحلي.
