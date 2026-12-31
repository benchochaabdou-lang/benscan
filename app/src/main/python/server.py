# جسر بين Android (Kotlin) وتطبيق Flask الموجود في benscan_app.py
import os
import sys
import threading

from werkzeug.serving import make_server

_started = False
_server = None


def start(files_dir, port=5000):
    """يشغّل السيرفر على 127.0.0.1 فقط، ويؤكد فتح المنفذ قبل إرجاع التحكم إلى Android."""
    global _started, _server
    port = int(port)
    if _started:
        return port

    # مجلد التطبيق الداخلي: هنا تكتب الملفات (السجل، الكاش...)
    # مسار مجلد الكود قبل تغيير المجلد الحالي، باش الاستيراد يبقى يخدم
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    os.chdir(files_dir)
    os.environ["BENSCAN_DB"] = os.path.join(files_dir, "benscan_history.db")
    os.environ["BENSCAN_HOST"] = "127.0.0.1"
    os.environ["BENSCAN_PORT"] = str(port)

    import benscan_app  # يُقرأ BENSCAN_DB عند الاستيراد

    # make_server يفتح المنفذ هنا؛ أي خطأ في الربط يظهر مباشرة إلى Kotlin.
    # لا نبدأ خيط الخدمة إلا بعد نجاح إنشاء خادم HTTP.
    _server = make_server("127.0.0.1", port, benscan_app.app, threaded=True)
    threading.Thread(target=_server.serve_forever, daemon=True,
                     name="BenScan-Flask").start()
    _started = True
    return port
