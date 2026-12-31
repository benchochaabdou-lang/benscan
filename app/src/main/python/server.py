# جسر بين Android (Kotlin) وتطبيق Flask الموجود في benscan_app.py
import os
import socket
import sys
import threading
import time

_started = False


def start(files_dir, port=5000):
    """يشغّل السيرفر على 127.0.0.1 فقط (ما يتوصلش له أي جهاز آخر على الواي فاي)."""
    global _started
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

    def run():
        benscan_app.app.run(host="127.0.0.1", port=port, debug=False,
                            threaded=True, use_reloader=False)

    threading.Thread(target=run, daemon=True).start()
    _started = True

    # ننتظر حتى يفتح المنفذ قبل ما الواجهة تحمّل الصفحة
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)
    return port
