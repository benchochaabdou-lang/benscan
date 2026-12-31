# benScan — تطبيق أندرويد (تثبيت مباشر، بدون Play Store)

## الخطوات
1. ثبّت **Android Studio** من developer.android.com/studio.
2. من Android Studio: `File > Open` واختار مجلد `BenScan`.
3. انتظر Gradle Sync. إذا طلب نسخة Chaquopy أحدث، عدّل `com.chaquo.python` في `build.gradle.kts`.
4. وصّل الهاتف بالكمبيوتر (USB Debugging مفعّل) واضغط **Run ▶**.
   أو من القائمة: `Build > Build APK(s)` واخذ الملف من `app/build/outputs/apk/debug/`.
5. انقل الـAPK للهاتف وثبّته (فعّل "مصادر غير معروفة" للتطبيق اللي تستعملو).

## البنية
- `app/src/main/python/benscan_app.py` — المحرك والواجهة (نفس الملف اللي عندك).
- `app/src/main/python/server.py` — يشغّل Flask على `127.0.0.1:5000` فقط.
- `MainActivity.kt` — يشغّل Python ويفتح الواجهة في WebView.

## قيود معروفة على أندرويد
- **قراءة جدول ARP** (`/proc/net/arp`) محدودة في أندرويد 10 وما بعد، فقائمة الأجهزة ممكن تكون ناقصة. فحص المنافذ والنطاقات يشتغل عادي.
- **أمر `ping`** عبر subprocess غير متاح غالباً، فالبرنامج يكمل بدونه.
- **ملفات OUI** (أسماء الشركات) تتكتب داخل مجلد التطبيق، ممكن ما تتحدّثش تلقائياً.
- المشروع **ما تبناش هنا** (أدوات أندرويد ممنوعة في بيئتي)، فأول بناء لازم يتم عندك وقد تحتاج تصليح بسيط.
