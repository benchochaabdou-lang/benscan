# BenScan — Advanced Network Discovery & Diagnostic Platform

<p align="center">
  <img src="assets/benscan-banner.svg" alt="BenScan technical banner" width="100%">
</p>

<p align="center">
  <strong>Explore. Analyze. Understand.</strong><br>
  Android network discovery, service inspection and connectivity diagnostics.
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Android-3DDC84?logo=android&logoColor=white">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white">
  <img alt="Flask" src="https://img.shields.io/badge/Backend-Flask-000000?logo=flask&logoColor=white">
  <img alt="Languages" src="https://img.shields.io/badge/Languages-Arabic%20%7C%20French-0EA5E9">
  <img alt="Version" src="https://img.shields.io/badge/App%20Version-1.0-0891B2">
</p>

## 🇩🇿 نبذة عن BenScan

**BenScan** تطبيق أندرويد لاكتشاف الشبكات وتحليل الأجهزة والخدمات وتشخيص الاتصالات. يجمع في واجهة واحدة أدوات لفحص الشبكة المحلية، منافذ TCP، خدمات الويب، DNS، شهادات TLS/SSL، البروكسي، وبعض مؤشرات الاتصال.

يدعم التطبيق ثلاث وضعيات للواجهة:
- العربية.
- الفرنسية.
- العربية والفرنسية معاً.

تم تطوير التطبيق ليكون أداة عملية للتعلم والإدارة التقنية وفهم الشبكات، مع إمكانية حفظ نتائج الفحص وتصديرها.

## أبرز الإمكانيات

### اكتشاف الشبكات والأجهزة
- فحص عناوين IP ونطاقات CIDR والشبكات المحلية.
- اكتشاف الأجهزة باستخدام آليات مثل ARP وICMP، مع معلومات MAC والشركات المصنّعة عند توفرها.
- الاستفادة من اكتشاف الأسماء والخدمات المحلية مثل NetBIOS وmDNS وSSDP.
- حفظ سجل الأجهزة ونتائج الفحص.

### المنافذ والخدمات
- فحص منافذ TCP بإعدادات تلقائية أو قوائم شائعة أو مخصصة.
- دعم نطاقات المنافذ والملفات التي تحتوي على قوائم منافذ.
- فحوصات HTTP وHTTPS وقراءة مؤشرات Banner لبعض الخدمات.
- أدوات تشخيص Proxy وHTTP CONNECT وSOCKS5.

### DNS والويب والتشفير
- استعلامات DNS لسجلات مثل A وAAAA وCNAME وTXT.
- مقارنة DNS المحلي مع DNS over HTTPS (DoH).
- تحليل شهادات TLS/SSL والتحقق من معلومات الشهادة والاسم.
- فحوصات HTTP/HTTPS والتحويلات وطرق HTTP.
- أدوات WebSocket وQUIC/UDP ومؤشرات CDN والتقنيات المستخدمة في المواقع.

### تحليل النطاقات ومعلومات الشبكة
- اكتشاف سلبي للنطاقات الفرعية بالاعتماد على مصادر عامة.
- معلومات WHOIS وASN وبعض بيانات عنوان IP.
- تشخيص الاتصال وDNS وSNI وبعض مؤشرات البروتوكولات.

### النتائج وإدارة الفحوصات
- تصدير النتائج بصيغ JSON وCSV، مع ملفات نصية لبعض المخرجات.
- سجل للفحوصات المحفوظة باستخدام SQLite.
- حفظ حالة بعض عمليات الفحص وإمكانية استئنافها.
- عرض مراحل الفحص والنتائج أثناء التنفيذ.

> **ملاحظة:** تختلف بعض نتائج اكتشاف الأجهزة وICMP حسب إصدار Android وصلاحيات النظام والشبكة. قد لا تكون كل معلومات ARP أو Ping متاحة على جميع الهواتف.

## التقنيات المستخدمة

| المكوّن | التقنية |
|---|---|
| التطبيق | Android |
| لغة المحرك | Python 3.11 |
| واجهة Android | Kotlin + WebView |
| تشغيل Python على Android | Chaquopy 15.0.1 |
| خادم الواجهة المحلي | Flask |
| قاعدة بيانات السجل | SQLite |
| أدوات البناء | Gradle / Android Gradle Plugin |

## البناء والتشغيل

1. ثبّت [Android Studio](https://developer.android.com/studio).
2. افتح مجلد المشروع في Android Studio.
3. انتظر اكتمال Gradle Sync وتنزيل الاعتماديات.
4. وصّل هاتف Android مع تفعيل USB debugging، ثم اضغط **Run**.
5. أو اختر **Build → Build APK(s)** للحصول على APK من مجلد مخرجات البناء.

يمكن أيضاً متابعة عمليات البناء الآلية من [GitHub Actions](https://github.com/benchochaabdou-lang/benscan/actions).

## بنية المشروع

- `app/src/main/python/benscan_app.py` — محرك الفحص والواجهة.
- `app/src/main/python/server.py` — تشغيل خادم Flask المحلي على `127.0.0.1`.
- `app/src/main/java/com/benscan/app/MainActivity.kt` — تشغيل Python وفتح الواجهة داخل WebView.
- `app/src/main/AndroidManifest.xml` — إعدادات تطبيق Android.
- `assets/benscan-banner.svg` — الصورة التقنية التعريفية للمشروع.

## الاستخدام المسؤول

BenScan مخصص للشبكات والأجهزة والأنظمة التي تملكها أو لديك تصريح واضح بفحصها. لا تستخدم أدوات الفحص ضد أهداف أو شبكات دون إذن أصحابها، واحترم القوانين وسياسات الاستخدام المعمول بها.

## معلومات المشروع

- **اسم التطبيق:** BenScan
- **إصدار تطبيق Android:** 1.0
- **المطوّر:** بن شوشة عبد المؤمن
- **المنصة:** Android
- **اللغات:** العربية، الفرنسية، والعربية + الفرنسية
- **الشعار:** Explore. Analyze. Understand.

---

## 🇬🇧 English

**BenScan** is an Android network discovery and diagnostics application. It brings together local network and host discovery, TCP port and service checks, DNS and DoH diagnostics, TLS/SSL inspection, HTTP/HTTPS analysis, proxy checks, passive subdomain discovery, WHOIS/ASN lookups, scan history, and JSON/CSV exports.

The interface supports **Arabic**, **French**, and a **combined Arabic + French** mode. BenScan is built with Python 3.11, Flask, Chaquopy, Kotlin, Android WebView, and SQLite.

Use it only on networks and systems you own or are explicitly authorized to assess.

## 🇫🇷 Français

**BenScan** est une application Android de découverte et de diagnostic réseau. Elle regroupe la découverte du réseau local et des appareils, l'analyse des ports TCP et des services, les diagnostics DNS/DoH, l'inspection TLS/SSL, les vérifications HTTP/HTTPS et proxy, la découverte passive de sous-domaines, les informations WHOIS/ASN, l'historique des analyses et l'export JSON/CSV.

L'interface prend en charge **l'arabe**, **le français** et le **mode combiné arabe + français**. Utilisez l'application uniquement sur les réseaux et systèmes dont vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation explicite.

---

© 2026 BenScan — All rights reserved.
