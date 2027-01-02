# benScan — ملف واحد: المحرك + الواجهة الويب
# شغّله: python benscan_app.py  ثم افتح http://<IP>:5000

#!/usr/bin/env python3
# BenScan 1.13 — نسخة مستقلة (standalone)
# المحرك: CIDR + WHOIS + ICMP + Tech + Resume + Ports/Words Files + Quick Probe Window
import argparse, csv, errno, gzip, hashlib, ipaddress, json, os, random, re, socket, ssl, struct, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from cryptography import x509 as _x509
    from cryptography.hazmat.backends import default_backend as _crypto_backend
    _HAVE_CRYPTOGRAPHY = True
except Exception:
    _HAVE_CRYPTOGRAPHY = False

DEFAULT_WORDS = [
    "www","mail","api","dev","test","staging","app","portal","admin","vpn","cdn","static","img","assets",
    "blog","forum","shop","store","m","mobile","secure","login","sso","auth","dashboard","status","support",
    "help","docs","wiki","git","gitlab","jenkins","ci","beta","alpha","demo","ftp","ns1","ns2","smtp",
    "webmail","cloud","files","download","media","video","stream","db","proxy","gateway","remote","web",
    "web1","web2","old","new","v1","v2","crm","news","events","careers","community","chat","drive",
    "calendar","meet","search","oauth","id","accounts","billing","pay","payments","checkout","cart",
    "sandbox","stage","preprod","prod","internal","intranet","extranet","partner","partners"
]
AUTO_PORTS = [80, 443, 8080, 8443, 8000, 3128, 8888, 1080]
COMMON_25 = [21,22,23,25,53,80,110,143,443,465,587,993,995,1080,1433,1723,3128,3306,3389,5432,5900,6379,8080,8443,8888]
TOP100_PORTS = [7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,144,179,199,389,427,443,444,445,
    465,513,514,515,543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1110,1433,1720,1723,
    1755,1900,2000,2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,
    5631,5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,8443,8888,9100,9999,10000,32768,49152,
    49153,49154,49155,49156,49157]
TLS_PORTS = {443, 8443, 9443, 465, 993, 995, 853}
HTTP_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8082, 8443, 8880, 8888, 2052, 2082, 2086, 2095, 3128, 9443}
PROXY_CANDIDATE_PORTS = {80, 8000, 8080, 3128, 8880, 8888}
SOCKS_PORTS = {1080, 1081, 9050}
STRICT_TLS_PORTS = {465, 993, 995, 853}
SUPPORTED_METHODS = ("GET","HEAD","OPTIONS","POST","PUT","DELETE","PATCH","TRACE")
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
APP_VERSION = "1.13"                   # المصدر الوحيد لإصدار التطبيق
ENGINE_VERSION = "7.5-fr"               # المصدر الوحيد لإصدار محرك الفحص
VERSION = f"BenScan {APP_VERSION}"     # الاسم الظاهر في الواجهة والطرفية
PHONE_MAX_WORKERS = 48     # سقف العمال على الهاتف (Wi-Fi/LAN)

# ===================== i18n (FR / AR / FR+AR) =====================
LANG_CONFIG_FILE = "benscan_lang.json"
LANG_MODE = "fr"  # "fr" | "ar" | "both"

I18N = {
    "menu_title": {"fr": "Action :", "ar": "اختر العملية:", "both": "Action / العملية:"},
    "mode_quick_probe": {"fr": "Sonde rapide (PROBE - SMART)", "ar": "فحص سريع (PROBE - SMART)", "both": "Sonde rapide / فحص سريع (PROBE - SMART)"},
    "mode_domain": {"fr": "Énumération domaine + scan", "ar": "تعداد نطاق جديد ثم فحص", "both": "Domaine + scan / تعداد نطاق"},
    "mode_file": {"fr": "Scanner un fichier domaines / IPs", "ar": "فحص ملف نطاقات / IPs", "both": "Fichier / ملف نطاقات / IPs"},
    "mode_single": {"fr": "Scan rapide (cible unique)", "ar": "فحص سريع لهدف واحد", "both": "Cible unique / هدف واحد"},
    "mode_ports_only": {"fr": "Scan des ports uniquement (TCP)", "ar": "فحص المنافذ فقط (TCP)", "both": "Ports TCP / منافذ TCP فقط"},
    "mode_cidr": {"fr": "Scan plage IP/CIDR (LAN)", "ar": "فحص نطاق IP/CIDR (LAN)", "both": "Plage IP/CIDR / نطاق شبكة"},
    "mode_exit": {"fr": "Quitter", "ar": "خروج", "both": "Quitter / خروج"},
    "probe_header": {"fr": "PROBE - SMART (Scan rapide)", "ar": "PROBE - SMART (فحص سريع)", "both": "PROBE - SMART (Scan / فحص سريع)"},
    "probe_0": {"fr": "0 - AUTO INTELLIGENT (IP / SNI)", "ar": "0 - فحص تلقائي ذكي (IP / SNI)", "both": "0 - AUTO / تلقائي (IP / SNI)"},
    "probe_1": {"fr": "1 - Conversion (IP <-> SNI)", "ar": "1 - تحويل (IP <-> SNI)", "both": "1 - Conversion / تحويل (IP <-> SNI)"},
    "probe_2": {"fr": "2 - Infos connexion", "ar": "2 - معلومات الاتصال", "both": "2 - Connexion / معلومات الاتصال"},
    "probe_3": {"fr": "3 - Afficher result.txt", "ar": "3 - عرض result.txt", "both": "3 - result.txt / عرض النتائج"},
    "probe_4": {"fr": "4 - Nettoyer / gérer les fichiers", "ar": "4 - مسح / إدارة الملفات", "both": "4 - Fichiers / إدارة الملفات"},
    "probe_5": {"fr": "5 - Retour au menu benScan", "ar": "5 - العودة لقائمة benScan", "both": "5 - Retour / رجوع للقائمة"},
    "probe_6": {"fr": "6 - Scan plage (GW/Auto/Perso/Fichier)", "ar": "6 - فحص نطاق (بوابة/تلقائي/مخصص/ملف)", "both": "6 - Range / فحص نطاق (GW/Auto/File)"},
    "probe_7": {"fr": "7 - Vérif DNS (Local vs DoH)", "ar": "7 - فحص DNS (محلي مقابل DoH)", "both": "7 - DNS Check / فحص DNS"},
    "probe_choose": {"fr": "Choix [0-7] (5/b=retour) : ", "ar": "اختر [0-7] (5/رجوع): ", "both": "Choix / اختر [0-7] (5/b=رجوع): "},
    "press_enter": {"fr": "\nAppuyez sur Entrée pour continuer...", "ar": "\nاضغط Enter للمتابعة...", "both": "\nEnter / اضغط للمتابعة..."},
    "closing": {"fr": "Fermeture.", "ar": "تم الإغلاق.", "both": "Fermeture / إغلاق."},
    "back_opt": {"fr": "Retour (étape précédente)", "ar": "رجوع (الخطوة السابقة)", "both": "Retour / رجوع (étape précédente)"},
    "back_hint": {"fr": "b=retour", "ar": "b=رجوع", "both": "b=retour / رجوع"},
    "back_msg": {"fr": "↩ Retour à l'étape précédente.", "ar": "↩ تم الرجوع إلى الخطوة السابقة.", "both": "↩ Retour / رجوع إلى الخطوة السابقة."},

    "ports_only_hdr": {"fr": "[*] Scan des ports uniquement", "ar": "[*] فحص المنافذ فقط", "both": "[*] Ports TCP / فحص المنافذ فقط"},
    "ports_only_1": {"fr": "IP / Domaine", "ar": "IP / نطاق", "both": "IP / Domaine - نطاق"},
    "ports_only_2": {"fr": "Fichier .txt", "ar": "ملف .txt", "both": "Fichier / ملف .txt"},
    "ports_only_3": {"fr": "CIDR (LAN)", "ar": "نطاق شبكة CIDR", "both": "CIDR (LAN) / نطاق شبكة"},
    "ask_domain": {"fr": "Domaine ou IP (ex. python.org) : ", "ar": "نطاق أو IP (مثال: python.org): ", "both": "Domaine/IP / نطاق (ex. python.org): "},
    "ask_cidr": {"fr": "Plage (CIDR/de-à) : ", "ar": "نطاق (CIDR/من-إلى): ", "both": "Plage / نطاق (CIDR/من-إلى): "},
    "ask_profile": {"fr": "Profil réseau :", "ar": "ملف الشبكة:", "both": "Profil / ملف الشبكة:"},
    "ask_methods": {"fr": "Méthodes HTTP :", "ar": "طرق HTTP:", "both": "Méthodes / طرق HTTP:"},
    "ask_features_hdr": {"fr": "\n[*] Diagnostics (DNS/Follow/CDN/Tech/WHOIS) :", "ar": "\n[*] خيارات التشخيص (DNS/Follow/CDN/Tech/WHOIS):", "both": "\n[*] Diagnostics / التشخيص:"},
    "feat_follow": {"fr": "Suivre redirections 301/302/307 ?", "ar": "تتبع التحويلات 301/302/307؟", "both": "Follow 301/302 / تتبع التحويلات؟"},
    "feat_dns": {"fr": "DNS A/AAAA/CNAME/TXT ?", "ar": "فحص DNS A/AAAA/CNAME/TXT؟", "both": "DNS A/AAAA/TXT / فحص DNS؟"},
    "feat_subres": {"fr": "Sous-ressources (5) ?", "ar": "الموارد الفرعية (5)؟", "both": "Subresources / موارد فرعية؟"},
    "feat_subres_all": {"fr": "CDN / ressources externes ?", "ar": "موارد خارجية / CDN؟", "both": "External CDN / موارد خارجية؟"},
    "feat_quic": {"fr": "UDP/QUIC :443 ?", "ar": "فحص UDP/QUIC :443؟", "both": "UDP/QUIC :443 / فحص QUIC؟"},
    "feat_tech": {"fr": "Empreinte Tech + CDN ?", "ar": "كشف التقنيات + CDN؟", "both": "Tech + CDN / كشف التقنيات؟"},
    "feat_whois": {"fr": "WHOIS / ASN ?", "ar": "بيانات WHOIS / ASN؟", "both": "WHOIS / ASN / بيانات الشبكة؟"},
    "feat_ping": {"fr": "ICMP ping ?", "ar": "فحص ICMP ping؟", "both": "ICMP ping / فحص Ping؟"},
    "feat_compact": {"fr": "Affichage compact ?", "ar": "عرض مختصر؟", "both": "Compact / عرض مختصر؟"},
    "feat_resume": {"fr": "Sauvegarde / reprise ?", "ar": "حفظ واستئناف الفحص؟", "both": "Resume / حفظ واستئناف؟"},
    "ports_list_title": {"fr": "Liste des ports :", "ar": "قائمة المنافذ:", "both": "Ports / قائمة المنافذ:"},
    "ports_auto": {"fr": "Auto (8 ports courants)", "ar": "تلقائي (8 منافذ شائعة)", "both": "Auto (8) / تلقائي"},
    "ports_25": {"fr": "Courants (25 ports)", "ar": "شائعة (25 منفذ)", "both": "Common (25) / شائعة"},
    "ports_100": {"fr": "Top-100 (Nmap)", "ar": "أشهر 100 منفذ (Nmap)", "both": "Top-100 / أشهر 100"},
    "ports_all": {"fr": "Tous les ports 1-65535", "ar": "كل المنافذ 1-65535", "both": "All 1-65535 / كل المنافذ"},
    "ports_custom": {"fr": "Liste / plage personnalisée", "ar": "قائمة / مجال مخصص", "both": "Custom / مخصص"},
    "ports_file": {"fr": "Depuis fichier .ports.txt", "ar": "من ملف .ports.txt", "both": "File .ports.txt / من ملف"},
}

def load_lang_mode(cli_lang=None):
    global LANG_MODE
    if cli_lang in ("fr", "ar", "both"):
        LANG_MODE = cli_lang
        return LANG_MODE
    env_lang = (os.environ.get("BENSCAN_LANG") or "").strip().lower()
    if env_lang in ("fr", "ar", "both"):
        LANG_MODE = env_lang
        return LANG_MODE
    try:
        if os.path.isfile(LANG_CONFIG_FILE):
            with open(LANG_CONFIG_FILE, "r", encoding="utf-8") as f:
                m = (json.load(f).get("lang") or "").strip().lower()
                if m in ("fr", "ar", "both"):
                    LANG_MODE = m
    except Exception:
        pass
    return LANG_MODE

def save_lang_mode(mode):
    global LANG_MODE
    if mode not in ("fr", "ar", "both"):
        return
    LANG_MODE = mode
    try:
        atomic_write_file(LANG_CONFIG_FILE, lambda f: f.write(json.dumps({"lang": mode}, ensure_ascii=False, indent=2)))
    except Exception:
        pass

def tr(key, fallback=None):
    entry = I18N.get(key)
    if not entry:
        return fallback if fallback is not None else key
    return entry.get(LANG_MODE) or entry.get("fr") or key

def prompt_top_language_bar(cli_lang=None):
    current = load_lang_mode(cli_lang)
    if cli_lang in ("fr", "ar", "both"):
        return current
    if not sys.stdin or not sys.stdin.isatty():
        return current
    print("\n" + "-" * 46)
    print(f"  Lang: [1] FR   [2] AR   [3] FR+AR   (current: {current.upper()})")
    print("-" * 46)
    try:
        ans = input("Select [1-3] (Enter=keep) : ").strip()
    except EOFError:
        return current
    mapping = {"1": "fr", "2": "ar", "3": "both"}
    if ans in mapping:
        save_lang_mode(mapping[ans])
    return LANG_MODE


PROFILES = {
    "auto":   {"timeout": None, "workers": None, "retries": 1, "desc": "Auto (LAN/WiFi/4G)"},
    "wifi":   {"timeout": 2.0,  "workers": 64,   "retries": 1, "desc": "Wi-Fi / FTTH / Câble"},
    "lan":    {"timeout": 1.0,  "workers": 128,  "retries": 1, "desc": "LAN / Routeur local"},
    "4g":     {"timeout": 3.5,  "workers": 40,   "retries": 1, "desc": "4G / 5G Mobile"},
    "aggr":   {"timeout": 2.5,  "workers": 96,   "retries": 1, "desc": "Aggressive (nmap -T4)"},
    "slow":   {"timeout": 8.0,  "workers": 16,   "retries": 2, "desc": "Réseau lent / instable"},
    "custom": {"timeout": None, "workers": None, "retries": 1, "desc": "Personnalisé"},
}

FILTERED_ERRNOS = {getattr(errno, name) for name in
                    ('ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EACCES')
                    if hasattr(errno, name)}

CATCHALL_LOCK = threading.Lock()
CATCHALL_CACHE = {}
SANS_LOCK = threading.Lock()
SANS_SINK = set()
WHOIS_CACHE_LOCK = threading.Lock()
WHOIS_CACHE = {}
STATE_LOCK = threading.Lock()

USE_COLOR = True
COMPACT = False
C_RESET  = "\033[0m"
C_GREEN  = "\033[92m"
C_YELLOW = "\033[93m"
C_RED    = "\033[91m"
C_CYAN   = "\033[96m"
C_BOLD   = "\033[1m"

NOISE_PATTERNS = [
    r"^edge[-.]", r"\bedge-", r"^fwdproxy", r"^dohproxy", r"^proxy",
    r"^svcscm\.", r"\.rampart\d*\b", r"^rampart",
    r"mail-", r"^mail\.", r"^smtp", r"^webmail",
    r"^fbjs\.", r"\.fbjs\.",
    r"^traceroute", r"^dns-", r"^dns\.",
    r"^mqtt", r"^ig-", r"^msgr", r"^igw",
    r"^synthetic-e2e", r"^onavo", r"^anycast-control",
    r"^cloud-x2p", r"^metaenterprise-pp", r"^work-quality-advice-\d+",
    r"^intern-", r"^secure-prod", r"^secure-edge", r"^oculus-",
    r"^fna\d", r"^fbcdn", r"^scontent", r"^video\d*\.",
    r"^static\.", r"^external", r"^ondemand-edge", r"^microsite-edge",
    r"^star-", r"^star\.", r"^star-mini",
    r"^z-m-mini", r"^v\d+\.", r"^\d+\.",
    r"^\d+-\d+-\d+", r"\.mail-mail\.", r"\.mail-appmail\.",
    r"\.mail-campmail\.", r"\.mail-pages\.", r"\.mail-work-default\.",
    r"^\d+\.\d+\.\d+\.\d+\.", r"^www\.\d+\.\d+\.\d+\.\d+\.",
    r"^fbn\d", r"^fnedge", r"^internmc", r"^intern\."
]
NOISE_RE = re.compile("|".join(NOISE_PATTERNS), re.I)

GENERIC_PORTAL_KEYWORDS = (
    "captive", "portal", "recharge", "solde", "quota",
    "forfait", "blocked", "access denied", "web filter",
    "content filter", "login required", "data balance"
)

CDN_IP_HINTS = [
    ("Google", ("142.250.","142.251.","172.217.","216.58.","192.178.","74.125.","2a00:1450:")),
    ("Cloudflare", ("104.16.","104.17.","104.18.","104.19.","172.64.","172.67.","162.158.","162.159.","173.245.")),
    ("Meta", ("157.240.","31.13.","2a03:2880:","69.171.","66.220.")),
    ("Fastly", ("151.101.","199.232.","23.235.")),
    ("Akamai", ("23.","104.64.","184.24.","184.25.","184.26.","184.27.","184.50.","184.51.","184.84.","184.85.","184.86.")),
    ("AWS", ("52.","54.","18.","3.","34.","35.","13.","44.")),
    ("GitHub Pages", ("185.199.108.","185.199.109.","185.199.110.","185.199.111.")),
    ("CloudFront", ("13.32.","13.35.","13.224.","13.225.","13.226.","13.227.","13.228.","13.249.","143.204.","52.84.","52.85.","52.222.")),
    ("Azure", ("13.64.","13.65.","13.66.","13.67.","13.68.","13.69.","13.70.","13.71.","13.72.","13.73.","13.74.","13.75.","20.","40.","51.","52.137.","52.143.","52.147.","52.157.")),
]
SERVER_CDN_HINTS = [
    ("Google", ("gws","esf","sffe","gse","google","gfe")),
    ("Cloudflare", ("cloudflare","cf-ray","cf-cache")),
    ("Fastly", ("fastly","varnish")),
    ("Meta", ("proxygen","proxygen-bolt","star","fb")),
    ("Akamai", ("akamai","ghs","akamaighost","x-akamai")),
    ("AWS", ("cloudfront","amazons3","awselb","amazon")),
    ("Azure", ("microsoft-iis","azure","windows-azure")),
    ("GitHub", ("github.com","githubpages","github")),
]

def is_noise(host): return bool(NOISE_RE.search(host or ""))
def is_ip(host):
    try: ipaddress.ip_address(host.strip()); return True
    except Exception: return False
def is_private_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast
    except Exception: return False

def safe_filename(name):
    name = (name or "").strip().lower()
    name = re.sub(r"[^a-z0-9._-]+", "_", name)
    return name.strip("._-") or "scan"

# ===================== CIDR / IP range =====================
def parse_ip_range(spec):
    spec = (spec or "").strip()
    if not spec:
        return None, "empty"
    if "/" in spec:
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except Exception as e:
            return None, f"invalid CIDR: {e}"
        if not (net.is_private or net.is_loopback or net.is_link_local):
            return None, "PUBLIC_CIDR_NOT_ALLOWED (use --allow-public)"
        if net.version == 4 and net.num_addresses > 65536:
            return None, f"too large ({net.num_addresses} ips)"
        return [str(ip) for ip in net.hosts()], None
    if "-" in spec:
        parts = spec.split("-", 1)
        try:
            a = ipaddress.ip_address(parts[0].strip())
            b = ipaddress.ip_address(parts[1].strip())
        except Exception as e:
            return None, f"invalid range: {e}"
        if a.version != b.version:
            return None, "mixed v4/v6 range"
        if int(a) > int(b):
            return None, "start > end"
        cnt = int(b) - int(a) + 1
        if cnt > 65536:
            return None, f"too large ({cnt} ips)"
        if not (a.is_private or a.is_loopback or a.is_link_local):
            return None, "PUBLIC_RANGE_NOT_ALLOWED (use --allow-public)"
        return [str(ipaddress.ip_address(i)) for i in range(int(a), int(b) + 1)], None
    try:
        ipaddress.ip_address(spec)
        return [spec], None
    except Exception:
        return None, "not an IP/CIDR/range"

# ===================== ICMP ping =====================
def icmp_ping(ip, timeout=1.0):
    system = sys.platform.lower()
    if system.startswith("win"):
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(int(timeout)), ip]
    try:
        t0 = time.monotonic()
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2)
        rtt = round((time.monotonic() - t0) * 1000, 1)
        return (r.returncode == 0, rtt if r.returncode == 0 else None)
    except Exception:
        return (False, None)

# ===================== WHOIS / ASN via ipinfo.io =====================
def whois_lookup(ip, timeout=6.0):
    if not ip or is_private_ip(ip): return None
    with WHOIS_CACHE_LOCK:
        if ip in WHOIS_CACHE: return WHOIS_CACHE[ip]
    try:
        url = f"https://ipinfo.io/{ip}/json"
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            data = json.loads(r.read().decode("utf-8", errors="ignore"))
        org = data.get("org", "") or ""
        asn = ""
        org_name = org
        if org.startswith("AS"):
            sp = org.split(" ", 1)
            asn = sp[0]
            org_name = sp[1] if len(sp) > 1 else org
        result = {
            "ip": ip, "asn": asn, "org": org_name,
            "country": data.get("country", ""), "city": data.get("city", ""),
            "region": data.get("region", ""), "hostname": data.get("hostname", ""),
        }
        with WHOIS_CACHE_LOCK:
            WHOIS_CACHE[ip] = result
        return result
    except Exception:
        return None

# ===================== Tech fingerprint =====================
TECH_PATTERNS = [
    ("WordPress",       [r"/wp-content/", r"/wp-includes/", r"wp-json"]),
    ("Drupal",          [r"/sites/default/files/", r"drupal-settings-json"]),
    ("Joomla",          [r"/components/com_", r"content=\"Joomla"]),
    ("Laravel",         [r"laravel_session", r"XSRF-TOKEN.*laravel"]),
    ("Django",          [r"csrfmiddlewaretoken", r"__django"]),
    ("Ruby on Rails",   [r"csrf-token.*rails", r"_rails_session"]),
    ("Next.js",         [r"__NEXT_DATA__", r"_next/static"]),
    ("Nuxt",            [r"__NUXT__", r"_nuxt/"]),
    ("React",           [r"data-reactroot", r"react-dom"]),
    ("Vue.js",          [r"data-v-[0-9a-f]+", r"vue\.js"]),
    ("Angular",         [r"ng-version=", r"angular\.min\.js"]),
    ("Bootstrap",       [r"bootstrap\.min\.(css|js)", r"bootstrap@"]),
    ("jQuery",          [r"jquery[-.\d]*\.min\.js", r"jquery\.com"]),
    ("PHP",             [r"X-Powered-By:\s*PHP", r"PHPSESSID"]),
    ("ASP.NET",         [r"ASP\.NET", r"\.aspx", r"__VIEWSTATE"]),
    ("Express",         [r"X-Powered-By:\s*Express"]),
    ("Nginx",           [r"^Server:\s*nginx"]),
    ("Apache",          [r"^Server:\s*Apache", r"Apache/2"]),
    ("IIS",             [r"^Server:\s*Microsoft-IIS"]),
    ("Proxygen",        [r"proxygen", r"x-fb-debug", r"x-fb-rev"]),
    ("Cloudflare",      [r"cf-ray:", r"Server:.*cloudflare"]),
    ("Akamai",          [r"akamai", r"x-akamai"]),
    ("Fastly",          [r"fastly", r"x-served-by.*cache"]),
    ("CloudFront",      [r"x-amz-cf-id", r"cloudfront"]),
]

def detect_tech(headers, body_text):
    found = []
    hdrs_text = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
    haystack = (hdrs_text + "\n" + (body_text or ""))[:65536]
    for name, patterns in TECH_PATTERNS:
        for pat in patterns:
            try:
                if re.search(pat, haystack, re.I | re.M):
                    if name not in found: found.append(name)
                    break
            except Exception:
                continue
    return ",".join(found)

def detect_cdn(server, ip, headers=None):
    s = (server or "").lower(); h = headers or {}
    if h.get("cf-ray"): return "Cloudflare"
    if h.get("x-amz-cf-id") or "cloudfront" in (h.get("via","")+s).lower(): return "CloudFront"
    if any(k.startswith("x-akamai") for k in h.keys()): return "Akamai"
    for name, keys in SERVER_CDN_HINTS:
        for k in keys:
            if k in s: return name
    ip_s = str(ip or "")
    for name, prefixes in CDN_IP_HINTS:
        for p in prefixes:
            if ip_s.startswith(p): return name
    return ""


class BackNavigation(Exception):
    """Raised when the user requests to go back to the previous menu/step."""
    pass

BACK_TOKENS = ("b", "back", "r", "retour", "رجوع", "<")

def is_back_input(val):
    return (val or "").strip().lower() in BACK_TOKENS

SKIP_TOKENS = ("0", "passer", "skip")

def ask_yes_no(prompt, default=True, allow_back=False):
    hint = "[Y/n]" if default else "[y/N]"
    back_part = f", {tr('back_hint')}" if allow_back else ""
    while True:
        ans = input(f"{prompt} {hint} (0=passer{back_part}): ").strip().lower()
        if ans == "": return default
        if allow_back and is_back_input(ans): return None
        if ans in SKIP_TOKENS: print(f"  ↷ ignoré (valeur: {'oui' if default else 'non'})"); return default
        if ans in ("y","yes","o","oui"): return True
        if ans in ("n","no","non"): return False
        if len(ans) > 1 and ans[0] in ("y", "n"):
            print(f"  [!] Entrée invalide ({ans}) — utilisez o/n ou Entrée")
            continue
        print(f"  [!] Répondez par o/n, 0 pour passer{back_part}")

def _back_label_short():
    if LANG_MODE == "ar":
        return "رجوع"
    if LANG_MODE == "both":
        return "Retour / رجوع"
    return "Retour"

def choose_menu(title, options, default=0, allow_back=False):
    print(f"\n{title}")
    for i, opt in enumerate(options, 1):
        mark = " (défaut)" if (i - 1) == default else ""
        print(f"  {i}) {opt}{mark}")
    back_idx = len(options) + 1 if allow_back else None
    if allow_back:
        print("  " + "-" * 24)
        print(f"  {back_idx}) {_back_label_short()}")
    max_num = back_idx if allow_back else len(options)
    back_hint = f", {back_idx}={_back_label_short()}" if allow_back else ""
    while True:
        v = input(f"Choix [1-{max_num}] (Entrée={default+1}{back_hint}): ").strip().lower()
        if v == "": print(f"✓ {options[default]}"); return default
        if allow_back and (is_back_input(v) or (v.isdigit() and int(v) == back_idx)):
            print(tr("back_msg"))
            return -1
        if v in SKIP_TOKENS: print(f"  ↷ ignoré → {options[default]}"); return default
        if v.isdigit():
            n = int(v) - 1
            if 0 <= n < len(options): print(f"✓ {options[n]}"); return n
        print("  [!] Choix invalide, réessayez.")

def _script_search_dirs():
    dirs = []; seen = set()
    def _add(d):
        try:
            if not d: return
            d = os.path.abspath(d)
            if d and os.path.isdir(d) and d not in seen:
                seen.add(d); dirs.append(d)
        except Exception: pass
    try:
        for i in range(min(4, len(sys.argv))):
            a = sys.argv[i]
            if a and not a.startswith("-") and os.path.isfile(a):
                d = os.path.dirname(os.path.abspath(a))
                _add(d)
    except Exception: pass
    try:
        f = __file__
        if f and not f.startswith("<"):
            _add(os.path.dirname(os.path.abspath(f)))
    except Exception: pass
    try: _add(os.getcwd())
    except Exception: pass
    for d in ["/storage/emulated/0/Pydroid3","/storage/emulated/0/Download","/storage/emulated/0/Documents",
              "/storage/emulated/0","/sdcard/Pydroid3","/sdcard/Download","/sdcard/Documents","/sdcard"]:
        _add(d)
    return dirs

def ask_file_smart(suffix_filter=".txt", title="ملف نطاقات/IPs"):
    dirs = _script_search_dirs()
    print(f"\n[*] البحث عن {suffix_filter} في: {' | '.join(dirs[:3])}" + (f" (+{len(dirs)-3})" if len(dirs) > 3 else ""))
    files = []; seen = set()
    for d in dirs:
        try:
            for entry in sorted(os.listdir(d)):
                low = entry.lower()
                if low.endswith(suffix_filter):
                    full = os.path.join(d, entry)
                    if full not in seen and os.path.isfile(full):
                        seen.add(full); files.append((full, d))
                        if len(files) >= 80: break
        except OSError: continue
        if len(files) >= 80: break
    if files:
        print(f"\n[*] {title} ({len(files)}):")
        for i, (f, d) in enumerate(files, 1):
            print(f"  {i:2d}) {os.path.basename(f)}  --  {d}")
        print(f"  {len(files)+1:2d}) إدخال مسار يدوي")
        while True:
            v = input(f"اختر الرقم [1-{len(files)+1}] (أو الصق مساراً): ").strip().strip('"').strip("'")
            if not v: continue
            if v.isdigit():
                n = int(v)
                if 1 <= n <= len(files): print(f"✓ {files[n-1][0]}"); return files[n-1][0]
                if n == len(files) + 1: break
                print("  [!] رقم غير صالح.")
            elif os.path.isfile(v): return v
            else: print("  [!] الملف غير موجود.")
    print(f"\n[*] لم يُعثر على ملفات {suffix_filter}. أدخل مساراً:")
    while True:
        s = input(f"مسار ({suffix_filter}): ").strip().strip('"').strip("'")
        if not s: continue
        if os.path.isfile(s): return s
        print("  [!] الملف غير موجود، أعد المحاولة.")

def parse_ports_from_file(path):
    ports = set(); bad = []
    try:
        with open(path, encoding="utf-8") as f:
            for raw in f:
                line = raw.split("#", 1)[0].strip()
                if not line: continue
                for part in line.split(","):
                    part = part.strip()
                    if not part: continue
                    if "-" in part:
                        a, b = part.split("-", 1)
                        if a.strip().isdigit() and b.strip().isdigit():
                            st, en = int(a), int(b)
                            if 1 <= st <= en <= 65535: ports.update(range(st, en+1))
                            else: bad.append(part)
                        else: bad.append(part)
                    elif part.isdigit() and 1 <= int(part) <= 65535:
                        ports.add(int(part))
                    else: bad.append(part)
    except Exception as e:
        return None, f"read failed: {e}"
    if bad: print(f"  [!] مدخلات منافذ غير صالحة (تم تجاهلها): {', '.join(bad[:5])}")
    if not ports: return None, "no valid ports"
    return sorted(ports), None

def atomic_write_file(path, write_callback, *, newline=None):
    destination = os.path.abspath(os.fspath(path))
    directory = os.path.dirname(destination) or "."
    fd, temporary = tempfile.mkstemp(prefix=".benScan-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline=newline) as stream:
            write_callback(stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except BaseException:
        try: os.unlink(temporary)
        except OSError: pass
        raise

def state_file_for(base):
    return f".{safe_filename(base)}.benscan_state.json"

def save_state(path, state):
    try:
        with STATE_LOCK:
            atomic_write_file(path, lambda f: json.dump(state, f, ensure_ascii=False))
    except Exception as e:
        print(f"  [!] فشل حفظ الحالة: {e}")

def load_state(path):
    if not os.path.isfile(path): return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None

# ===================== المصادر السلبية =====================
def fetch(url, timeout=15, retries=2):
    ctx = ssl.create_default_context()
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    last_err = None
    for _ in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                return r.read().decode("utf-8", errors="ignore")
        except Exception as e: last_err = e; time.sleep(0.7)
    raise last_err

def valid_sub(name, domain):
    if not name: return None
    name = name.strip().lower().strip(".")
    if name.startswith("*."): name = name[2:]
    if not name or " " in name or "." not in name: return None
    if name == domain or name.endswith("." + domain):
        if re.match(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$", name): return name
    return None

def host_from_url(u, domain):
    if not u: return None
    u = u.strip()
    if "://" not in u: u = "http://" + u
    try: h = urllib.parse.urlparse(u).hostname
    except Exception: h = None
    return valid_sub(h, domain)

def src_crtsh(domain):
    out = set()
    try:
        txt = fetch(f"https://crt.sh/?q=%25.{domain}&output=json", 25, 2)
        for e in json.loads(txt):
            for n in str(e.get("name_value","")).splitlines():
                v = valid_sub(n, domain)
                if v: out.add(v)
        return out
    except Exception as e1:
        try:
            html = fetch(f"https://crt.sh/?q=%25.{domain}", 25, 1)
            for m in re.findall(r"([a-zA-Z0-9._-]+\." + re.escape(domain) + r")", html, re.I):
                v = valid_sub(m, domain)
                if v: out.add(v)
            return out
        except Exception: raise e1

def src_certspotter(domain):
    out = set(); txt = fetch(f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names", 15, 1)
    for item in json.loads(txt) or []:
        for n in item.get("dns_names", []) or []:
            v = valid_sub(n, domain)
            if v: out.add(v)
    return out

def src_hackertarget(domain):
    out = set(); txt = fetch(f"https://api.hackertarget.com/hostsearch/?q={domain}", 15, 1)
    for line in txt.splitlines():
        if "," in line and "error" not in line.lower():
            v = valid_sub(line.split(",", 1)[0], domain)
            if v: out.add(v)
    return out

def src_rapiddns(domain):
    out = set(); html = fetch(f"https://rapiddns.io/subdomain/{domain}?full=1", 15, 1)
    for m in re.findall(r"([a-zA-Z0-9._-]+\." + re.escape(domain) + r")", html, re.I):
        v = valid_sub(m, domain)
        if v: out.add(v)
    return out

def src_otx(domain):
    out = set(); txt = fetch(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", 15, 1)
    for item in json.loads(txt).get("passive_dns", []) or []:
        v = valid_sub(item.get("hostname",""), domain)
        if v: out.add(v)
    return out

def src_subdomain_center(domain):
    out = set(); txt = fetch(f"https://api.subdomain.center/?domain={domain}", 20, 1)
    data = json.loads(txt)
    if isinstance(data, list):
        for n in data:
            v = valid_sub(str(n), domain)
            if v: out.add(v)
    return out

def src_urlscan(domain):
    out = set(); txt = fetch(f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(domain)}&size=1000", 20, 1)
    for item in json.loads(txt).get("results", []) or []:
        v = valid_sub((item.get("page") or {}).get("domain",""), domain)
        if v: out.add(v)
    return out

def src_wayback(domain):
    out = set(); txt = fetch(f"https://web.archive.org/cdx/search/cdx?url=*.{urllib.parse.quote(domain)}/*&output=json&fl=original&collapse=urlkey&limit=2000", 25, 1)
    data = json.loads(txt)
    if isinstance(data, list):
        for row in data[1:]:
            if row:
                v = host_from_url(row[0], domain)
                if v: out.add(v)
    return out

def src_commoncrawl(domain):
    out = set(); col = json.loads(fetch("https://index.commoncrawl.org/collinfo.json", 12, 1))
    if not col: return out
    idx_id = col[0].get("id")
    txt = fetch(f"https://index.commoncrawl.org/{idx_id}-index?url=*.{urllib.parse.quote(domain)}&output=json&fl=url&limit=1000", 25, 1)
    for line in txt.splitlines():
        if line.startswith("{"):
            try:
                v = host_from_url(json.loads(line).get("url",""), domain)
                if v: out.add(v)
            except Exception: pass
    return out

_SRC_DIR = os.path.dirname(os.path.abspath(globals().get("__file__") or os.path.join(os.getcwd(), "benscan.py")))
SOURCES_FILE = os.path.join(_SRC_DIR, "sources.json")
SOURCES_STATE_FILE = os.path.join(_SRC_DIR, "sources_state.json")
SOURCE_SKIP_AFTER_FAILS = 3
SOURCE_SKIP_SECONDS = 24 * 3600
DEFAULT_SOURCES_CFG = [
    {"id": "crtsh", "name": "crt.sh", "enabled": True},
    {"id": "certspotter", "name": "CertSpotter", "enabled": True},
    {"id": "hackertarget", "name": "HackerTarget", "enabled": True},
    {"id": "rapiddns", "name": "RapidDNS", "enabled": True},
    {"id": "otx", "name": "OTX", "enabled": True},
    {"id": "subdomain_center", "name": "Subdomain.center", "enabled": True},
    {"id": "urlscan", "name": "urlscan.io", "enabled": True},
    {"id": "wayback", "name": "Wayback CDX", "enabled": True},
    {"id": "commoncrawl", "name": "CommonCrawl", "enabled": True},
]

def src_custom(url_template, domain):
    url = url_template.replace("{domain}", urllib.parse.quote(domain))
    text = fetch(url, timeout=15, retries=1)
    found = set(m.group(0).lower() for m in re.finditer(r"[A-Za-z0-9_.*-]+\." + re.escape(domain), text))
    return {h for h in (valid_sub(x, domain) for x in found) if h}

def load_sources_config():
    try:
        with open(SOURCES_FILE, encoding="utf-8") as f:
            return json.load(f)["sources"]
    except FileNotFoundError:
        try:
            atomic_write_file(SOURCES_FILE, lambda f: f.write(json.dumps({"sources": DEFAULT_SOURCES_CFG}, ensure_ascii=False, indent=2)))
            print(f"[*] تم إنشاء ملف المصادر: {SOURCES_FILE}")
        except Exception: pass
        return DEFAULT_SOURCES_CFG
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"[!] sources.json غير صالح ({str(e)[:60]}): نستعمل الإعداد الافتراضي")
        return DEFAULT_SOURCES_CFG

def load_sources_state():
    try:
        with open(SOURCES_STATE_FILE, encoding="utf-8") as f: return json.load(f)
    except (OSError, ValueError): return {}

def save_sources_state(state):
    try:
        atomic_write_file(SOURCES_STATE_FILE, lambda f: f.write(json.dumps(state, ensure_ascii=False, indent=2)))
    except Exception: pass

LAST_SOURCE_STATS = []

def run_passive(domain, workers=6):
    global LAST_SOURCE_STATS
    builtin = {"crtsh": src_crtsh, "certspotter": src_certspotter, "hackertarget": src_hackertarget,
               "rapiddns": src_rapiddns, "otx": src_otx, "subdomain_center": src_subdomain_center,
               "urlscan": src_urlscan, "wayback": src_wayback, "commoncrawl": src_commoncrawl}
    cfg, state, now = load_sources_config(), load_sources_state(), time.time()
    jobs, stats = [], []
    for item in cfg:
        name = item.get("name", "?")
        if not item.get("enabled", True):
            stats.append({"source":name,"status":"disabled","count":0,"error":""}); continue
        st = state.setdefault(name, {"fails":0,"skip_until":0})
        if st.get("skip_until",0)>now:
            stats.append({"source":name,"status":"skipped","count":0,"error":"cooldown"}); continue
        if item.get("id")=="custom" and item.get("url"): fn=lambda d,u=item["url"]:src_custom(u,d)
        elif item.get("id") in builtin: fn=builtin[item["id"]]
        else:
            stats.append({"source":name,"status":"error","count":0,"error":"unknown source"}); continue
        jobs.append((name,fn,st))
    subs=set()
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs={ex.submit(fn,domain):(name,st) for name,fn,st in jobs}
        for fut in as_completed(futs):
            name,st=futs[fut]
            try:
                got=fut.result() or set(); subs |= got
                st["fails"]=0; st["skip_until"]=0
                stats.append({"source":name,"status":"ok","count":len(got),"error":""})
            except Exception as exc:
                st["fails"]=st.get("fails",0)+1
                if st["fails"]>=SOURCE_SKIP_AFTER_FAILS: st["skip_until"]=time.time()+SOURCE_SKIP_SECONDS
                stats.append({"source":name,"status":"error","count":0,"error":str(exc)[:120]})
    save_sources_state(state)
    LAST_SOURCE_STATS=sorted(stats,key=lambda x:x["source"].lower())
    return subs

# ===================== DNS =====================
RESOLVE_CACHE_TTL = 300.0
_resolve_cache = {}
_resolve_cache_lock = threading.Lock()

def resolve(host):
    if is_ip(host): return (host.strip(),)
    now = time.monotonic()
    with _resolve_cache_lock:
        hit = _resolve_cache.get(host)
        if hit is not None and (now - hit[1]) < RESOLVE_CACHE_TTL: return hit[0]
    v4, v6 = set(), set()
    def _bounded_lookup(family):
        pool = ThreadPoolExecutor(max_workers=1)
        fut = pool.submit(socket.getaddrinfo, host, None, family)
        try: return fut.result(timeout=3.0)
        except Exception: fut.cancel(); return []
        finally: pool.shutdown(wait=False, cancel_futures=True)
    try:
        for i in _bounded_lookup(socket.AF_INET): v4.add(i[4][0])
    except OSError: pass
    try:
        for i in _bounded_lookup(socket.AF_INET6): v6.add(i[4][0])
    except OSError: pass
    result = tuple(sorted(v4) + sorted(v6))
    with _resolve_cache_lock:
        _resolve_cache[host] = (result, now)
    return result

def doh_query(host, qtype):
    for base in ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"):
        try:
            url = f"{base}?name={urllib.parse.quote(host)}&type={qtype}"
            req = urllib.request.Request(url, headers={"Accept":"application/dns-json","User-Agent":USER_AGENT})
            with urllib.request.urlopen(req, timeout=5, context=ssl.create_default_context()) as r:
                data = json.loads(r.read().decode())
            ans = []
            for a in data.get("Answer", []) or []:
                if a.get("data"): ans.append(str(a["data"]).rstrip("."))
            return ans
        except Exception: continue
    return []

_DNS_DIAG_CACHE = {}
def dns_diag(host):
    if is_ip(host): return {"A":[host.strip()],"AAAA":[],"CNAME":"","TXT":[]}
    now = time.monotonic()
    hit = _DNS_DIAG_CACHE.get(host)
    if hit is not None and (now - hit[0]) < RESOLVE_CACHE_TTL: return hit[1]
    ips = resolve(host)
    a = [x for x in ips if ":" not in x]; aaaa = [x for x in ips if ":" in x]
    cnames = doh_query(host, "CNAME"); txts = doh_query(host, "TXT")
    res = {"A": a, "AAAA": aaaa, "CNAME": cnames[0] if cnames else "", "TXT": txts[:3]}
    _DNS_DIAG_CACHE[host] = (now, res)
    return res

def wildcard_check(domain):
    """يكتشف إن كان الدومين يرجع IP لأي اسم عشوائي (wildcard DNS)."""
    if is_ip(domain): return {"has_wc": False, "rotating": False, "ips": set()}
    found = []
    for _ in range(2):
        ips = resolve(f"rnd{random.randint(100000,999999)}.{domain}")
        if ips: found.append(set(ips))
    if len(found) == 2:
        return {"has_wc": True, "rotating": found[0] != found[1], "ips": found[0] | found[1]}
    if len(found) == 1:
        return {"has_wc": True, "rotating": True, "ips": found[0]}
    return {"has_wc": False, "rotating": False, "ips": set()}

# ===================== TLS / شهادات =====================
def _decode_cert_der_cryptography(der_bytes):
    cert = _x509.load_der_x509_certificate(der_bytes, _crypto_backend())
    def _rdn_to_ssl_tuple(name):
        oid_map = {
            _x509.NameOID.COMMON_NAME: "commonName",
            _x509.NameOID.ORGANIZATION_NAME: "organizationName",
            _x509.NameOID.ORGANIZATIONAL_UNIT_NAME: "organizationalUnitName",
            _x509.NameOID.COUNTRY_NAME: "countryName",
        }
        out = []
        for attr in name:
            key = oid_map.get(attr.oid)
            if key: out.append(((key, attr.value),))
        return tuple(out)
    san_list = []
    try:
        ext = cert.extensions.get_extension_for_class(_x509.SubjectAlternativeName)
        for dns_name in ext.value.get_values_for_type(_x509.DNSName): san_list.append(("DNS", dns_name))
        for ip in ext.value.get_values_for_type(_x509.IPAddress): san_list.append(("IP Address", str(ip)))
    except _x509.ExtensionNotFound: pass
    not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after
    not_after_str = not_after.strftime("%b %d %H:%M:%S %Y GMT")
    return {"subject": _rdn_to_ssl_tuple(cert.subject), "issuer": _rdn_to_ssl_tuple(cert.issuer),
            "subjectAltName": tuple(san_list), "notAfter": not_after_str}

def decode_cert_der(der_bytes):
    if not der_bytes: return None
    if _HAVE_CRYPTOGRAPHY:
        try: return _decode_cert_der_cryptography(der_bytes)
        except Exception: pass
    try:
        pem = ssl.DER_cert_to_PEM_cert(der_bytes)
        fd, path = tempfile.mkstemp(suffix=".pem", text=True)
        try:
            with os.fdopen(fd, "w") as f: f.write(pem)
            return ssl._ssl._test_decode_cert(path)
        finally:
            try: os.unlink(path)
            except Exception: pass
    except Exception: return None

def cert_sans_and_cn(cert):
    sans, cn = [], None
    if not cert: return cn, sans
    for k, v in cert.get("subjectAltName", ()) or ():
        if k == "DNS" and v: sans.append(str(v).lower())
    cn = (dict(x[0] for x in cert.get("subject", ()) or {}).get("commonName"))
    if cn: cn = str(cn).lower()
    return cn, sans

def cert_issuer(cert):
    if not cert: return ""
    try:
        iss = dict(x[0] for x in cert.get("issuer", ()) or {})
        return iss.get("commonName") or iss.get("organizationName") or ""
    except Exception: return ""

def host_matches_name(host, pattern):
    host, pattern = host.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suf = pattern[2:]
        return host.endswith("." + suf) and host.count(".") == suf.count(".") + 1
    return host == pattern

def cert_matches_host(cert, host):
    if is_ip(host):
        if not cert: return False
        for k, v in cert.get("subjectAltName", ()) or ():
            if k == "IP Address" and str(v) == host: return True
        return False
    cn, sans = cert_sans_and_cn(cert)
    names = sans if sans else ([cn] if cn else [])
    return any(host_matches_name(host, n) for n in names if n)

def cert_expiry_status(cert):
    if not cert or "notAfter" not in cert: return None, ""
    try:
        ts = ssl.cert_time_to_seconds(cert["notAfter"])
        return (ts > time.time()), cert["notAfter"][:16]
    except Exception: return None, ""

def ip_is_local_or_cgnat(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved
    except Exception: return False

def looks_like_portal(res, target_domain=None):
    loc = str(res.get("location","")); title = str(res.get("title",""))
    server = str(res.get("server","")); body = str(res.get("body_snippet",""))[:1000]
    txt = " ".join([loc, title, server, body]).lower()
    if any(k in txt for k in GENERIC_PORTAL_KEYWORDS): return True
    d = (target_domain or "").lower()
    if "choof" in txt and "ooredoo" not in d: return True
    return False

def authenticity_check(res, tls_info, ip, domain=None):
    if ip_is_local_or_cgnat(ip): return "ISP_PROXY"
    if looks_like_portal(res, domain): return "ISP_PORTAL"
    if res.get("scheme") == "https":
        if tls_info.get("verified") is True: pass
        elif tls_info.get("cert_match") is False: return "ISP_MITM"
    if res.get("class") in ("PROXY_OK","WEB+PROXY","SOCKS5_OK","SERVICE","TLS_SERVICE"): return "GENUINE_SERVICE"
    if res.get("final_status") == 200 and res.get("redirect_chain"): return "GENUINE_REDIRECT_OK"
    if res.get("status_code") in (301,302,303,307,308): return "GENUINE_REDIRECT"
    if res.get("status_code") == 200: return "GENUINE"
    return res.get("class", "UNKNOWN")

def parse_http_response(data):
    res = {"ok_http":False,"status_code":None,"status_line":"","headers":{},"title":"","body_hash":"","body_len":0,"location":"","server":"","upgrade":"","body_text":"","body_snippet":"","hsts":False,"sec_headers":""}
    if not data: return res
    head_b, sep, body_b = data.partition(b"\r\n\r\n")
    lines = head_b.decode("latin-1", errors="ignore").split("\r\n")
    first = lines[0] if lines else ""
    res["status_line"] = first
    m = re.match(r"^HTTP/\d\.\d\s+(\d{3})", first)
    if not m: return res
    res["ok_http"] = True; res["status_code"] = int(m.group(1))
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1); res["headers"][k.strip().lower()] = v.strip()
    res["server"] = res["headers"].get("server", "")
    res["location"] = res["headers"].get("location", "")
    res["upgrade"] = res["headers"].get("upgrade", "")
    res["hsts"] = "strict-transport-security" in res["headers"]
    sec = []
    if res["hsts"]: sec.append("HSTS")
    if "content-security-policy" in res["headers"]: sec.append("CSP")
    if "x-frame-options" in res["headers"]: sec.append("XFO")
    if "x-content-type-options" in res["headers"]: sec.append("XCTO")
    res["sec_headers"] = ",".join(sec)
    body_for_hash = body_b[:8192]
    res["body_len"] = len(body_b)
    res["body_hash"] = hashlib.sha256(body_for_hash).hexdigest()[:16] if body_for_hash else "empty"
    text_b = body_b
    if "gzip" in res["headers"].get("content-encoding","").lower():
        try: text_b = gzip.decompress(body_b)
        except Exception: pass
    text = text_b[:32768].decode("utf-8", errors="ignore")
    res["body_text"] = text[:16384]
    tm = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if tm: res["title"] = re.sub(r"\s+", " ", tm.group(1)).strip()[:80]
    res["body_snippet"] = re.sub(r"\s+", " ", text[:600])
    return res

def recv_headers(sock, timeout, limit=8192):
    sock.settimeout(timeout); buf = b""
    while len(buf) < limit:
        try:
            chunk = sock.recv(4096)
            if not chunk: break
            buf += chunk
            if b"\r\n\r\n" in buf: break
        except socket.timeout: break
    return buf

def make_fp(parsed):
    if not parsed or not parsed.get("ok_http"): return None
    return {"status":parsed["status_code"],"title":parsed["title"],"body_hash":parsed["body_hash"],"body_len":parsed["body_len"],"location":parsed["location"],"server":parsed["server"]}

def is_external_location(location, domain):
    if not location or not domain or is_ip(domain): return False
    try: h = urllib.parse.urlparse(location).hostname
    except Exception: return False
    if not h: return False
    h = h.lower().rstrip("."); d = domain.lower().rstrip(".")
    return not (h == d or h.endswith("." + d))

def is_catchall(fp, ca_fp):
    if not fp or not ca_fp: return False
    if fp["status"] != ca_fp["status"]: return False
    if fp["title"] != ca_fp["title"]: return False
    if fp["location"] != ca_fp["location"]: return False
    if fp["body_hash"] == ca_fp["body_hash"] and fp["body_hash"] != "empty": return True
    if fp["body_len"] == ca_fp["body_len"] and fp["body_len"] > 0: return True
    return False

def classify_status(code):
    if code is None: return "NO_HTTP"
    if 200 <= code < 300: return "WORKING"
    if 300 <= code < 400: return "REDIRECT"
    if code in (401,403): return "RESTRICTED"
    if code in (404,410): return "NOT_FOUND"
    if code == 405: return "METHOD_NOT_ALLOWED"
    if code == 429: return "RATE_LIMITED"
    if 500 <= code < 600: return "SERVER_ERROR"
    return f"HTTP_{code}"

def build_request(host, path="/", method="GET", ws=False):
    if ws:
        return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
                f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").encode()
    if method == "HEAD":
        return f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode()
    if method == "OPTIONS":
        return f"OPTIONS {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode()
    if method == "POST":
        return (f"POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
                f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n"
                f"Accept: */*\r\nConnection: close\r\n\r\n").encode()
    return (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
            f"Content-Length: 0\r\nAccept: */*\r\nConnection: close\r\n\r\n").encode()

def tls_wrap_sock(sock, host, timeout, strict_tls=False):
    info = {"tls_ok":False,"verified":False,"tls_version":None,"cipher":None,"alpn":None,"cert":None,"cert_match":False,"cert_expired":None,"cert_exp":"","cert_issuer":"","cert_sans":[],"cert_error":None}
    t1 = time.monotonic()
    try:
        if strict_tls:
            ctx = ssl.create_default_context(); ctx.check_hostname = True; ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx = ssl._create_unverified_context()
        try: ctx.set_alpn_protocols(["http/1.1"])
        except Exception: pass
        ss = ctx.wrap_socket(sock, server_hostname=host)
        tls_ms = round((time.monotonic() - t1) * 1000, 1)
        der = ss.getpeercert(binary_form=True); cert = decode_cert_der(der)
        cert_dict = ss.getpeercert() if strict_tls else cert
        cn, sans = cert_sans_and_cn(cert_dict)
        exp_ok, exp_str = cert_expiry_status(cert_dict)
        info.update({"tls_ok":True,"verified":bool(strict_tls),"tls_version":ss.version(),
                     "cipher":ss.cipher()[0] if ss.cipher() else None,"alpn":ss.selected_alpn_protocol(),
                     "cert":cert_dict,"cert_match":cert_matches_host(cert_dict, host) if cert_dict else False,
                     "cert_expired":exp_ok,"cert_exp":exp_str,"cert_issuer":cert_issuer(cert_dict),
                     "cert_sans":sans[:8],"cert_error":None})
        return ss, info, tls_ms, None
    except Exception as ce:
        info["cert_error"] = str(ce)[:140]
        return None, info, round((time.monotonic() - t1) * 1000, 1), str(ce)

def http_exchange_on_sock(sock, host, timeout, method="GET", path="/", ws=False):
    sock.settimeout(timeout)
    req = build_request(host, path=path, method=method, ws=ws)
    t2 = time.monotonic(); sock.sendall(req); buf = b""
    while len(buf) < 32768:
        try:
            chunk = sock.recv(8192)
            if not chunk: break
            buf += chunk
            if b"\r\n\r\n" in buf and len(buf) > 8192: break
        except socket.timeout: break
    return buf, round((time.monotonic() - t2) * 1000, 1)

def connect_and_http(ip, port, host, timeout, method="GET", path="/", use_tls=False, ws=False, strict_tls=False, pre_sock=None, pre_tcp_ms=None, backoff_429=True):
    info = {"tls_ok":False,"verified":False,"tls_version":None,"cipher":None,"alpn":None,"cert":None,"cert_match":False,"cert_expired":None,"cert_exp":"","cert_issuer":"","cert_sans":[],"cert_error":None}
    timings = {"tcp_ms": pre_tcp_ms, "tls_ms": None, "http_ms": None, "bytes": 0}
    s = pre_sock
    last_parsed = None
    max_attempts = 2 if backoff_429 else 1
    for attempt in range(max_attempts):
        try:
            if s is None:
                t0 = time.monotonic()
                s = socket.create_connection((ip, port), timeout=timeout)
                timings["tcp_ms"] = round((time.monotonic() - t0) * 1000, 1)
            if use_tls:
                s, info2, tms, err = tls_wrap_sock(s, host, timeout, strict_tls=strict_tls)
                info = info2; timings["tls_ms"] = tms
                if err or s is None: return info, {"ok_http":False}, timings, err
            buf, hms = http_exchange_on_sock(s, host, timeout, method=method, path=path, ws=ws)
            timings["http_ms"] = hms; timings["bytes"] = len(buf)
            parsed = parse_http_response(buf)
            last_parsed = parsed
            if backoff_429 and parsed.get("ok_http") and parsed.get("status_code") == 429 and attempt < max_attempts - 1:
                try: s.close()
                except Exception: pass
                s = None
                time.sleep(min(1.0 + attempt * 2.0, 5.0))
                continue
            return info, parsed, timings, None
        except Exception as e:
            if attempt < max_attempts - 1:
                try: s.close()
                except Exception: pass
                s = None
                time.sleep(0.5)
                continue
            return info, last_parsed or {"ok_http":False}, timings, str(e)
        finally:
            if s:
                try: s.close()
                except Exception: pass
                s = None
    return info, last_parsed or {"ok_http":False}, timings, None

def test_connect_method(host, ip, port, timeout, target_host=None):
    target = f"{target_host or host}:443"; timings = {"connect_ms": None, "bytes": 0}; s = None
    try:
        t0 = time.monotonic(); s = socket.create_connection((ip, port), timeout=timeout)
        req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {USER_AGENT}\r\nProxy-Connection: keep-alive\r\n\r\n".encode()
        s.sendall(req); buf = recv_headers(s, timeout, limit=4096)
        timings["connect_ms"] = round((time.monotonic() - t0) * 1000, 1); timings["bytes"] = len(buf)
        return parse_http_response(buf), timings, None
    except Exception as e:
        return {"ok_http":False}, timings, str(e)
    finally:
        if s:
            try: s.close()
            except Exception: pass

def test_socks5(ip, port, timeout, existing_sock=None):
    timings = {"socks_ms": None, "bytes": 0}; s = existing_sock; own = False
    try:
        t0 = time.monotonic()
        if s is None: s = socket.create_connection((ip, port), timeout=timeout); own = True
        s.settimeout(timeout); s.sendall(b"\x05\x01\x00"); r = s.recv(2)
        timings["socks_ms"] = round((time.monotonic() - t0) * 1000, 1); timings["bytes"] = len(r)
        if len(r) == 2 and r[0] == 5:
            if r[1] == 0:
                host_b = b"example.com"
                pkt = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack(">H", 80)
                s.sendall(pkt); r2 = s.recv(10); timings["bytes"] += len(r2)
                if len(r2) >= 2 and r2[1] == 0: return True, timings, "SOCKS5_CONNECT_OK", s
                elif len(r2) >= 2: return False, timings, f"SOCKS5_REP_{r2[1]}", s
                return False, timings, "SOCKS5_NO_CONNECT_RESP", s
            if r[1] == 2: return False, timings, "SOCKS5_AUTH_REQUIRED", s
            return False, timings, f"SOCKS5_METHOD_{r[1]}", s
        return False, timings, "NOT_SOCKS5", s
    except Exception as e:
        return False, timings, str(e), s
    finally:
        if own and s:
            try: s.close()
            except Exception: pass

def udp_quic_probe(ip, port=443, timeout=2.0):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET; s = None
    try:
        t0 = time.monotonic(); s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(timeout)
        dcid = os.urandom(8); scid = os.urandom(8)
        pkt = b"\xc0\x00\x00\x00\x00\x0a\x0a\x0a\x0a" + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
        pkt += b"\x00" * (1200 - len(pkt)); s.sendto(pkt, (ip, port))
        try:
            data, _ = s.recvfrom(2048)
            return True, round((time.monotonic() - t0) * 1000, 1), len(data), "UDP_QUIC_RESP"
        except socket.timeout: return False, round((time.monotonic() - t0) * 1000, 1), 0, "UDP_TIMEOUT"
        except ConnectionRefusedError: return False, round((time.monotonic() - t0) * 1000, 1), 0, "UDP_REFUSED"
    except OSError as e:
        if getattr(e, "errno", None) == 101: return False, None, 0, "UDP_UNAVAILABLE_SANDBOX"
        return False, None, 0, f"UDP_ERR:{str(e)[:40]}"
    except Exception as e:
        return False, None, 0, f"UDP_ERR:{str(e)[:40]}"
    finally:
        if s:
            try: s.close()
            except Exception: pass

def grab_banner(sock, port, timeout=1.5):
    sock.settimeout(timeout)
    try:
        if port == 6379: sock.sendall(b"PING\r\n")
        elif port == 11211: sock.sendall(b"version\r\n")
        data = sock.recv(2048)
        if not data: return "TCP_OPEN", ""
        text = data.decode("latin-1", errors="ignore")
        clean = re.sub(r"[^\x20-\x7e\r\n]", ".", text).strip().splitlines()
        first = clean[0][:80] if clean else "BINARY"
        if text.startswith("SSH-"): return "SSH", first
        if port == 6379 and "+PONG" in text: return "REDIS", first
        if port == 11211 and "VERSION" in text: return "MEMCACHED", first
        if port in (21,25,587) and first.startswith("220"): return "FTP/SMTP", first
        if port in (110,) and first.startswith("+OK"): return "POP3", first
        if port in (143,) and "* OK" in first: return "IMAP", first
        if "mysql" in text.lower() or "mariadb" in text.lower(): return "MYSQL", "MySQL handshake"
        return "TCP_OPEN", first
    except socket.timeout: return "TCP_OPEN", "no-banner"
    except Exception: return "TCP_OPEN", ""

def get_catchall_fp(ip, port, scheme, domain, timeout):
    if is_ip(domain): return None
    key = (ip, port, scheme, domain)
    with CATCHALL_LOCK:
        if key in CATCHALL_CACHE: return CATCHALL_CACHE[key]
    rnd_host = f"rnd{random.randint(100000,999999)}.{domain}"
    _, parsed, _, _ = connect_and_http(ip, port, rnd_host, timeout, method="GET", use_tls=(scheme=="https"), backoff_429=False)
    fp = make_fp(parsed)
    with CATCHALL_LOCK: CATCHALL_CACHE[key] = fp
    return fp

def follow_redirects(initial_parsed, host, ip, port, timeout, domain, use_tls, method, ws, max_hops=5):
    chain = []; parsed = initial_parsed; cur_host, cur_ip, cur_port, cur_tls = host, ip, port, use_tls
    external = portal = False; tls_info = None; hops = 0
    while hops < max_hops:
        code = parsed.get("status_code"); loc = parsed.get("location", "")
        if code in (301,302,303,307,308) and loc:
            try: nxt = urllib.parse.urljoin(f"{'https' if cur_tls else 'http'}://{cur_host}/", loc)
            except Exception: break
            chain.append(f"{code} -> {loc}")
            u = urllib.parse.urlparse(nxt); nh = (u.hostname or "").lower()
            if not nh: break
            scope = (domain or host or "").lower().rstrip(".")
            if scope:
                if is_ip(scope):
                    if nh != scope: external = True
                elif not (nh == scope or nh.endswith("." + scope)):
                    external = True
            if any(k in nxt.lower() for k in GENERIC_PORTAL_KEYWORDS): portal = True
            if portal or external: break
            nport = u.port or (443 if u.scheme == "https" else 80); ntls = (u.scheme == "https")
            npath = (u.path or "/") + (("?" + u.query) if u.query else "")
            ips2 = _resolve_or_pre(nh)
            if not ips2: break
            nip = ips2[0]
            tls_info, parsed2, _, _ = connect_and_http(nip, nport, nh, timeout, method="GET", path=npath, use_tls=ntls, ws=ws)
            if not parsed2.get("ok_http"): break
            parsed = parsed2; cur_host, cur_ip, cur_port, cur_tls = nh, nip, nport, ntls; hops += 1
        else: break
    return parsed, cur_host, cur_ip, cur_port, cur_tls, tls_info, chain, external, portal

def extract_subresources(base_url, html, limit=5):
    urls = []
    if not html: return urls
    pat = re.compile(r"""<(?:script|link|img)[^>]+(?:src|href|data-src)\s*=\s*["']([^"']+)["']""", re.I)
    seen = set()
    for m in pat.findall(html):
        raw = m.strip()
        if not raw or raw.startswith("data:") or raw.startswith("javascript:"): continue
        try:
            full = urllib.parse.urljoin(base_url, raw); u = urllib.parse.urlparse(full)
            if u.scheme not in ("http","https") or not u.hostname: continue
            if full in seen: continue
            seen.add(full); urls.append(full)
            if len(urls) >= limit: break
        except Exception: continue
    return urls

def probe_subresources(urls, timeout=6.0, domain=None, allow_external=False):
    out = []
    for u in urls:
        try:
            pu = urllib.parse.urlparse(u); h = (pu.hostname or "").lower().rstrip(".")
            scope = (domain or "").lower().rstrip(".")
            if scope and not allow_external:
                in_scope = (h == scope) if is_ip(scope) else (h == scope or h.endswith("." + scope))
                if not in_scope:
                    out.append({"url":u,"ok":False,"error":"OUT_OF_SCOPE_SKIP"}); continue
            p = pu.port or (443 if pu.scheme == "https" else 80); ntls = (pu.scheme == "https")
            path = (pu.path or "/") + (("?" + pu.query) if pu.query else "")
            ips = _resolve_or_pre(h)
            if not ips: out.append({"url":u,"ok":False,"error":"DNS_FAIL"}); continue
            ip = ips[0]
            if is_private_ip(ip) and (not domain or not is_ip(domain)):
                out.append({"url":u,"ok":False,"error":"PRIVATE_SKIP"}); continue
            tls_info, parsed, timings, err = connect_and_http(ip, p, h, timeout, method="GET", path=path, use_tls=ntls)
            if parsed.get("ok_http"):
                out.append({"url":u,"host":h,"ip":ip,"port":p,"status":parsed.get("status_code"),
                            "ms":(timings.get("tcp_ms") or 0)+(timings.get("tls_ms") or 0)+(timings.get("http_ms") or 0),
                            "bytes":timings.get("bytes",0),
                            "cdn":detect_cdn(parsed.get("server",""), ip, parsed.get("headers")),"ok":True})
            else: out.append({"url":u,"ok":False,"error":err or "NO_HTTP"})
        except Exception as e:
            out.append({"url":u,"ok":False,"error":str(e)[:60]})
    return out

def tcp_state_probe(ip, port, timeout, retries=1):
    timeout = max(0.05, float(timeout))
    retries = max(0, int(retries))
    attempt = 0; t_cur = timeout; last_err = None
    while attempt <= retries:
        attempt += 1
        t0 = time.monotonic()
        try:
            with socket.create_connection((ip, port), timeout=t_cur):
                ms = round((time.monotonic() - t0) * 1000, 1)
                return ("open", ms, None)
        except ConnectionRefusedError:
            ms = round((time.monotonic() - t0) * 1000, 1)
            return ("closed", ms, None)
        except (socket.timeout, TimeoutError):
            last_err = "timeout"
            t_cur = min(t_cur * 1.25, timeout * 1.6)
        except OSError as e:
            en = getattr(e, "errno", None)
            if en in FILTERED_ERRNOS:
                last_err = str(e)
                t_cur = min(t_cur * 1.25, timeout * 1.6)
            else:
                return ("error", None, f"{type(e).__name__}: {e}")
        except Exception as e:
            return ("error", None, f"{type(e).__name__}: {e}")
    return ("filtered", None, last_err)

def phase1_tcp_sweep(targets_ips, ports, timeout, workers, retries, delay=0.0, collect_all=False, state_path=None, state_obj=None, features=None, on_progress=None):
    ports = list(ports)
    total = len(targets_ips) * len(ports)
    jobs = ((h, ip, p) for (h, ip) in targets_ips for p in ports)
    results_open = {}
    all_results = [] if collect_all else None
    counters = {"open": 0, "closed": 0, "filtered": 0, "error": 0}
    if total == 0: return results_open, counters, all_results
    done = 0; t_start = time.monotonic(); last_prog = 0.0; last_save = 0.0; last_done_shown = -1
    responded = set()
    def tick(force=False):
        nonlocal last_prog, last_done_shown
        now = time.monotonic()
        if done == last_done_shown: return
        if not force and (now - last_prog) < 0.7 and done < total: return
        pct = done * 100.0 / total if total else 100
        elapsed = max(now - t_start, 0.001); rate = done / elapsed
        eta = (total - done) / rate if rate > 0 else 0
        # Compact single-line output suitable for narrow mobile screens
        print(f"{C_CYAN}[P1 {pct:5.1f}%] {done}/{total} | {rate:.1f}/s | ETA {int(eta)}s | OPEN:{counters['open']} CLS:{counters['closed']} FLT:{counters['filtered']}{C_RESET}", flush=True)
        last_prog = now
        last_done_shown = done
        if on_progress:
            try: on_progress(done, total)
            except Exception: pass
    def maybe_save(force=False):
        nonlocal last_save
        if not state_path or not state_obj: return
        now = time.monotonic()
        if not force and (now - last_save) < 5.0: return
        state_obj["phase"] = "1"
        state_obj["done"] = done
        state_obj["total"] = total
        state_obj["counters"] = dict(counters)
        state_obj["open_map"] = {f"{h}|{p}": {"tcp_ms": m["tcp_ms"], "ip": m["ip"]} for (h, p), m in results_open.items()}
        save_state(state_path, state_obj)
        last_save = now
    def work(job):
        host, ip, p = job
        if delay > 0: time.sleep(delay)
        state, ms, err = tcp_state_probe(ip, p, timeout, retries=retries)
        return host, ip, p, state, ms, err
    batch_size = max(workers, min(workers * 4, 2048))
    interrupted = False
    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            from itertools import islice
            job_iter = iter(jobs)
            while True:
                batch = list(islice(job_iter, batch_size))
                if not batch: break
                futs = [ex.submit(work, j) for j in batch]
                for fut in as_completed(futs):
                    try:
                        host, ip, p, state, ms, err = fut.result()
                    except Exception:
                        counters["error"] += 1; done += 1; tick(); continue
                    counters[state] = counters.get(state, 0) + 1
                    if state in ("open", "closed"): responded.add(ip)
                    if state == "open":
                        results_open[(host, p)] = {"tcp_ms": ms, "ip": ip, "err": err}
                    if collect_all and state != "closed":
                        all_results.append({"host": host, "ip": ip, "port": p, "state": state, "tcp_ms": ms, "err": err})
                    done += 1
                    tick(); maybe_save()
    except KeyboardInterrupt:
        interrupted = True
        print(f'\n[!] Phase 1 توقف بعد {done}/{total} مهمة.', flush=True)
    if interrupted:
        counters["interrupted"] = True
    tick(force=True); maybe_save(force=True)
    print()
    counters["responded_ips"] = sorted(responded)
    return results_open, counters, all_results

def detect_port_catchall(targets_ips, timeout, workers):
    if not targets_ips: return set()
    ip_to_hosts = {}
    for host, ip in targets_ips:
        ip_to_hosts.setdefault(ip, []).append(host)
    jobs = []
    for ip in ip_to_hosts:
        for p in random.sample(range(20000, 60000), 2):
            jobs.append((ip, p))
    def chk(job):
        ip, port = job
        st, _, _ = tcp_state_probe(ip, port, timeout, retries=0)
        return ip, st
    open_hits = {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 64))) as ex:
        for ip, st in ex.map(chk, jobs):
            if st == "open": open_hits[ip] = open_hits.get(ip, 0) + 1
    suspect_ips = {ip for ip, n in open_hits.items() if n >= 2}
    return {h for ip in suspect_ips for h in ip_to_hosts.get(ip, [])}

def _probe_http_head(ip, port, timeout):
    t = max(0.5, min(timeout, 3.0))
    try:
        s = socket.create_connection((ip, port), timeout=t)
    except OSError:
        return ""
    try:
        s.settimeout(t)
        s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n".encode("ascii", "replace"))
        data = s.recv(256)
    except OSError:
        return ""
    finally:
        s.close()
    if data.startswith(b"HTTP/"):
        return data.split(b"\r\n", 1)[0].decode("latin-1", "replace").strip()
    return ""

def probe_port_full(host, ips, port, timeout, domain, methods=("GET",), features=None, ip_override=None):
    features = features or {}
    candidate_ips = [ip_override] if ip_override else (list(ips[:2]) if ips else [])
    connected_sock = None; used_ip = None; tcp_ms = None
    for candidate_ip in candidate_ips:
        t0 = time.monotonic()
        try:
            connected_sock = socket.create_connection((candidate_ip, port), timeout=min(timeout, 3.5))
            tcp_ms = round((time.monotonic() - t0) * 1000, 1); used_ip = candidate_ip; break
        except Exception:
            connected_sock = None
    if connected_sock is None: return None
    ip = used_ip

    if port in SOCKS_PORTS:
        ok_s, st, msg_s, sock_back = test_socks5(ip, port, timeout, existing_sock=connected_sock)
        try: connected_sock.close()
        except Exception: pass
        if ok_s:
            return {"host":host,"ip":ip,"port":port,"scheme":"socks5","class":"SOCKS5_OK","catch_all":False,
                    "status_code":200,"status_line":f"SOCKS5 {msg_s}","server":"socks5","location":"","title":"",
                    "upgrade":"","ws_101":False,"method":"SOCKS5","tls_version":None,"tls_verified":False,
                    "cert_match":None,"cert_expired":None,"cert_exp":"","cert_issuer":"","alpn":None,"cert_error":None,
                    "error":None,"tcp_ms":tcp_ms,"connect_ms":None,"tls_ms":None,"http_ms":None,
                    "socks_ms":st.get("socks_ms"),"bytes":st.get("bytes",0),"auth":"GENUINE_PROXY","cdn":"",
                    "redirect_chain":[],"final_status":200,"final_url":"","subresources":[],"sec_headers":"","hsts":False,
                    "redirected_to":"","tech":"","proxy_hint":""}
        if msg_s == "SOCKS5_AUTH_REQUIRED":
            return {"host":host,"ip":ip,"port":port,"scheme":"socks5","class":"PROXY_AUTH","catch_all":False,
                    "status_code":407,"status_line":"SOCKS5 Auth Required","server":"socks5","location":"","title":"",
                    "upgrade":"","ws_101":False,"method":"SOCKS5","tls_version":None,"tls_verified":False,
                    "cert_match":None,"cert_expired":None,"cert_exp":"","cert_issuer":"","alpn":None,"cert_error":None,
                    "error":None,"tcp_ms":tcp_ms,"connect_ms":None,"tls_ms":None,"http_ms":None,
                    "socks_ms":st.get("socks_ms"),"bytes":st.get("bytes",0),"auth":"GENUINE_PROXY_AUTH","cdn":"",
                    "redirect_chain":[],"final_status":407,"final_url":"","subresources":[],"sec_headers":"","hsts":False,
                    "redirected_to":"","tech":"","proxy_hint":""}

    is_tls_port = port in TLS_PORTS
    is_http_like = (port in HTTP_PORTS) or (port in PROXY_CANDIDATE_PORTS) or (port in AUTO_PORTS)
    strict_tls = port in STRICT_TLS_PORTS

    if port in STRICT_TLS_PORTS:
        tls_sock, tls_info, tls_ms, tls_err = tls_wrap_sock(connected_sock, host, timeout, strict_tls=False)
        if tls_sock is not None:
            service, banner = grab_banner(tls_sock, port, timeout=min(timeout, 1.5))
            try: tls_sock.close()
            except Exception: pass
            return {"host":host,"ip":ip,"port":port,"scheme":"tls","class":"TLS_SERVICE",
                    "catch_all":False,"status_code":None,
                    "status_line":f"TLS {tls_info.get('tls_version') or 'OK'}" + (f" | {banner}" if banner else ""),
                    "server":service if service != "TCP_OPEN" else "TLS","location":"","title":"",
                    "upgrade":"","ws_101":False,"method":"TLS_HANDSHAKE",
                    "tls_version":tls_info.get("tls_version"),"tls_verified":tls_info.get("verified",False),
                    "cert_match":tls_info.get("cert_match"),"cert_expired":tls_info.get("cert_expired"),
                    "cert_exp":tls_info.get("cert_exp", ""),"cert_issuer":tls_info.get("cert_issuer", ""),
                    "alpn":tls_info.get("alpn"),"cert_error":tls_info.get("cert_error"),"error":None,
                    "tcp_ms":tcp_ms,"connect_ms":None,"tls_ms":tls_ms,"http_ms":None,
                    "bytes":len(banner.encode("latin-1", errors="ignore")),"auth":"GENUINE_SERVICE","cdn":"",
                    "redirect_chain":[],"final_status":None,"final_url":"","subresources":[],
                    "sec_headers":"","hsts":False,"redirected_to":"","tech":"","proxy_hint":""}
        try: connected_sock.close()
        except Exception: pass
        connected_sock = None
        try:
            connected_sock = socket.create_connection((ip, port), timeout=min(timeout, 3.5))
        except Exception: return None
    if not is_http_like and not is_tls_port:
        cls_srv, banner = grab_banner(connected_sock, port, timeout=1.5)
        try: connected_sock.close()
        except Exception: pass
        if not banner or banner == "no-banner":
            http_line = _probe_http_head(ip, port, timeout)
            if http_line:
                return {"host":host,"ip":ip,"port":port,"scheme":"http","class":"HTTP_SERVICE",
                        "catch_all":False,"status_code":None,"status_line":http_line,
                        "server":"","location":"","title":"","upgrade":"","ws_101":False,"method":"HEAD_FALLBACK",
                        "tls_version":None,"tls_verified":False,"cert_match":None,"cert_expired":None,"cert_exp":"",
                        "cert_issuer":"","alpn":None,"cert_error":None,"error":None,"tcp_ms":tcp_ms,"connect_ms":None,
                        "tls_ms":None,"http_ms":None,"bytes":0,"auth":"GENUINE_SERVICE","cdn":"",
                        "redirect_chain":[],"final_status":None,"final_url":"","subresources":[],"sec_headers":"",
                        "hsts":False,"redirected_to":"","tech":"","proxy_hint":""}
        return {"host":host,"ip":ip,"port":port,"scheme":"tcp","class":"SERVICE" if cls_srv != "TCP_OPEN" else "TCP_OPEN",
                "catch_all":False,"status_code":None,
                "status_line":f"BANNER[{cls_srv}]: {banner}" if banner else f"TCP_OPEN ({cls_srv})",
                "server":cls_srv,"location":"","title":"","upgrade":"","ws_101":False,"method":"BANNER",
                "tls_version":None,"tls_verified":False,"cert_match":None,"cert_expired":None,"cert_exp":"",
                "cert_issuer":"","alpn":None,"cert_error":None,"error":None,"tcp_ms":tcp_ms,"connect_ms":None,
                "tls_ms":None,"http_ms":None,"bytes":len(banner),"auth":"GENUINE_SERVICE","cdn":"",
                "redirect_chain":[],"final_status":None,"final_url":"","subresources":[],"sec_headers":"","hsts":False,
                "redirected_to":"","tech":"","proxy_hint":""}

    use_tls = is_tls_port; scheme = "https" if use_tls else "http"
    primary = methods[0] if methods else "GET"
    tls_info, parsed, timings, err = connect_and_http(ip, port, host, timeout, method=primary,
        use_tls=use_tls, strict_tls=strict_tls, pre_sock=connected_sock, pre_tcp_ms=tcp_ms)
    used_method = primary

    def _bad(p): return p.get("ok_http") and p.get("status_code") in (400,405,501)
    if _bad(parsed):
        rest = methods[1:] if len(methods) > 1 else ("HEAD","OPTIONS")
        for m2 in rest:
            ti2, p2, tm2, er2 = connect_and_http(ip, port, host, timeout, method=m2, use_tls=use_tls, strict_tls=strict_tls)
            if p2.get("ok_http") and p2.get("status_code") not in (400,405,501):
                tls_info, parsed, timings, err = ti2, p2, tm2, er2; used_method = m2; break

    if not tls_info.get("tls_ok") and use_tls and port not in STRICT_TLS_PORTS:
        ti2, p2, tm2, er2 = connect_and_http(ip, port, host, timeout, method=used_method, use_tls=False)
        if p2.get("ok_http"):
            tls_info, parsed, timings, err = ti2, p2, tm2, er2; scheme = "http"; use_tls = False

    if tls_info.get("cert_sans") and domain and not is_ip(domain):
        with SANS_LOCK:
            for san in tls_info["cert_sans"]:
                v = valid_sub(san, domain)
                if v and v != host: SANS_SINK.add(v)

    fp = make_fp(parsed); ca_fp = get_catchall_fp(ip, port, scheme, domain, timeout)
    catchall = is_catchall(fp, ca_fp)
    web_cls = classify_status(parsed["status_code"]) if parsed["ok_http"] else "NO_HTTP"
    if catchall: web_cls = "CATCH_ALL"
    if parsed["ok_http"] and is_external_location(parsed.get("location",""), domain): web_cls = "EXTERNAL_REDIRECT"

    redirect_chain = []; final_status = parsed.get("status_code"); final_url = ""
    external_redir = portal_redir = False
    final_host, final_port, final_tls = host, port, use_tls
    final_tls_info = tls_info

    if features.get("follow") and parsed.get("ok_http") and parsed.get("status_code") in (301,302,303,307,308):
        f_parsed, f_host, f_ip, f_port, f_tls, f_tinfo, chain, ext, por = follow_redirects(
            parsed, host, ip, port, timeout, domain, use_tls, used_method, False)
        redirect_chain = chain; final_status = f_parsed.get("status_code")
        final_scheme = "https" if f_tls else "http"
        default_port = 443 if f_tls else 80
        final_url = f"{final_scheme}://{f_host}{':' + str(f_port) if f_port != default_port else ''}" if f_host else ""
        external_redir = ext; portal_redir = por
        if not ext and not por and f_parsed.get("ok_http"):
            parsed = f_parsed
            final_host, final_port, final_tls = f_host, f_port, f_tls
            if f_tinfo: final_tls_info = f_tinfo
            web_cls = classify_status(final_status) if final_status else "NO_HTTP"

    proxy_cls = None; connect_ms = None; c_parsed = {"body_len":0}
    code_web = parsed.get("status_code")
    web_looks_good = parsed.get("ok_http") and code_web in (200,201,202,204,301,302,303,307,308,401,403,404)
    need_connect = (port in PROXY_CANDIDATE_PORTS) and (not web_looks_good or port in (8080,3128,8888))
    if need_connect:
        c_parsed, c_timings, c_err = test_connect_method(host, ip, port, timeout, target_host=host if not is_ip(host) else "example.com")
        connect_ms = c_timings.get("connect_ms"); c_code = c_parsed.get("status_code")
        if c_code == 200: proxy_cls = "PROXY_OK"
        elif c_code == 407: proxy_cls = "PROXY_AUTH"
        elif c_code in (403,405,501): proxy_cls = "PROXY_DENIED"
        elif c_code and 500 <= c_code < 600: proxy_cls = "PROXY_ERROR"

    # connect_and_http ترجع {"ok_http": False} فقط عند الفشل، فلازم .get
    final_cls = None; status_code = parsed.get("status_code"); status_line = parsed.get("status_line", "")
    server = parsed.get("server", ""); location = parsed.get("location", ""); title = parsed.get("title", "")
    bytes_total = timings.get("bytes",0)

    if external_redir: final_cls = "EXTERNAL_REDIRECT"
    elif portal_redir: final_cls = "ISP_PORTAL"
    elif proxy_cls == "PROXY_OK":
        if web_cls in ("WORKING","REDIRECT","RESTRICTED") and not catchall:
            final_cls = "WEB+PROXY"; status_line = f"CONNECT 200 (Proxy) | {status_line}"
        else:
            final_cls = "PROXY_OK"; status_code = 200
            status_line = f"CONNECT {host}:443 HTTP/1.1 200 Connection established"
            location = f"tunnel->{host}:443"; server = server or "proxy"
            bytes_total += c_parsed.get("body_len",0) + 32
    elif proxy_cls == "PROXY_AUTH" and not parsed["ok_http"]:
        final_cls = "PROXY_AUTH"; status_code = 407
        status_line = "CONNECT 407 Proxy Authentication Required"; server = server or "proxy"
    else:
        if web_cls in ("WORKING","REDIRECT","RESTRICTED"): final_cls = web_cls
        elif web_cls in ("CATCH_ALL","EXTERNAL_REDIRECT"): final_cls = web_cls
        else: return None

    if final_cls == "WORKING" and redirect_chain:
        status_line = f"{status_line} ({' -> '.join(redirect_chain[:2])})"

    subres = []
    if features.get("subresources") and final_cls == "WORKING" and parsed.get("body_text") and port in (80,443,8443):
        base_url = f"{'https' if final_tls else 'http'}://{final_host}/"
        urls = extract_subresources(base_url, parsed["body_text"], limit=5)
        if urls:
            subres = probe_subresources(urls, timeout=timeout, domain=domain,
                                        allow_external=bool(features.get("subresources_allhosts")))

    cdn = detect_cdn(server, ip, parsed.get("headers"))
    display_tls = tls_info if (scheme == "https") else {"tls_version":None,"verified":False,"cert_match":None,"cert_expired":None,"cert_exp":"","cert_issuer":"","alpn":None,"cert_error":None}

    tech = ""
    if features.get("tech"):
        tech = detect_tech(parsed.get("headers"), parsed.get("body_text"))

    res = {"host":host,"ip":ip,"port":port,"scheme":scheme,"class":final_cls,"catch_all":catchall,
           "status_code":status_code,"status_line":status_line,"server":server,"location":location,
           "title":title,"upgrade":parsed.get("upgrade",""),"ws_101":(status_code == 101),"method":used_method,
           "tls_version":display_tls.get("tls_version"),"tls_verified":display_tls.get("verified"),
           "cert_match":display_tls.get("cert_match"),"cert_expired":display_tls.get("cert_expired"),
           "cert_exp":display_tls.get("cert_exp",""),"cert_issuer":display_tls.get("cert_issuer",""),
           "alpn":display_tls.get("alpn"),"cert_error":display_tls.get("cert_error"),"error":err,
           "tcp_ms":tcp_ms,"connect_ms":connect_ms,"tls_ms":timings.get("tls_ms"),"http_ms":timings.get("http_ms"),
           "bytes":bytes_total,"cdn":cdn,"redirect_chain":redirect_chain,"final_status":final_status,
           "final_url":final_url,"subresources":subres,"sec_headers":parsed.get("sec_headers",""),"hsts":parsed.get("hsts",False),
           "redirected_to": (
               f"{final_host}:{final_port}" if (redirect_chain and (final_host != host or final_port != port))
               else (urllib.parse.urlparse(location).hostname or location[:40] if location else "")
           ),
           "final_tls_version": final_tls_info.get("tls_version") if final_tls else None,
           "proxy_hint": ("CONNECT_200" if proxy_cls == "PROXY_OK" else ("VIA_HDR" if (parsed.get("headers") or {}).get("via") else "")),
           "tech": tech}
    res["auth"] = authenticity_check(res, tls_info, ip, domain)
    return res

def status_bucket(res):
    cls = res.get("class","")
    if cls in ("WORKING","PROXY_OK","WEB+PROXY","SOCKS5_OK","SERVICE","TLS_SERVICE"): return 0
    if cls in ("REDIRECT","PROXY_AUTH","TCP_OPEN"): return 1
    return 2

def color_for_res(res):
    if res.get("auth") in ("ISP_PORTAL","ISP_MITM","ISP_PROXY"): return C_RED
    b = status_bucket(res)
    return C_GREEN if b == 0 else (C_YELLOW if b == 1 else C_RED)

def fmt_ms(v): return f"{v}ms" if v is not None else "-"

def format_result_line(res, use_color=True):
    srv = res["server"] or "-"
    cdn = f" cdn={res['cdn']}" if res.get("cdn") else ""
    sec = f" sec={res['sec_headers']}" if res.get("sec_headers") else ""
    tech = f" tech={res['tech'] or 'none'}"
    redir_to = res.get("redirected_to","")
    redir_info = ""
    if redir_to:
        ftls = f" {res['final_tls_version']}" if res.get("final_tls_version") else ""
        redir_info = f" redir->{redir_to} [{res.get('final_status')}{ftls}]"
    if COMPACT:
        code = res.get("status_code") or "-"
        tls = f" {res.get('tls_version','')}" if res.get("tls_version") else ""
        tot = (res.get("tcp_ms") or 0) + (res.get("tls_ms") or 0) + (res.get("http_ms") or 0)
        line = f":{res['port']} [{res['class']}] {code} {srv}{cdn}{tls}{redir_info}{tech} {round(tot)}ms"
        return f"{color_for_res(res)}{line}{C_RESET}" if use_color else line
    title = f' title="{res["title"]}"' if res.get("title") else ""
    loc = f' -> {res["location"]}' if res.get("location") and not res.get("redirect_chain") else ""
    ws_flag = " WS=101" if res.get("ws_101") else ""
    tls = ""
    if res.get("tls_version"):
        ver = res.get("tls_version")
        cst = "valid" if res.get("tls_verified") else ("MISMATCH" if res.get("cert_match") is False else ("match" if res.get("cert_match") is True else "unknown"))
        exp = f" exp={res.get('cert_exp')}" if res.get("cert_exp") else ""
        iss = f" iss={res.get('cert_issuer')}" if res.get("cert_issuer") else ""
        alpn = f" alpn={res.get('alpn')}" if res.get("alpn") else ""
        tls = f" | TLS={ver} cert={cst}{exp}{iss}{alpn}"
    timing = f" tcp={fmt_ms(res.get('tcp_ms'))}"
    if res.get("connect_ms") is not None: timing += f" connect={fmt_ms(res.get('connect_ms'))}"
    if res.get("socks_ms") is not None: timing += f" socks={fmt_ms(res.get('socks_ms'))}"
    if res.get("tls_ms") is not None: timing += f" tls={fmt_ms(res.get('tls_ms'))}"
    if res.get("http_ms") is not None: timing += f" http={fmt_ms(res.get('http_ms'))}"
    timing += f" bytes={res.get('bytes',0)}"
    auth = f" auth={res.get('auth','?')}"; meth = f"({res.get('method','GET')})"
    line = f":{res['port']} [{res['class']}] {meth}{auth}{ws_flag} {res['status_line']} server={srv}{cdn}{sec}{tech}{loc}{title}{redir_info}{timing}{tls}"
    return f"{color_for_res(res)}{line}{C_RESET}" if use_color else line

PRESOLVED = {}

def _resolve_or_pre(s):
    if s in PRESOLVED: return [PRESOLVED[s]]
    return resolve(s)

_LABEL_RE = re.compile(r"(?=.*[a-z])[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

def load_domains_from_file(path, base_domain=None):
    out = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"): continue
            m = re.match(r"^\d+[\.\)]\s+(.+)$", line)
            if m: line = m.group(1).strip()
            parts = line.split()
            if len(parts) >= 2 and is_ip(parts[1]):
                PRESOLVED[parts[0].strip().lower().rstrip(".")] = parts[1]
            line = parts[0].strip().lower().rstrip(".")
            if ":" in line and not is_ip(line): line = line.split(":", 1)[0]
            if base_domain and not is_ip(line):
                v = valid_sub(line, base_domain)
                if v: out.add(v)
            elif "." in line or is_ip(line) or _LABEL_RE.fullmatch(line): out.add(line)
    return out

def pick_profile_auto(ip):
    if is_private_ip(ip):
        print(f"  [AUTO] Cible {ip} locale → profil 'lan'")
        return "lan"
    for p in (443, 80, 22):
        t0 = time.monotonic()
        try:
            s = socket.create_connection((ip, p), timeout=4.0)
            ms = round((time.monotonic() - t0) * 1000, 1)
            try: s.close()
            except Exception: pass
            if ms <= 25: key = "lan"
            elif ms <= 160: key = "wifi"
            elif ms <= 350: key = "4g"
            else: key = "slow"
            print(f"  [AUTO] RTT={ms}ms vers {ip}:{p} → profil '{key}'")
            return key
        except Exception: continue
    print("  [AUTO] Mesure échouée — profil 'wifi' utilisé")
    return "wifi"

def resolve_scan_params(args, profile_key, custom_t=None, custom_w=None):
    prof = PROFILES[profile_key]
    timeout = args.timeout or (prof["timeout"] if prof["timeout"] else 2.0)
    workers = args.workers or (prof["workers"] if prof["workers"] else 64)
    retries = prof["retries"]
    if profile_key == "custom" and custom_t and custom_w:
        timeout, workers = custom_t, custom_w
    if not (0.05 <= float(timeout) <= 120.0):
        print("[!] --timeout doit être entre 0.05 et 120 s.")
        return None
    if not (1 <= int(workers) <= 512):
        print("[!] --workers doit être entre 1 et 512.")
        return None
    return timeout, int(workers), retries

def fmt_host_port(host, port):
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"

def print_ports_only_results(all_results, hosts_order, host_ips, whois_map=None):
    by_host = {}
    for r in all_results: by_host.setdefault(r["host"], []).append(r)
    print("\n" + "=" * 54)
    print(f"{C_BOLD}[*] Résultats ports : {len(all_results)} test(s){C_RESET}")
    print("=" * 54)
    for host in hosts_order:
        rows = by_host.get(host, [])
        if not rows:
            print(f"\n[*] {host} — aucun résultat"); continue
        opens = sorted([r for r in rows if r["state"] == "open"], key=lambda x: x["port"])
        closed = sorted([r for r in rows if r["state"] == "closed"], key=lambda x: x["port"])
        filtered = sorted([r for r in rows if r["state"] == "filtered"], key=lambda x: x["port"])
        catchall = sorted([r for r in rows if r["state"] == "catchall"], key=lambda x: x["port"])
        errs = sorted([r for r in rows if r["state"] not in ("open", "closed", "filtered", "catchall")], key=lambda x: x["port"])
        who = (whois_map or {}).get(rows[0].get("ip"))
        print(f"\n[*] {host}  IP={','.join(host_ips.get(host, [])[:2])}")
        if who:
            print(f"  [WHOIS] {who.get('asn','')} {who.get('org','')} | {who.get('country','')}/{who.get('city','')}")
        print(f"  {C_GREEN}OPEN ({len(opens)}):{C_RESET} " + (", ".join(str(r['port']) for r in opens) if opens else "-"))
        for r in opens[:100]:
            print(f"    {C_GREEN}[OPEN] {fmt_host_port(host, r['port'])} tcp={fmt_ms(r['tcp_ms'])}{C_RESET}")
        if len(opens) > 100: print(f"    ... +{len(opens)-100} مفتوح")
        if catchall: print(f"  {C_YELLOW}CATCHALL ({len(catchall)}): {', '.join(str(r['port']) for r in catchall[:30])}{C_RESET}")
        print(f"  {C_YELLOW}CLOSED ({len(closed)}){C_RESET}" + (f": {', '.join(str(r['port']) for r in closed[:60])}" if closed else ""))
        print(f"  {C_RED}FILTERED ({len(filtered)}){C_RESET}" + (f": {', '.join(str(r['port']) for r in filtered[:60])}" if filtered else ""))
        if errs: print(f"  {C_RED}ERROR ({len(errs)}): {', '.join(str(r['port']) for r in errs[:60])}{C_RESET}")
    print("=" * 54)

def save_ports_only(base_name, all_results, ask=True):
    base_name = safe_filename(base_name)
    opens = sorted([r for r in all_results if r["state"] == "open"], key=lambda x: (x["host"], x["port"]))
    if ask:
        if not opens:
            print("[*] Aucun port ouvert à enregistrer.")
        elif ask_yes_no(f"Enregistrer les ports ouverts ({len(opens)} ligne(s)) ?", True):
            fname = input(f"Fichier [{base_name}.ports_open.txt] : ").strip() or f"{base_name}.ports_open.txt"
            try:
                atomic_write_file(fname, lambda f: [f.write(fmt_host_port(r["host"], r["port"]) + "\n") for r in opens])
                print(f"[*] Enregistré : {fname}")
            except Exception as e: print(f"[!] Échec : {e}")
        if ask_yes_no("Enregistrer le rapport JSON complet ?", False):
            fname = input(f"Fichier [{base_name}.ports_full.json] : ").strip() or f"{base_name}.ports_full.json"
            try:
                atomic_write_file(fname, lambda f: json.dump(all_results, f, ensure_ascii=False, indent=2))
                print(f"[*] JSON -> {fname}")
            except Exception as e: print(f"[!] Échec : {e}")

# ===================== نافذة فحص سريع (PROBE - SMART) =====================
PROBE_RESULT_FILE = "result.txt"
PROBE_JSON_FILE = "scan_results.json"
PROBE_CSV_FILE = "scan_results.csv"
PROBE_STATE_FILE = "scan_state.json"

_probe_seen = set()
PROBE_SUMMARY = []

PROBE_RANGE_PRESETS = [
    ("Domestique (192.168.1.1-254)", "192.168.1.1-192.168.1.254"),
    ("Domestique (192.168.0.1-254)", "192.168.0.1-192.168.0.254"),
    ("Privé 10.0.0.1-254", "10.0.0.1-10.0.0.254"),
    ("CIDR privé 192.168.1.0/24", "192.168.1.0/24"),
    ("Plage personnalisée (de-à / CIDR)", "CUSTOM"),
]

PROBE_FAMOUS_IPS = [
    ("Cloudflare DNS", "1.1.1.1"),
    ("Google DNS", "8.8.8.8"),
    ("Quad9 DNS", "9.9.9.9"),
    ("OpenDNS", "208.67.222.222"),
]

def _probe_save(text):
    if text in _probe_seen:
        return
    _probe_seen.add(text)
    try:
        with open(PROBE_RESULT_FILE, "a", encoding="utf-8") as f:
            f.write(text + "\n")
    except Exception:
        pass

def _probe_log(text):
    print(text)
    _probe_save(text)

def _probe_add_summary(name, status, detail=""):
    PROBE_SUMMARY.append((name, status, detail))

def _probe_print_summary():
    print("\n" + "=" * 38)
    print("===== RÉSUMÉ - PROBE =====")
    print("=" * 38)
    for name, status, detail in PROBE_SUMMARY:
        icon = "✅" if status == "OK" else "❌" if status == "FAIL" else "⚠️"
        line = f"{icon} {name}: {status}"
        if detail:
            line += " - " + detail
        print(line)
        _probe_save(line)
    ok_count = sum(1 for _, s, _ in PROBE_SUMMARY if s == "OK")
    total = len(PROBE_SUMMARY)
    print("-" * 38)
    print(f"Succès : {ok_count}/{total}")
    if total == 0:
        print("Résultat : AUCUNE DONNÉE")
    elif ok_count >= total * 0.7:
        print("Résultat : CONNEXION OK")
    elif ok_count >= total * 0.4:
        print("Résultat : CONNEXION PARTIELLE")
    else:
        print("Résultat : CONNEXION ÉCHOUÉE")
    print("=" * 38)
    _probe_save("===== FIN DU RÉSUMÉ =====")
    PROBE_SUMMARY.clear()

def _probe_ask(question):
    r = input(question + " (o/n) : ").strip().lower()
    return r in ("o", "oui", "y", "yes", "1")

def _probe_clean_spec(text):
    return re.sub(r"[^\d\.\-/]", "", (text or "").strip())

def _probe_detect_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None

def _probe_default_profile():
    local_ip = _probe_detect_local_ip()
    if not local_ip:
        return ("Unknown", "192.168.1.1-192.168.1.254", [80, 443, 8080], 1.5, 32)
    parts = local_ip.split(".")
    prefix = ".".join(parts[:3])
    gateway = f"{prefix}.1"
    if local_ip.startswith("10."):
        return ("4G / Carrier (10.x)", f"{gateway}-{gateway}", [80, 443, 8080, 8443], 2.0, 16)
    if local_ip.startswith("192.168."):
        return (f"WiFi ({prefix}.x)", f"{prefix}.1-{prefix}.254", [80, 443, 8080, 8443, 53], 1.2, 32)
    if local_ip.startswith("172."):
        return (f"Private ({prefix}.x)", f"{gateway}-{gateway}", [80, 443, 8080], 1.5, 24)
    return (f"Custom ({local_ip})", f"{prefix}.1-{prefix}.254", [80, 443, 8080], 1.5, 32)

def _probe_expand_targets(spec, max_hosts=1024):
    spec = _probe_clean_spec(spec)
    if not spec:
        return [], "Plage vide"
    if "/" in spec:
        try:
            net = ipaddress.ip_network(spec, strict=False)
            hosts = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
        except ValueError as e:
            return [], f"CIDR invalide : {e}"
    elif "-" in spec:
        parts = spec.split("-", 1)
        try:
            start_ip = ipaddress.ip_address(parts[0].strip())
            end_ip = ipaddress.ip_address(parts[1].strip())
        except ValueError as e:
            return [], f"Plage invalide : {e}"
        if start_ip.version != end_ip.version:
            return [], "Mélange IPv4 et IPv6 impossible"
        if int(start_ip) > int(end_ip):
            return [], "Début supérieur à la fin"
        count = int(end_ip) - int(start_ip) + 1
        if count > max_hosts:
            return [], f"Plage trop grande ({count} hôtes, max {max_hosts})"
        hosts = [str(ipaddress.ip_address(i)) for i in range(int(start_ip), int(end_ip) + 1)]
    else:
        if not is_ip(spec):
            return [], "IP, CIDR ou plage invalide"
        hosts = [spec]
    if len(hosts) > max_hosts:
        return [], f"Plage trop grande ({len(hosts)} hôtes, max {max_hosts})"
    return hosts, None

def _probe_iter_targets_file(path, max_per_line=4096):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            ips, err = _probe_expand_targets(_probe_clean_spec(raw), max_hosts=max_per_line)
            if err:
                print(f"[!] Ligne ignorée ({raw}) : {err}")
                continue
            for ip in ips:
                yield ip

def _probe_pick_txt_file(default_name="targets.txt"):
    excluded = {os.path.basename(PROBE_RESULT_FILE).lower(), os.path.basename(PROBE_CSV_FILE).lower()}
    try:
        files = sorted(
            f for f in os.listdir(".")
            if f.lower().endswith(".txt") and os.path.isfile(f)
            and os.path.basename(f).lower() not in excluded and not f.lower().startswith("live_")
        )
    except Exception:
        files = []
    if not files:
        return input(f"Chemin du fichier (défaut {default_name}) : ").strip() or default_name
    print("\n--- Choisir un fichier cible (.txt) ---")
    for idx, name in enumerate(files, 1):
        try:
            print(f"{idx} - {name} ({os.path.getsize(name)} octets)")
        except Exception:
            print(f"{idx} - {name}")
    manual_idx = len(files) + 1
    back_idx = len(files) + 2
    print(f"{manual_idx} - Saisie manuelle")
    print("  " + "-" * 24)
    print(f"{back_idx} - {_back_label_short()}")
    choice = input(f"Numéro du fichier ({back_idx}={_back_label_short()}) : ").strip().lower()
    if is_back_input(choice) or (choice.isdigit() and int(choice) == back_idx):
        print(tr("back_msg"))
        return None
    if choice.isdigit():
        pos = int(choice) - 1
        if 0 <= pos < len(files): return files[pos]
        if int(choice) == manual_idx: return input("Chemin du fichier : ").strip() or default_name
    return default_name

def _probe_pick_range_menu():
    back_idx = len(PROBE_RANGE_PRESETS) + 1
    print("\n--- Choisir la plage de scan ---")
    for idx, (label, _) in enumerate(PROBE_RANGE_PRESETS, 1):
        print(f"{idx} - {label}")
    print("  " + "-" * 24)
    print(f"{back_idx} - {_back_label_short()}")
    choice = input(f"Numéro de plage ({back_idx}={_back_label_short()}) : ").strip().lower()
    if is_back_input(choice) or (choice.isdigit() and int(choice) == back_idx):
        print(tr("back_msg"))
        return None
    if not choice.isdigit(): return None
    pos = int(choice) - 1
    if not (0 <= pos < len(PROBE_RANGE_PRESETS)): return None
    _, value = PROBE_RANGE_PRESETS[pos]
    if value == "CUSTOM":
        value = _probe_clean_spec(input("Plage (ex. 192.168.8.1-192.168.8.254) : "))
    return value

def _probe_configure_ports_timeout(default_ports, default_timeout):
    if not _probe_ask("Modifier les ports ou le timeout manuellement ?"):
        return default_ports, default_timeout
    print("1 - Défaut\n2 - Rapide (80,443)\n3 - Web (80,443,8080,8443)\n4 - Personnalisé")
    p_choice = input("Choix : ").strip()
    ports = default_ports
    if p_choice == "2": ports = [80, 443]
    elif p_choice == "3": ports = [80, 443, 8080, 8443]
    elif p_choice == "4":
        raw = input("Ports séparés par virgule (80,443) : ").strip()
        parsed = [int(t.strip()) for t in raw.split(",") if t.strip().isdigit() and 1 <= int(t.strip()) <= 65535]
        if parsed: ports = parsed
    raw_to = input(f"Timeout (actuel {default_timeout}) : ").strip()
    try:
        timeout = float(raw_to) if raw_to else default_timeout
        if timeout <= 0: timeout = default_timeout
    except ValueError:
        timeout = default_timeout
    return ports, timeout

def _probe_load_resume(key):
    try:
        with open(PROBE_STATE_FILE, "r", encoding="utf-8") as f:
            return set(json.load(f).get(key, []))
    except Exception:
        return set()

def _probe_save_resume(key, done_set):
    try:
        data = {}
        if os.path.exists(PROBE_STATE_FILE):
            with open(PROBE_STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        data[key] = list(dict.fromkeys(done_set))[-50000:]
        with open(PROBE_STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
    except Exception:
        pass

def _probe_export_records(records):
    if not records: return
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    existing = []
    try:
        if os.path.exists(PROBE_JSON_FILE):
            with open(PROBE_JSON_FILE, "r", encoding="utf-8") as f:
                existing = json.load(f)
                if not isinstance(existing, list): existing = []
    except Exception:
        existing = []
    stamped = [{**r, "timestamp": now} for r in records]
    try:
        with open(PROBE_JSON_FILE, "w", encoding="utf-8") as f:
            json.dump(existing + stamped, f, ensure_ascii=False, indent=2)
    except Exception:
        pass
    write_header = not os.path.exists(PROBE_CSV_FILE) or os.path.getsize(PROBE_CSV_FILE) == 0
    try:
        with open(PROBE_CSV_FILE, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["timestamp", "mode", "ip", "sni", "ports", "tls_sni", "http_80"])
            if write_header: writer.writeheader()
            for row in stamped: writer.writerow(row)
    except Exception:
        pass

def _probe_export_live_lists(found):
    if not found: return []
    created = []
    all_ips = sorted({ip for ip, _, _ in found})
    try:
        with open("live_all.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(all_ips) + "\n")
        created.append("live_all.txt")
    except Exception:
        pass
    by_port = {}
    for ip, _, open_p in found:
        for p in open_p: by_port.setdefault(p, set()).add(ip)
    for port, ips in sorted(by_port.items()):
        fname = f"live_{port}.txt"
        try:
            with open(fname, "w", encoding="utf-8") as f:
                f.write("\n".join(sorted(ips)) + "\n")
            created.append(fname)
        except Exception:
            pass
    return created

def _probe_test_custom_sni(found, default_port=443):
    candidates = [ip for ip, _, open_p in found if default_port in open_p] or [ip for ip, _, _ in found]
    if not candidates:
        print("[!] Aucun hôte éligible pour le test SNI"); return
    sni = input("SNI à tester : ").strip()
    if not sni: return
    port_raw = input(f"Port (défaut {default_port}) : ").strip()
    port = int(port_raw) if port_raw.isdigit() else default_port
    print(f"\n--- SNI Test: {sni} on port {port} ---")
    for ip in candidates[:15]:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                    _probe_log(f"[SNI_OK] {ip}:{port} | SNI={sni} | {ssock.version() or 'TLS'}")
        except Exception as e:
            _probe_log(f"[SNI_FAIL] {ip}:{port} | SNI={sni} | {str(e)[:45]}")

def _probe_protocol_hints(ip, open_ports, timeout=2.0):
    tls_sni, http_80 = "-", "-"
    if 443 in open_ports:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                    cert = ssock.getpeercert()
                    names = [v for k, v in (cert.get("subjectAltName", []) if cert else []) if k == "DNS"]
                    tls_sni = names[0] if names else (ssock.version() or "TLS_OK")
        except Exception:
            tls_sni = "TLS_ERR"
    if 80 in open_ports:
        try:
            with socket.create_connection((ip, 80), timeout=timeout) as sock:
                sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                data = sock.recv(256).decode(errors="ignore")
                if data: http_80 = data.splitlines()[0][:60]
        except Exception:
            http_80 = "HTTP_ERR"
    return tls_sni, http_80

def _probe_dns_compare(domain):
    domain = (domain or "").strip()
    if not domain: return
    _probe_log(f"\n=== DNS CHECK: {domain} ===")
    local_ips = []
    try:
        local_ips = sorted({info[4][0] for info in socket.getaddrinfo(domain, None, socket.AF_INET)})
        _probe_log("[Local DNS] " + (", ".join(local_ips) if local_ips else "EMPTY"))
        _probe_add_summary("Local DNS", "OK" if local_ips else "FAIL", ",".join(local_ips[:3]))
    except Exception as e:
        _probe_log("[Local DNS] Error: " + str(e))
        _probe_add_summary("Local DNS", "FAIL", str(e))
    doh_ips = []
    try:
        url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type=A"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=6) as r:
            payload = json.loads(r.read().decode())
            doh_ips = sorted({ans["data"] for ans in payload.get("Answer", []) if ans.get("type") == 1 and ans.get("data")})
        _probe_log("[DoH 1.1.1.1] " + (", ".join(doh_ips) if doh_ips else "EMPTY"))
        _probe_add_summary("DoH DNS", "OK" if doh_ips else "FAIL", ",".join(doh_ips[:3]))
    except Exception as e:
        _probe_log("[DoH 1.1.1.1] Error: " + str(e))
        _probe_add_summary("DoH DNS", "FAIL", str(e))
    if local_ips and doh_ips:
        _probe_log("[DNS Diff] Match" if (set(local_ips) & set(doh_ips)) else "[DNS Diff] MISMATCH")
    _probe_print_summary()

def _probe_show_connection():
    _probe_log("\n=== CONNECTION INFO ===")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        _probe_log("Local IP: " + local_ip)
        if local_ip.startswith("192.168."): _probe_add_summary("Connexion", "OK", "WiFi " + local_ip)
        elif local_ip.startswith("10."): _probe_add_summary("Connexion", "OK", "4G " + local_ip)
    except Exception as e:
        _probe_add_summary("Connexion", "FAIL", str(e))
    for url in ["https://api.ipify.org?format=json", "https://checkip.amazonaws.com", "http://ip-api.com/json/"]:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=5) as r:
                data = r.read().decode().strip()
                try:
                    j = json.loads(data); ip_pub = j.get("ip") or j.get("query"); isp = j.get("isp") or ""
                except Exception:
                    ip_pub, isp = data, ""
                _probe_log("Public IP: " + str(ip_pub))
                if isp: _probe_log("ISP: " + str(isp))
                _probe_add_summary("Public IP", "OK", str(ip_pub))
                return
        except Exception:
            continue
    _probe_add_summary("Public IP", "FAIL", "Blocked by Operateur")

def _probe_ip_to_sni_only(ip):
    if ip.startswith("192.168.") or ip.startswith("10."): return None
    try: return socket.gethostbyaddr(ip)[0]
    except Exception: return None

def _probe_smart_convert(text):
    text = text.strip()
    if is_ip(text):
        print("Detected: IP")
        name = _probe_ip_to_sni_only(text)
        _probe_log(f"[Reverse] {text} => {name or 'No name found'}")
        return text, name
    print("Detected: SNI / Domain")
    try:
        ip = socket.gethostbyname(text)
        _probe_log(f"[SNI -> IP] {text} => {ip}")
        _probe_add_summary("SNI -> IP", "OK", ip)
        return ip, text
    except Exception as e:
        _probe_log(f"[SNI -> IP] Error: {e}")
        _probe_add_summary("SNI -> IP", "FAIL", str(e))
        return None, text

def _probe_full_auto(text):
    PROBE_SUMMARY.clear()
    _probe_show_connection()
    ip, host = _probe_smart_convert(text)
    if not ip:
        print("Résolution impossible"); return
    if _probe_ask("Tout lancer ? Scan ports + Ping"):
        open_p = [p for p in AUTO_PORTS if tcp_state_probe(ip, p, 1.5, retries=0)[0] == "open"]
        _probe_log(f"Open ports: {open_p}")
        _probe_add_summary("Ports", "OK" if open_p else "FAIL", str(open_p))
        ok, rtt = icmp_ping(ip, 1.5)
        _probe_log(f"Ping: {'OK ' + str(rtt) + 'ms' if ok else 'FAIL'}")
        _probe_add_summary("Ping", "OK" if ok else "FAIL", f"{rtt}ms" if ok else "")
    _probe_print_summary()

def _probe_pick_scan_mode(default_workers=32):
    net_name, auto_spec, ports, timeout, auto_workers = _probe_default_profile()
    local_ip = _probe_detect_local_ip() or "N/A"
    gateway = ".".join(local_ip.split(".")[:3]) + ".1" if local_ip != "N/A" else "192.168.1.1"
    print(f"\n[*] Réseau : {net_name} | IP : {local_ip}")
    back_idx = 7
    print("1 - Passerelle (Gateway)")
    print(f"2 - Défaut ({auto_spec})")
    print("3 - Plage personnalisée")
    print("4 - Préréglages")
    print("5 - DNS publics")
    print("6 - Depuis fichier (.txt)")
    print("  " + "-" * 24)
    print(f"{back_idx} - {_back_label_short()}")
    choice = input(f"Choix [1-{back_idx}] ({back_idx}={_back_label_short()}) : ").strip().lower()
    if is_back_input(choice) or choice in ("0", str(back_idx)):
        print(tr("back_msg"))
        return None, ports, timeout, auto_workers, "Back", False, "back", False, 0.0
    mode_key, targets, workers, mode, is_stream, batch_delay = "misc", None, default_workers, "Invalid", False, 0.0
    if choice == "1":
        targets, workers, mode, mode_key = [gateway], min(auto_workers, 8), "Gateway", f"gw:{gateway}"
    elif choice == "2":
        ips, err = _probe_expand_targets(auto_spec)
        if err: print(f"[!] {err}"); return None, ports, timeout, auto_workers, "Auto", False, "auto", False, 0.0
        targets, workers, mode, mode_key = ips, auto_workers, "Auto", f"auto:{auto_spec}"
    elif choice == "3":
        spec = input("Plage de scan : ")
        ips, err = _probe_expand_targets(spec)
        if err: print(f"[!] {err}"); return None, ports, timeout, default_workers, "Custom", False, "custom", False, 0.0
        targets, mode, mode_key = ips, "Custom", f"custom:{_probe_clean_spec(spec)}"
    elif choice == "4":
        spec = _probe_pick_range_menu()
        ips, err = _probe_expand_targets(spec)
        if err: print(f"[!] {err}"); return None, ports, timeout, default_workers, "Preset", False, "preset", False, 0.0
        targets, mode, mode_key = ips, "Preset", f"preset:{_probe_clean_spec(spec)}"
    elif choice == "5":
        targets = [ip for _, ip in PROBE_FAMOUS_IPS]
        ports, timeout, workers, mode, mode_key = [80, 443], 2.0, 8, "Famous", "famous"
    elif choice == "6":
        path = _probe_pick_txt_file("targets.txt")
        try:
            with open(path, "r", encoding="utf-8"): pass
        except Exception as e:
            print(f"[!] Impossible d'ouvrir le fichier : {e}"); return None, ports, timeout, default_workers, "File", True, "file", False, 0.0
        targets, workers, mode, is_stream = _probe_iter_targets_file(path), min(default_workers, 32), f"File:{path}", True
        mode_key = f"file:{os.path.abspath(path)}"
        try: batch_delay = max(0.0, float(input("Délai entre lots (0) : ").strip() or 0.0))
        except ValueError: batch_delay = 0.0
    else:
        return None, ports, timeout, default_workers, "Invalid", False, "invalid", False, 0.0
    ports, timeout = _probe_configure_ports_timeout(ports, timeout)
    deep_hints = _probe_ask("Aperçu rapide TLS/SNI et HTTP 80 ?")
    return targets, ports, timeout, workers, mode, is_stream, mode_key, deep_hints, batch_delay

def _probe_scan_range_flow(max_workers=32):
    targets, ports, timeout, workers, mode, is_stream, mode_key, deep_hints, batch_delay = _probe_pick_scan_mode(max_workers)
    if not targets: print("[!] Aucune cible à scanner"); return
    resumed_done = _probe_load_resume(mode_key) if is_stream else set()
    done_ips = set(resumed_done) if (is_stream and resumed_done and _probe_ask(f"Reprendre et ignorer {len(resumed_done)} hôte(s) ?")) else set()
    found, records, done, total_scanned, skipped = [], [], 0, 0, 0
    def _probe_ip(ip):
        open_p = [p for p in ports if tcp_state_probe(ip, p, timeout, retries=0)[0] == "open"]
        if not open_p: return None
        name = _probe_ip_to_sni_only(ip) or "-"
        tls_sni, http_80 = _probe_protocol_hints(ip, open_p, timeout=max(timeout, 1.5)) if deep_hints else ("-", "-")
        return (ip, name, open_p, tls_sni, http_80)
    def _run_batch(batch_ips):
        nonlocal done, total_scanned
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for fut in as_completed([ex.submit(_probe_ip, ip) for ip in batch_ips]):
                done += 1; total_scanned += 1
                res = fut.result()
                if res:
                    ip, name, open_p, tls_sni, http_80 = res
                    ports_str = ",".join(map(str, open_p))
                    extra = f" | TLS={tls_sni} | HTTP80={http_80}" if deep_hints else ""
                    _probe_log(f"[LIVE] {ip} | SNI={name} | PORTS={ports_str}{extra}")
                    found.append((ip, name, open_p))
                    records.append({"mode": mode, "ip": ip, "sni": name, "ports": ports_str, "tls_sni": tls_sni, "http_80": http_80})
    if is_stream:
        chunk = []
        for ip in targets:
            if ip in done_ips: skipped += 1; continue
            chunk.append(ip)
            if len(chunk) >= 256:
                _run_batch(chunk); done_ips.update(chunk); _probe_save_resume(mode_key, done_ips); chunk.clear()
                if batch_delay > 0: time.sleep(batch_delay)
        if chunk:
            _run_batch(chunk); done_ips.update(chunk); _probe_save_resume(mode_key, done_ips)
        print(f"\n[*] Done: live={len(found)} | scanned={total_scanned} | skipped={skipped}")
    else:
        _run_batch(targets)
        print(f"\n[*] Done: live={len(found)} | total={len(targets)}")
    if records:
        _probe_export_records(records)
        live_files = _probe_export_live_lists(found)
        print(f"[*] Exported: {PROBE_JSON_FILE}, {PROBE_CSV_FILE}, {live_files}")
        if _probe_ask("Tester un SNI personnalisé sur les hôtes actifs ?"):
            _probe_test_custom_sni(found)

def _probe_clear_files():
    print("\n1 - Vider result.txt uniquement\n2 - Supprimer tous les fichiers de résultats et d'état")
    print("  " + "-" * 24)
    print(f"3 - {_back_label_short()}")
    ans = input(f"اختر [1-3] (3={_back_label_short()}): ").strip().lower()
    if ans in ("3", "") or is_back_input(ans):
        if ans == "3" or is_back_input(ans):
            print(tr("back_msg"))
        return
    if ans == "2":
        targets = [PROBE_RESULT_FILE, PROBE_JSON_FILE, PROBE_CSV_FILE, PROBE_STATE_FILE]
        targets += [f for f in os.listdir(".") if f.lower().startswith("live_") and f.lower().endswith(".txt")]
        removed = 0
        for p in targets:
            try:
                if os.path.exists(p): os.remove(p); removed += 1
            except Exception: pass
        _probe_seen.clear(); print(f"Removed {removed} files"); return
    try: open(PROBE_RESULT_FILE, "w").close(); _probe_seen.clear(); print("result.txt cleared")
    except Exception: print("No file")

def run_quick_probe_window():
    """نافذة فرعية مستقلة تحت اسم «فحص سريع» (PROBE - SMART)."""
    while True:
        back_num = 8
        print("\n" + "=" * 38)
        print(f"   {tr('probe_header')}")
        print("=" * 38)
        print(tr("probe_0"))
        print(tr("probe_1"))
        print(tr("probe_2"))
        print(tr("probe_3"))
        print(tr("probe_4"))
        print(tr("probe_6"))
        print(tr("probe_7"))
        print("  " + "-" * 30)
        print(f"  {back_num} - {_back_label_short()}")
        choix = input(f"Choix [0-{back_num}] ({back_num}={_back_label_short()}): ").strip().lower()
        if choix in (str(back_num), "5") or is_back_input(choix):
            print(tr("back_msg"))
            break
        if choix == "0":
            val = input(f"IP or SNI ({_back_label_short()}=b): ").strip()
            if not is_back_input(val): _probe_full_auto(val)
        elif choix == "1":
            val = input(f"IP or SNI ({_back_label_short()}=b): ").strip()
            if not is_back_input(val): _probe_smart_convert(val)
        elif choix == "2": PROBE_SUMMARY.clear(); _probe_show_connection(); _probe_print_summary()
        elif choix == "3":
            try:
                with open(PROBE_RESULT_FILE, "r", encoding="utf-8") as f: print("\n--- result.txt ---\n" + f.read())
            except Exception: print("No result yet")
        elif choix == "4": _probe_clear_files()
        elif choix == "6": _probe_scan_range_flow(max_workers=32)
        elif choix == "7":
            PROBE_SUMMARY.clear()
            val = input(f"Domain/SNI ({_back_label_short()}=b): ").strip()
            if not is_back_input(val): _probe_dns_compare(val)
        else: print(f"Choose 0-7 or {back_num} ({_back_label_short()})")
        input(tr("press_enter"))

# ===================== القوائم التفاعلية =====================
def ask_mode():
    print("\n" + "=" * 46)
    print(f"  {VERSION} | CLI Mobile  [Lang: {LANG_MODE.upper()}]")
    print("=" * 46)
    options = [
        tr("mode_quick_probe"),
        tr("mode_domain"),
        tr("mode_file"),
        tr("mode_single"),
        tr("mode_ports_only"),
        tr("mode_cidr"),
        tr("mode_exit"),
        "Langue / اللغة (FR / AR / FR+AR)",
    ]
    idx = choose_menu(tr("menu_title"), options, default=0, allow_back=True)
    if idx == -1:
        return "exit"
    if idx == 7:
        prompt_top_language_bar()
        return "__lang_changed__"
    return ["quick_probe","domain","file","single","ports_only","cidr","exit"][idx]

def ask_methods_menu(allow_back=False):
    presets = [
        ("GET uniquement", ["GET"]),
        ("GET + HEAD + OPTIONS", ["GET","HEAD","OPTIONS"]),
        ("GET + HEAD + OPTIONS + POST", ["GET","HEAD","OPTIONS","POST"]),
        ("ALL (toutes les méthodes)", list(SUPPORTED_METHODS)),
        ("Personnalisé", None),
    ]
    idx = choose_menu(tr("ask_methods"), [p[0] for p in presets], default=1, allow_back=allow_back)
    if idx == -1:
        raise BackNavigation()
    chosen = presets[idx][1]
    if chosen is None:
        raw = input("Méthodes séparées par virgule (GET,HEAD) : ").strip().upper()
        parts = [p.strip() for p in raw.split(",") if p.strip() in SUPPORTED_METHODS]
        return parts or ["GET"]
    return chosen

def ask_features(allow_back=False):
    print(tr("ask_features_hdr"))
    steps = [
        ("follow", tr("feat_follow"), True),
        ("dns", tr("feat_dns"), True),
        ("subres", tr("feat_subres"), False),
        ("subres_all", tr("feat_subres_all"), False),
        ("quic", tr("feat_quic"), False),
        ("tech", tr("feat_tech"), True),
        ("whois", tr("feat_whois"), True),
        ("ping", tr("feat_ping"), False),
        ("compact", tr("feat_compact"), False),
        ("resume", tr("feat_resume"), True),
    ]
    vals = {k: d for k, _, d in steps}
    i = 0
    while i < len(steps):
        key, label, default = steps[i]
        if key == "subres_all" and not vals.get("subres"):
            vals[key] = False
            i += 1
            continue
        ans = ask_yes_no(label, default, allow_back=allow_back)
        if ans is None:
            if i == 0:
                print(tr("back_msg"))
                raise BackNavigation()
            i -= 1
            print(tr("back_msg"))
            continue
        vals[key] = ans
        i += 1
    follow = vals["follow"]
    dns_on = vals["dns"]
    subres = vals["subres"]
    subres_all = vals["subres_all"]
    quic_on = vals["quic"]
    tech_on = vals["tech"]
    whois_on = vals["whois"]
    ping_on = vals["ping"]
    compact = vals["compact"]
    resume = vals["resume"]
    return {
        "follow": follow, "dns": dns_on, "subresources": subres, "subresources_allhosts": subres_all,
        "quic": quic_on, "tech": tech_on, "whois": whois_on, "ping": ping_on, "compact": compact, "resume": resume,
    }

def ask_domain(allow_back=False):
    while True:
        raw = input(tr("ask_domain")).strip()
        if allow_back and is_back_input(raw):
            print(tr("back_msg"))
            raise BackNavigation()
        d = raw.lower().rstrip(".")
        if d and ("." in d or ":" in d) and " " not in d: return d
        print("[!] Valeur invalide." + (" (b=retour)" if allow_back else ""))

def ask_profile(allow_back=False):
    keys = ["auto","wifi","lan","4g","aggr","slow","custom"]
    options = [f"{k}: {PROFILES[k]['desc']}" for k in keys]
    idx = choose_menu(tr("ask_profile"), options, default=0, allow_back=allow_back)
    if idx == -1:
        raise BackNavigation()
    return keys[idx]

def ask_custom_profile():
    while True:
        t = input("Timeout en secondes [3.0] : ").strip()
        w = input("Workers [32] : ").strip()
        try:
            timeout = float(t) if t else 3.0
            workers = int(w) if w else 32
            if timeout <= 0.1 or workers < 1: raise ValueError
            return timeout, workers
        except Exception:
            print("  [!] Valeurs invalides.")

def parse_ports_spec(raw, default_list=None):
    s = str(raw).strip().lower()
    if s in ("all", "كل", "0"): return list(range(1, 65536)), []
    ports = set(); bad = []
    for part in s.split(","):
        part = part.strip()
        if not part: continue
        if "-" in part:
            a, b = part.split("-", 1)
            if a.strip().isdigit() and b.strip().isdigit():
                st, en = int(a), int(b)
                if 1 <= st <= en <= 65535: ports.update(range(st, en + 1))
                else: bad.append(part)
            else: bad.append(part)
        elif part.isdigit():
            p = int(part)
            if 1 <= p <= 65535: ports.add(p)
            else: bad.append(part)
        else: bad.append(part)
    if bad: return None, bad
    if not ports:
        if default_list: return list(default_list), []
        return None, []
    return sorted(ports), []

NET_MAX_PORTS = 1000

def ask_ports_special(network=False):
    presets = [
        (tr("ports_auto"), AUTO_PORTS),
        (tr("ports_25"), COMMON_25),
        (tr("ports_100"), TOP100_PORTS),
        (tr("ports_all"), "ALL"),
        (tr("ports_custom"), "CUSTOM"),
        (tr("ports_file"), "FILE"),
    ]
    default_idx = 2 if network else 0
    idx = choose_menu(tr("ports_list_title"), [p[0] for p in presets], default=default_idx, allow_back=True)
    if idx == -1:
        raise BackNavigation()
    choice = presets[idx][1]
    if choice == "ALL":
        if network:
            print("  [!] Interdit sur une plage réseau. Top-100 utilisé.")
            return TOP100_PORTS
        return list(range(1, 65536))
    if choice == "FILE":
        fpath = ask_file_smart(".ports.txt", "ملفات المنافذ (.ports.txt)")
        if not fpath: return AUTO_PORTS
        ports, err = parse_ports_from_file(fpath)
        if err: print(f"[!] خطأ: {err}"); return AUTO_PORTS
        return _cap_network_ports(ports) if network else ports
    if choice == "CUSTOM":
        while True:
            raw = input("Ports (ex. 80,443 ou 1-1024) : ").strip()
            if not raw: continue
            ports, bad = parse_ports_spec(raw)
            if ports: return _cap_network_ports(ports) if network else ports
            print("  [!] Entrée invalide.")
    return choice

def _cap_network_ports(ports):
    ports = sorted(set(ports))
    if len(ports) > NET_MAX_PORTS:
        ports = ports[:NET_MAX_PORTS]
    return ports

# ===================== CIDR & LAN =====================
KNOWN_DEVICES_FILE = "benscan_known_devices.json"
OUI_BUILTIN = {
    "3C:22:FB": "Apple", "A4:83:E7": "Apple", "F0:18:98": "Apple", "AC:BC:32": "Apple",
    "00:03:93": "Apple", "00:0D:93": "Apple", "00:25:00": "Apple",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "00:50:56": "VMware", "00:0C:29": "VMware", "08:00:27": "VirtualBox",
    "00:1A:11": "Google", "3C:5A:B4": "Google", "00:E0:4C": "Realtek",
    "28:6C:07": "Xiaomi", "00:14:6C": "Netgear", "50:C7:BF": "TP-Link",
}
PORT_HINTS = {
    62078: "iOS", 7000: "AirPlay", 548: "macOS", 5555: "Android ADB",
    8009: "Chromecast", 9100: "Printer", 631: "IPP", 445: "SMB", 3389: "RDP", 22: "SSH", 554: "RTSP",
}
IP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
MAC_RE = re.compile(r"((?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2})")

_OUI_TABLE = None

OUI_URL = "https://standards-oui.ieee.org/oui/oui.txt"
_SCRIPT_DIR = os.path.dirname(os.path.abspath(globals().get("__file__") or os.path.join(os.getcwd(), "benscan.py")))
OUI_CACHE_FILE = os.path.join(_SCRIPT_DIR, "oui_cache.txt")
OUI_MAX_AGE = 30 * 24 * 3600  # re-download the IEEE list after 30 days

def _parse_oui_text(text, table):
    for line in text.splitlines():
        m = re.match(r"\s*([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)", line)
        if m: table[":".join(m.group(1, 2, 3)).upper()] = m.group(4).strip()

def load_oui_table():
    """Built-in table + IEEE list. The IEEE list is downloaded once into oui_cache.txt
    (refreshed after 30 days). If the download fails, the older cache or the built-in
    table is used, so the scan never stops because of it."""
    global _OUI_TABLE
    if _OUI_TABLE is not None: return _OUI_TABLE
    table = dict(OUI_BUILTIN)
    stale = (not os.path.isfile(OUI_CACHE_FILE)) or (time.time() - os.path.getmtime(OUI_CACHE_FILE) > OUI_MAX_AGE)
    if stale:
        try:
            print("[*] تحميل قائمة الشركات (IEEE OUI)...", flush=True)
            req = urllib.request.Request(OUI_URL, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=15) as r:
                data = r.read().decode("utf-8", errors="ignore")
            if "(hex)" in data:
                atomic_write_file(OUI_CACHE_FILE, lambda f: f.write(data))
                print(f"[*] تم حفظ قائمة الشركات: {OUI_CACHE_FILE}")
            else:
                print("[!] الملف المحمّل ما فيهش قائمة شركات صالحة")
        except Exception as e:
            print(f"[!] تعذر تحميل قائمة الشركات ({str(e)[:60]}): نستعمل النسخة المحفوظة أو المدمجة")
    for p in (OUI_CACHE_FILE, os.path.join(_SCRIPT_DIR, "oui.txt")):
        if os.path.isfile(p):
            try:
                with open(p, encoding="utf-8", errors="ignore") as f: _parse_oui_text(f.read(), table)
            except OSError: pass
    _OUI_TABLE = table
    return table

def mac_vendor(mac):
    if not mac: return ""
    return load_oui_table().get(mac.upper()[:8], "")

def is_random_mac(mac):
    """Locally-administered bit set => randomized MAC (phones use this); vendor is then unreliable."""
    try: return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError): return False

IP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
MAC_RE = re.compile(r"((?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2})")

def read_arp_table():
    """ip -> MAC from the OS neighbour cache. Entries here may be stale (device left)."""
    table = {}
    try:
        if os.path.isfile("/proc/net/arp"):
            with open("/proc/net/arp") as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                        table[parts[0]] = parts[3].upper()
            return table
        out = subprocess.run(["arp", "-a"] if os.name == "nt" else ["arp", "-an"],
                             capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            ip = IP_RE.search(line); mac = MAC_RE.search(line)
            if ip and mac and mac.group(1).lower().replace("-", ":") != "ff:ff:ff:ff:ff:ff":
                table[ip.group(1)] = mac.group(1).upper().replace("-", ":")
    except Exception: pass
    return table

def reverse_dns(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except Exception: return ""

def _dns_read_name(data, off):
    labels, end, hops = [], None, 0
    while True:
        if off >= len(data) or hops > 20: return "", off
        ln = data[off]
        if ln == 0:
            off += 1; break
        if ln & 0xC0 == 0xC0:
            if end is None: end = off + 2
            off = ((ln & 0x3F) << 8) | data[off + 1]; hops += 1; continue
        labels.append(data[off + 1:off + 1 + ln].decode("utf-8", "replace"))
        off += 1 + ln
    return ".".join(labels), (end if end is not None else off)

def mdns_reverse_name(ip, timeout=0.8):
    """Ask the device itself (UDP 5353, mDNS responder) for its PTR name.
    Works on many Apple/Android/printer devices; silent devices return ''."""
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    qname = b"".join(bytes([len(l)]) + l.encode() for l in rev.split(".")) + b"\x00"
    query = struct.pack(">HHHHHH", 0x4242, 0, 1, 0, 0, 0) + qname + struct.pack(">HH", 12, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(query, (ip, 5353))
        data, _ = s.recvfrom(4096)
    except OSError:
        return ""
    finally:
        s.close()
    try:
        _, qd, an, _, _ = struct.unpack(">HHHHH", data[2:12])
        off = 12
        for _ in range(qd):
            _, off = _dns_read_name(data, off); off += 4
        for _ in range(an):
            _, off = _dns_read_name(data, off)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10]); off += 10
            if rtype == 12:
                target, _ = _dns_read_name(data, off)
                return target.rstrip(".")
            off += rdlen
    except Exception: pass
    return ""

def port_hint(open_ports):
    for p in sorted(open_ports):
        if p in PORT_HINTS: return PORT_HINTS[p]
    return ""

def load_known_devices():
    try:
        with open(KNOWN_DEVICES_FILE, encoding="utf-8") as f: return json.load(f)
    except (OSError, ValueError): return {}

# ----- تحذيرات أمنية لمنافذ معروفة بالخطورة إذا كانت مفتوحة -----
RISKY_PORTS = {
    21: "FTP (نقل ملفات بدون تشفير)",
    23: "Telnet (دخول بدون تشفير، خطر كبير)",
    110: "POP3 (بريد بدون تشفير)",
    139: "NetBIOS (مشاركة ملفات قديمة)",
    143: "IMAP (بريد بدون تشفير)",
    445: "SMB (مشاركة ملفات، خطر إذا مكشوف)",
    1433: "MSSQL (قاعدة بيانات)",
    2375: "Docker API بدون تشفير (خطر كبير)",
    3306: "MySQL (قاعدة بيانات)",
    3389: "RDP (سطح مكتب بعيد)",
    5432: "PostgreSQL (قاعدة بيانات)",
    5900: "VNC (تحكم عن بعد)",
    6379: "Redis (غالبًا بدون كلمة سر)",
    9200: "Elasticsearch (غالبًا بدون حماية)",
    27017: "MongoDB (غالبًا بدون حماية)",
}

def risk_warnings(open_ports, ip):
    out = [f"{p} {RISKY_PORTS[p]}" for p in sorted(open_ports) if p in RISKY_PORTS]
    if (open_ports and (80 in open_ports or 443 in open_ports)
            and (ip.endswith(".1") or ip.endswith(".254"))):
        out.append("صفحة إدارة الراوتر مكشوفة على الشبكة (تأكد أنها محمية بكلمة سر)")
    return out

# ----- أسماء إضافية: NetBIOS (أجهزة ويندوز) و SSDP/UPnP (تلفزيون، طابعات...) -----
def netbios_name(ip, timeout=0.8):
    """NBSTAT query (UDP 137): Windows answers with its computer name."""
    enc = b"".join(bytes([0x41 + (b >> 4), 0x41 + (b & 0x0F)]) for b in b"*" + b"\x00" * 15)
    query = (struct.pack(">HHHHHH", random.randint(0, 0xFFFF), 0, 1, 0, 0, 0)
             + b"\x20" + enc + b"\x00" + struct.pack(">HH", 0x21, 1))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(query, (ip, 137))
        data, _ = s.recvfrom(1024)
    except OSError:
        return ""
    finally:
        s.close()
    try:
        off = 12
        off += 2 if data[off] & 0xC0 == 0xC0 else 34   # اسم الإجابة
        off += 10                                       # type, class, ttl, rdlength
        for _ in range(data[off]):
            off += 1
            nm = data[off:off + 15].decode("ascii", "replace").strip()
            suffix = data[off + 15]
            flags = struct.unpack(">H", data[off + 16:off + 18])[0]
            off += 18
            if suffix == 0x00 and not (flags & 0x8000) and nm:  # اسم الجهاز الفردي
                return nm
    except Exception: pass
    return ""

def ssdp_discover(timeout=2.0):
    """One multicast M-SEARCH; returns {ip: SERVER header} for devices that answer."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n").encode()
    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.settimeout(0.4)
        for _ in range(2): s.sendto(msg, ("239.255.255.250", 1900))
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try: data, (ip, _) = s.recvfrom(4096)
            except socket.timeout: continue
            except OSError: break
            m = re.search(r"^SERVER:\s*(.+)$", data.decode("utf-8", "replace"), re.I | re.M)
            if ip not in found and m: found[ip] = m.group(1).strip()[:40]
    except OSError: pass
    finally: s.close()
    return found

# ----- سجل الأجهزة بين الفحوصات (يتحدّث فقط عند اختيار حفظ النتائج) -----
HISTORY_FILE = "benscan_history.json"

def load_history():
    try:
        with open(HISTORY_FILE, encoding="utf-8") as f: return json.load(f)
    except (OSError, ValueError): return {}

def save_history(rows):
    hist = load_history()
    today = time.strftime("%Y-%m-%d")
    for r in rows:
        key = r["mac"] or ("ip:" + r["ip"])
        h = hist.get(key, {"first_seen": today})
        h.update({"ip": r["ip"], "name": r["name"], "last_seen": today})
        hist[key] = h
    atomic_write_file(HISTORY_FILE, lambda f: f.write(json.dumps(hist, ensure_ascii=False, indent=2)))

def lan_inventory(ips, icmp_ok, all_results, responded=()):
    """Build one row per IP. LIVE = answered in this scan (ICMP, or TCP open/RST).
    STALE = only present in the ARP cache, no answer now (device probably gone)."""
    arp = read_arp_table()
    resp_set = set(responded)
    upnp = ssdp_discover()
    seen = {}
    for r in all_results or []:
        d = seen.setdefault(r["ip"], {"open": set(), "responded": False})
        if r["state"] == "open": d["open"].add(r["port"]); d["responded"] = True
        elif r["state"] == "closed": d["responded"] = True
    def _res(fut):
        try: return fut.result(timeout=3) or ""
        except Exception: return ""
    with ThreadPoolExecutor(max_workers=max(1, min(64, len(ips)))) as ex:
        f_rdns = {ip: ex.submit(reverse_dns, ip) for ip in ips}
        f_mdns = {ip: ex.submit(mdns_reverse_name, ip) for ip in ips}
        f_nb = {ip: ex.submit(netbios_name, ip) for ip in ips}
        names = {ip: (_res(f_rdns[ip]), _res(f_mdns[ip]), _res(f_nb[ip])) for ip in ips}
    known = load_known_devices()
    history = load_history()
    rows = []
    for ip in ips:
        d = seen.get(ip, {"open": set(), "responded": False})
        live = bool(icmp_ok.get(ip)) or d["responded"] or ip in resp_set
        mac = arp.get(ip, "")
        if not live and not mac: continue
        if not mac: known_tag = "-"
        elif mac in known: known_tag = "✓ " + str(known[mac])
        else: known_tag = "NEW"
        rdns, mname, nbname = names[ip]
        name = rdns or mname or nbname or (("UPnP: " + upnp[ip]) if ip in upnp else "")
        key = mac or ("ip:" + ip)
        if not history: first_seen = ""            # ما فماش سجل سابق
        else: first_seen = history[key]["first_seen"] if key in history else "جديد"
        rows.append({"ip": ip, "status": "LIVE" if live else "ARP", "mac": mac,
                     "vendor": mac_vendor(mac), "name": name, "known": known_tag,
                     "guess": port_hint(d["open"]), "random_mac": bool(mac) and is_random_mac(mac),
                     "ports": ",".join(str(p) for p in sorted(d["open"])),
                     "risks": "; ".join(risk_warnings(d["open"], ip)), "first_seen": first_seen})
    return rows

def arp_sweep(ips, timeout=0.6, workers=64):
    """Trigger ARP resolution for EVERY IP in the range, including hosts that block
    ICMP and TCP. The OS sends an ARP request before any TCP connect, so devices that
    answer ARP appear in the neighbour table afterwards (read_arp_table)."""
    def _touch(ip):
        try:
            with socket.create_connection((ip, 80), timeout=timeout): pass
        except OSError: pass
    if not ips: return
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ips)))) as ex:
        list(ex.map(_touch, ips))
    time.sleep(1.0)

def print_lan_inventory(rows):
    print("\n" + "=" * 100)
    print(f"{C_BOLD}[*] جرد الأجهزة على الشبكة: {len(rows)} جهاز{C_RESET}")
    print("=" * 100)
    print(f"{'IP':<16}{'الحالة':<8}{'MAC':<18}{'الشركة':<16}{'الاسم':<26}{'معروف؟':<16}{'نوع مقترح'}")
    for r in rows:
        color = C_GREEN if r["status"] == "LIVE" else C_YELLOW
        rnd = " [MAC عشوائي]" if r["random_mac"] else ""
        print(f"{color}{r['ip']:<16}{r['status']:<8}{(r['mac'] or '-'):<18}{(r['vendor'] or '-')[:15]:<16}"
              f"{(r['name'] or '-')[:25]:<26}{r['known']:<16}{(r['guess'] or '-')}{rnd}{C_RESET}")
    print("=" * 100)
    print("  LIVE = رد على ping أو TCP  |  ARP = رد على طلب ARP (موجود، حتى لو يمنع ping)")
    warn = [r for r in rows if r.get("risks")]
    if warn:
        print(f"{C_BOLD}⚠ تحذيرات أمنية:{C_RESET}")
        for r in warn: print(f"{C_YELLOW}  {r['ip']}: {r['risks']}{C_RESET}")
    new = [r for r in rows if r.get("first_seen") == "جديد"]
    if new: print(f"  جديد منذ آخر حفظ: {len(new)} جهاز (لم يظهر في السجل المحفوظ)")

def finish_lan_inventory(rows, base, ask=True):
    print_lan_inventory(rows)
    if not ask: return
    new = [r for r in rows if r["known"] == "NEW"]
    if new and ask_yes_no(f"حفظ {len(new)} جهاز جديد كمعروف (تقدر تبدّل الأسماء بعدين في {KNOWN_DEVICES_FILE})؟", False):
        db = load_known_devices()
        for r in new: db[r["mac"]] = r["name"] or r["vendor"] or r["ip"]
        try:
            atomic_write_file(KNOWN_DEVICES_FILE, lambda f: f.write(json.dumps(db, ensure_ascii=False, indent=2)))
            print(f"[*] تم الحفظ: {KNOWN_DEVICES_FILE}")
        except Exception as e: print(f"[!] {e}")
    if rows:
        try:
            save_history(rows)
            print(f"[*] تم تحديث سجل الأجهزة: {HISTORY_FILE}")
        except Exception as e: print(f"[!] سجل الأجهزة: {e}")
    if rows and ask_yes_no("حفظ الجدول كـ CSV و JSON؟", True):
        cols = ["ip", "status", "mac", "vendor", "name", "known", "guess", "random_mac", "ports", "risks", "first_seen"]
        def _csv(f):
            w = csv.DictWriter(f, fieldnames=cols); w.writeheader()
            for r in rows: w.writerow({k: r[k] for k in cols})
        try:
            atomic_write_file(f"{base}.lan.csv", _csv, newline="")
            atomic_write_file(f"{base}.lan.json", lambda f: f.write(json.dumps(rows, ensure_ascii=False, indent=2)))
            print(f"[*] تم الحفظ: {base}.lan.csv و {base}.lan.json")
        except Exception as e: print(f"[!] {e}")

# ===================== CIDR flow =====================
def run_cidr_flow(args, features):
    spec = args.cidr or ""
    if not spec:
        print("\n[*] فحص نطاق IP/CIDR (LAN)")
        print("  أمثلة: 192.168.1.0/24  |  192.168.10.1-192.168.50.254")
        spec = input("النطاق: ").strip()
    if not spec:
        print("[!] لا نطاق. إنهاء."); return
    ips, err = parse_ip_range(spec)
    if err:
        if err.startswith("PUBLIC"):
            print(f"[!] {err}")
            if ask_yes_no("متابعة رغم أن النطاق عام (تحذير: قد يكون غير مصرح)؟", False):
                # force allow
                if "/" in spec:
                    net = ipaddress.ip_network(spec, strict=False)
                    ips = [str(x) for x in net.hosts()]
                else:
                    a, b = spec.split("-", 1)
                    ips = [str(ipaddress.ip_address(i)) for i in range(int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b)) + 1)]
            else:
                return
        else:
            print(f"[!] {err}"); return
    if not ips:
        print("[!] لا عناوين في النطاق."); return
    print(f"[*] عدد عناوين IP: {len(ips)} (أول: {ips[0]}, آخر: {ips[-1]})")
    if len(ips) > 256:
        print(f"  [!] تحذير: نطاق كبير ({len(ips)} عنوان). قد يستغرق وقتًا.")
        if not ask_yes_no("متابعة؟", False): return

    # Ask ports
    ports = ask_ports_special(network=True)
    # Ping (optional) → filter alive
    alive = ips
    icmp_ok = {}
    if features.get("ping") or args.ping:
        print(f"\n[*] ICMP ping لـ {len(ips)} عنوان (موازي)...")
        def do_ping(ip):
            ok, rtt = icmp_ping(ip, timeout=1.0)
            return ip, ok, rtt
        alive_list = []
        with ThreadPoolExecutor(max_workers=min(64, max(1, len(ips)))) as ex:
            for ip, ok, rtt in ex.map(do_ping, ips):
                icmp_ok[ip] = bool(ok)
                if ok: alive_list.append(ip)
        print(f"    -> حيّ: {len(alive_list)} / {len(ips)}")
        if not alive_list:
            print("[!] لا أجهزة ترد على ICMP. سيتم فحص الكل عبر TCP.")
            alive = ips
        else:
            alive = alive_list

    # WHOIS sample for alive hosts
    whois_map = {}
    if features.get("whois") or args.whois:
        print("\n[*] WHOIS/ASN (عينة من أول 10 أجهزة)...")
        for ip in alive[:10]:
            w = whois_lookup(ip)
            if w: whois_map[ip] = w

    # ARP sweep over the WHOLE range (not just ping-alive hosts), so devices that
    # block ICMP/TCP still show up in the neighbour table.
    print(f"\n[*] تحديث جدول ARP لـ {len(ips)} عنوان (حتى اللي تمنع ping)...", flush=True)
    arp_sweep(ips)

    # Phase 1: ports only
    targets_ips = [(ip, ip) for ip in alive]
    host_ips = {ip: [ip] for ip in alive}
    print(f"\n[*] Phase 1: TCP state sweep لـ {len(alive)} جهاز على {len(ports)} منفذ ...", flush=True)
    t_p1 = time.monotonic()
    open_map, counters, all_results = phase1_tcp_sweep(        targets_ips, ports, args.timeout or 1.0, args.workers or 64, 1, collect_all=True    )
    print(f"[*] انتهت في {int(time.monotonic()-t_p1)}ث | open={counters['open']} closed={counters['closed']} filtered={counters['filtered']}")
    # كشف الـ catch-all على مستوى الجهاز (مثل وضع المنافذ): نتائج 'مفتوح' عليهم غير موثوقة
    suspect = detect_port_catchall(targets_ips, args.timeout or 1.0, args.workers or 64)
    if suspect:
        print(f"  [!] {len(suspect)} جهاز يقبل كل المنافذ (catch-all)، نتائجهم مستبعدة من المنافذ المفتوحة:")
        for h in sorted(suspect)[:20]: print(f"        - {h}")
        for r in all_results or []:
            if r["host"] in suspect and r["state"] == "open":
                r["state"] = "catchall"
                counters["open"] -= 1
                counters["catchall"] = counters.get("catchall", 0) + 1
    lan_rows = lan_inventory(ips, icmp_ok, all_results, counters.get("responded_ips", []))
    base = safe_filename(spec.replace("/", "_"))
    print_ports_only_results(all_results, alive, host_ips, whois_map)
    # سؤال واحد للحفظ بدل ثلاثة أسئلة متكررة؛ بعده تأتي الخيارات التفصيلية
    if ask_yes_no("حفظ نتائج هذا الفحص (جدول الأجهزة + المنافذ) في ملفات؟", True):
        finish_lan_inventory(lan_rows, base, ask=True)
        save_ports_only(base, all_results, ask=True)
    else:
        print("[*] لم يتم حفظ أي ملف.")

    # Phase 2 (اختياري): DNS/Follow/CDN/Tech/WHOIS على المنافذ المفتوحة (من الإصدار الفرنسي)
    open_map_p2 = {(r["host"], r["port"]): {"tcp_ms": r["tcp_ms"], "ip": r["ip"]} for r in (all_results or []) if r.get("state") == "open"}
    if open_map_p2 and ask_yes_no("Lancer Phase 2 (DNS/Follow/CDN/Tech/WHOIS) ?", False):
        features2 = ask_features(allow_back=True)
        methods2 = ask_methods_menu(allow_back=True)
        run_phase2_and_diagnostics(alive, spec, open_map_p2, args.timeout or 1.0, args.workers or 64, methods2, features2, args)



def run_ports_only_flow(args):
    target = (args.target or "").strip().lower().rstrip(".")
    file_path = args.file
    if not target and not file_path:
        while True:
            print(f"\n{tr('ports_only_hdr')}\n  1) {tr('ports_only_1')}\n  2) {tr('ports_only_2')}\n  3) {tr('ports_only_3')}\n  4) {tr('back_opt')}")
            ch = input("Choix [1] (b=retour) : ").strip().lower()
            if ch in ("4",) or is_back_input(ch):
                print(tr("back_msg"))
                return
            if ch == "2":
                file_path = ask_file_smart(".txt", "ملفات النطاقات/IPs (.txt)")
                break
            elif ch == "3":
                spec = input(tr("ask_cidr")).strip()
                if not spec or is_back_input(spec):
                    continue
                args.cidr = spec
                run_cidr_flow(args, {"ping": args.ping, "whois": args.whois})
                return
            else:
                try:
                    target = ask_domain(allow_back=True)
                    break
                except BackNavigation:
                    continue
    hosts = sorted(load_domains_from_file(file_path, None)) if file_path else [target]
    base_name = os.path.splitext(os.path.basename(file_path))[0] if file_path else target
    targets_ips, host_ips = [], {}
    for h in hosts:
        ips = list(resolve(h)) or ([h] if is_ip(h) else [])
        if ips: host_ips[h] = ips; targets_ips.append((h, ips[0]))
    if not targets_ips: print("[!] Aucune cible."); return
    profile_key = args.profile if args.profile in PROFILES else ask_profile(allow_back=True)
    custom_t = custom_w = None
    if profile_key == "custom": custom_t, custom_w = ask_custom_profile()
    if profile_key == "auto": profile_key = pick_profile_auto(targets_ips[0][1])
    scan_params = resolve_scan_params(args, profile_key, custom_t, custom_w)
    if not scan_params: return
    timeout, workers, retries = scan_params
    ports = ask_ports_special()
    open_map, counters, all_results = phase1_tcp_sweep(targets_ips, ports, timeout, workers, retries, collect_all=True)
    print_ports_only_results(all_results, hosts, host_ips)
    save_ports_only(base_name, all_results, ask=True)
    if open_map and ask_yes_no("Lancer Phase 2 (DNS/Follow/CDN/Tech/WHOIS) ?", True):
        features = ask_features()
        methods = ask_methods_menu()
        run_phase2_and_diagnostics(hosts, hosts[0] if hosts else "", open_map, timeout, workers, methods, features, args)

# ===================== المرحلة الثانية + التشخيص + الحفظ =====================
def run_phase2_and_diagnostics(ordered, domain, open_map, timeout, workers, methods, features, args):
    print("\n" + "=" * 46)
    print(f"{C_BOLD}[*] Phase 2 & diagnostics (HTTP/TLS/Banner){C_RESET}")
    print("=" * 46)

    unique_ips = []
    host_ips = {}
    for h in ordered:
        ips = list(_resolve_or_pre(h))
        if ips:
            host_ips[h] = ips
            if ips[0] not in unique_ips:
                unique_ips.append(ips[0])

    # DNS diagnostics
    if features.get("dns"):
        print("\n[DNS]")
        for h in ordered[:10]:
            d = dns_diag(h)
            parts = []
            if d["A"]: parts.append("A=" + ",".join(d["A"][:3]))
            if d["AAAA"]: parts.append("AAAA=" + ",".join(d["AAAA"][:2]))
            if d["CNAME"]: parts.append("CNAME=" + d["CNAME"])
            if d["TXT"]: parts.append(f"TXT={len(d['TXT'])}")
            print(f"  {h}: " + (" | ".join(parts) if parts else "NO_RECORD"))

    # WHOIS / ASN diagnostics
    whois_map = {}
    if features.get("whois"):
        print("\n[WHOIS]")
        for ip in unique_ips[:10]:
            w = whois_lookup(ip)
            if w:
                whois_map[ip] = w
                print(f"  {ip}: {w.get('asn','')} {w.get('org','')} | {w.get('country','')}/{w.get('city','')}")

    # Phase 2: Full HTTP / TLS / Banner / Proxy / Tech probe
    results = []
    open_items = sorted(open_map.items(), key=lambda x: (x[0][0], x[0][1]))
    if not open_items:
        print("\n[*] Aucun port ouvert pour la Phase 2.")
    else:
        print(f"\n[*] Analyse approfondie de {len(open_items)} port(s) ouvert(s)...")
        def _do_probe(item):
            (host, port), meta = item
            ips = host_ips.get(host) or ([meta["ip"]] if meta.get("ip") else [])
            return probe_port_full(host, ips, port, timeout, domain or host, methods=methods, features=features, ip_override=meta.get("ip"))

        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(open_items), 32))) as ex:
            futs = [ex.submit(_do_probe, it) for it in open_items]
            for fut in as_completed(futs):
                try:
                    res = fut.result()
                    if res:
                        results.append(res)
                except Exception:
                    pass

        results.sort(key=lambda r: (r["host"], r["port"]))
        cur_host = None
        print("\n" + "-" * 46)
        for r in results:
            if r["host"] != cur_host:
                cur_host = r["host"]
                print(f"\n{C_BOLD}[{cur_host}] ({r['ip']}){C_RESET}")
            print("  " + format_result_line(r, use_color=USE_COLOR))
            if r.get("subresources"):
                ok_sub = sum(1 for s in r["subresources"] if s.get("ok"))
                print(f"    ↳ subresources: {ok_sub}/{len(r['subresources'])} OK")

    # UDP/QUIC probe
    if features.get("quic"):
        print("\n[UDP/QUIC :443]")
        for ip in unique_ips[:5]:
            ok_q, qms, qbytes, qmsg = udp_quic_probe(ip, 443, timeout=min(timeout, 2.5))
            print(f"  {ip}:443 -> {qmsg} ({fmt_ms(qms)}, {qbytes}B)")

    # Discovered SANs
    with SANS_LOCK:
        extra_sans = sorted(SANS_SINK)
    if extra_sans:
        print(f"\n[SANs détectés] : {len(extra_sans)} -> {', '.join(extra_sans[:8])}")

    # Save results (JSON/CSV)
    base = safe_filename(domain or (ordered[0] if ordered else "scan"))
    save_json = args.json
    save_csv = args.csv
    if results and not (save_json or save_csv):
        if ask_yes_no("Enregistrer les résultats (JSON / CSV) ?", False):
            save_json = True
            save_csv = True
    if results and save_json:
        jpath = f"{base}.benscan.json"
        try:
            atomic_write_file(jpath, lambda f: json.dump(results, f, ensure_ascii=False, indent=2))
            print(f"[*] JSON -> {jpath}")
        except Exception as e:
            print(f"[!] Échec sauvegarde JSON : {e}")
    if results and save_csv:
        cpath = f"{base}.benscan.csv"
        cols = ["host","ip","port","scheme","class","status_code","server","cdn","tech","auth","tls_version","tcp_ms","http_ms","title","location"]
        def _write_csv(f):
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            for r in results:
                w.writerow({k: r.get(k, "") for k in cols})
        try:
            atomic_write_file(cpath, _write_csv, newline="")
            print(f"[*] CSV  -> {cpath}")
        except Exception as e:
            print(f"[!] Échec sauvegarde CSV : {e}")

    if results:
        cdns = sorted({r["cdn"] for r in results if r.get("cdn")})
        redirs = [f":{r['port']}->{r['redirected_to']}" for r in results if r.get("redirected_to")]
        if cdns:
            print(f"[CDN] {', '.join(cdns)}")
        if redirs:
            print(f"[FOLLOW] {', '.join(redirs[:6])}")
    print("\n" + "=" * 46)
    print(f"[*] Terminé : {len(results)} service(s) analysé(s) sur {len(open_items)} port(s) ouvert(s).")
    print("=" * 46)

# ===================== main =====================
def run_scan_session(args, mode, target, file_path):
    try:
        _run_scan_session_inner(args, mode, target, file_path)
    except BackNavigation:
        print(tr("back_msg"))
        return

def _run_scan_session_inner(args, mode, target, file_path):
    global COMPACT
    if mode == "ports_only":
        run_ports_only_flow(args); return
    if mode == "cidr":
        run_cidr_flow(args, {"ping": True, "whois": True}); return
    if mode == "file" and not file_path:
        file_path = ask_file_smart(".txt", "ملفات النطاقات/IPs (.txt)")
        if not file_path: return
        target = input("Domaine principal (Entrée=auto) : ").strip().lower().rstrip(".")
    elif mode != "file" and not target:
        target = ask_domain()

    methods = list(SUPPORTED_METHODS) if (args.methods and args.methods.upper() == "ALL") else (
        [m.strip().upper() for m in args.methods.split(",") if m.strip().upper() in SUPPORTED_METHODS] if args.methods else ask_methods_menu()
    ) or ["GET"]

    cli_features_set = (args.follow or args.dns or args.subresources or args.quic or args.compact or args.tech or args.whois)
    features = {
        "follow": args.follow, "dns": args.dns, "subresources": args.subresources,
        "subresources_allhosts": args.subresources_allhosts, "quic": args.quic,
        "tech": True, "whois": True, "ping": args.ping, "compact": args.compact, "resume": True
    } if cli_features_set else ask_features()

    COMPACT = bool(features.get("compact"))

    profile_key = args.profile if args.profile in PROFILES else ask_profile()
    custom_t = custom_w = None
    if profile_key == "custom":
        custom_t, custom_w = ask_custom_profile()

    if mode == "single":
        ordered = [target]; domain = target if not is_ip(target) else ""
    elif mode == "file":
        domain = target
        ordered = sorted(load_domains_from_file(file_path, domain or None))
    else:
        domain = target
        subs = {target} if is_ip(target) else (run_passive(domain, workers=6) | {domain})
        ordered = sorted(subs)

    if not ordered:
        print("[!] Aucune cible à scanner."); return

    if profile_key == "auto":
        ip0 = ordered[0] if is_ip(ordered[0]) else (resolve(ordered[0])[0] if resolve(ordered[0]) else None)
        profile_key = pick_profile_auto(ip0) if ip0 else "wifi"

    scan_params = resolve_scan_params(args, profile_key, custom_t, custom_w)
    if not scan_params: return
    timeout, workers, retries = scan_params
    ports = ask_ports_special()

    targets_ips = [(h, (resolve(h) or (h,))[0]) for h in ordered]

    # ICMP ping pre-check
    if features.get("ping"):
        print("\n[ICMP Ping]")
        for h, ip in targets_ips[:10]:
            ok_p, rtt = icmp_ping(ip, 1.0)
            print(f"  {h} ({ip}): {'ALIVE ' + str(rtt) + 'ms' if ok_p else 'NO_PING'}")

    # Resume state
    state_path = state_file_for(domain or ordered[0]) if features.get("resume") else None
    state_obj = {"target": domain or ordered[0], "ports": ports} if state_path else None

    open_map, counters, _ = phase1_tcp_sweep(
        targets_ips, ports, timeout, workers, retries,
        state_path=state_path, state_obj=state_obj, features=features
    )
    print(f"[*] Phase 1 done: open={counters['open']} closed={counters['closed']} filtered={counters['filtered']}")

    # Run Phase 2 + all enabled diagnostics
    run_phase2_and_diagnostics(ordered, domain, open_map, timeout, workers, methods, features, args)

def main():
    global USE_COLOR
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("target", nargs="?", default=None)
    ap.add_argument("--file", default=None)
    ap.add_argument("--ports", default=None)
    ap.add_argument("--ports-file", default=None)
    ap.add_argument("--cidr", default=None)
    ap.add_argument("--words-file", default=None)
    ap.add_argument("--timeout", type=float, default=None)
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--profile", default=None)
    ap.add_argument("--max-subs", type=int, default=None)
    ap.add_argument("--no-brute", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--csv", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--compact", action="store_true")
    ap.add_argument("--keep-noise", action="store_true")
    ap.add_argument("--ws", action="store_true")
    ap.add_argument("--methods", default=None)
    ap.add_argument("--follow", action="store_true")
    ap.add_argument("--dns", action="store_true")
    ap.add_argument("--subresources", action="store_true")
    ap.add_argument("--subresources-allhosts", action="store_true")
    ap.add_argument("--quic", action="store_true")
    ap.add_argument("--tech", action="store_true")
    ap.add_argument("--whois", action="store_true")
    ap.add_argument("--ping", action="store_true")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--ports-only", action="store_true")
    ap.add_argument("--allow-public", action="store_true")
    ap.add_argument("--lang", choices=["fr", "ar", "both"], default=None)
    args, _ = ap.parse_known_args()

    if args.no_color:
        USE_COLOR = False
        for g in ("C_RESET","C_GREEN","C_YELLOW","C_RED","C_CYAN","C_BOLD"): globals()[g] = ""
    if args.ports_only: run_ports_only_flow(args); return
    if args.cidr: run_cidr_flow(args, {"ping": args.ping, "whois": args.whois}); return

    target = (args.target or "").strip().lower().rstrip(".")
    file_path = args.file
    if target or file_path:
        mode = "file" if file_path else "single"
        run_scan_session(args, mode, target, file_path)
        return

    # Interactive main menu loop so "Back" from Quick Probe returns here
    prompt_top_language_bar(args.lang)

    while True:
        mode = ask_mode()
        if mode == "__lang_changed__":
            continue
        if mode == "exit":
            print(tr("closing"))
            break
        if mode == "quick_probe":
            run_quick_probe_window()
            continue
        run_scan_session(args, mode, "", None)


# ===================== الواجهة (Flask) =====================
#!/usr/bin/env python3
"""
benScan Web v6 (مدمج)
- الواجهة العصرية (داكنة، بطاقات، تبويبات، تحديث مباشر، PWA) من واجهة v5
- مسار الدومين الكامل من واجهة app.py: فحص بلا إنترنت، حفظ/تحميل ملف IP، "حل IP فقط"،
  وقفات بين المراحل، قائمة الامتدادات (يخدم / ما يخدمش / أسماء مولّدة مخفية)
- فحص الشبكة المحلية: أجهزة (ARP/أسماء/ping/MAC) + جدول LAN مع تحذيرات المنافذ
- فحص سريع (PROBE) وسجل محفوظ (SQLite) اختياري
المحرك الوحيد: benscan.py
"""

import io
import os
import re
import sqlite3
import threading
import uuid

from flask import Flask, Response, jsonify, redirect, request, url_for

import sys as _sys
bs = _sys.modules[__name__]  # الدوال والثوابت من نفس الملف

app = Flask(__name__)

JOBS = {}
JOBS_LOCK = threading.Lock()
MAX_JOBS = 20
MAX_HOSTS = 1024
CHECKPOINT_TIMEOUT = 1800
DB_PATH = os.environ.get("BENSCAN_DB", "benscan_history.db")


# ===================== SQLite (سجل اختياري) =====================
def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY, created_at TEXT, mode TEXT, target TEXT,
                ports_spec TEXT, open_count INTEGER, total_services INTEGER, summary_json TEXT)"""
        )
        conn.commit()


def save_scan_summary(job):
    init_db()
    summary = {
        "status": job.get("status"),
        "counters": job.get("counters", {}),
        "open_ports": job.get("open_list", [])[:200],
        "services": [
            {k: r.get(k) for k in ("host", "ip", "port", "class", "status_code", "server", "title", "cdn", "tech", "tls_version")}
            for r in (job.get("results") or [])[:100]
        ],
    }
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO scans (id, created_at, mode, target, ports_spec, open_count, total_services, summary_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (job["id"], job["created_at"], job["mode"], job["target"], job["ports_spec"],
             len(job.get("open_list", [])), len(job.get("results", [])),
             json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()


def list_saved_scans(limit=50):
    if not os.path.isfile(DB_PATH):
        return []
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, created_at, mode, target, ports_spec, open_count, total_services FROM scans "
            "ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def delete_saved_scan(scan_id):
    if not os.path.isfile(DB_PATH):
        return
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()


# ===================== مساعدات =====================
def esc(s):
    return (str(s if s is not None else "")
            .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


def pick_ports(preset, custom):
    if preset == "25":
        return list(bs.COMMON_25)
    if preset == "100":
        return list(bs.TOP100_PORTS)
    if preset == "all":
        return list(range(1, 65536))
    if preset == "custom" and custom:
        parsed, _bad = bs.parse_ports_spec(custom, default_list=bs.AUTO_PORTS)
        return list(parsed or bs.AUTO_PORTS)
    return list(bs.AUTO_PORTS)


def pick_timing(profile, timeout_v, workers_v):
    p = bs.PROFILES.get(profile) or {}
    t = p.get("timeout") or 2.0
    w = p.get("workers") or 48
    r = p.get("retries", 1)
    try:
        t = float(timeout_v) if timeout_v else t
    except ValueError:
        pass
    try:
        w = int(workers_v) if workers_v else w
    except ValueError:
        pass
    w = max(1, min(int(w), PHONE_MAX_WORKERS))
    return t, w, r


def device_names(ips):
    def one(ip):
        name = ""
        try:
            name = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass
        if not name:
            name = bs.netbios_name(ip, timeout=0.8)
        if not name:
            name = bs.mdns_reverse_name(ip, timeout=0.8)
        return ip, name
    if not ips:
        return {}
    with ThreadPoolExecutor(max_workers=max(1, min(64, len(ips)))) as ex:
        return dict(ex.map(one, ips))


# ===================== مهمة الفحص (في الخلفية) =====================
def _build_result_sets(job):
    """Separate resolved domains from IP scan targets without mixing their exports."""
    works = job.get("subs_works") or []
    success_domains = []
    for item in works:
        parts = str(item).split()
        host = parts[0] if parts else ""
        ip = parts[1] if len(parts) > 1 else ""
        if host:
            success_domains.append({"domain": host, "ip": ip, "dns_status": "resolved"})
    failed_domains = [{"domain": str(x), "reason": "DNS unresolved"} for x in (job.get("subs_dead") or [])]
    scan_ips = sorted(set(str(x) for x in (job.get("scan_ips") or []) if x))
    open_by_ip = {}
    for entry in (job.get("open_list") or []):
        if not isinstance(entry, dict):
            continue
        ip = str(entry.get("ip") or entry.get("host") or "").strip()
        if not ip:
            continue
        try:
            port = int(entry.get("port"))
        except (TypeError, ValueError):
            port = None
        ports = open_by_ip.setdefault(ip, set())
        if port is not None and 1 <= port <= 65535:
            ports.add(port)
    successful_ips = [{"ip": ip, "open_ports": sorted(open_by_ip[ip])}
                      for ip in scan_ips if ip in open_by_ip]
    failed_ips = [{"ip": ip, "reason": "No open TCP ports found in selected scan"}
                  for ip in scan_ips if ip not in open_by_ip]
    http_hosts = {str(x.get("host") or "") for x in (job.get("results") or [])}
    for item in success_domains:
        item["http_status"] = "responded" if item["domain"] in http_hosts else "not confirmed"
    job["successful_domains"] = success_domains
    job["failed_domains"] = failed_domains
    job["successful_ips"] = successful_ips
    job["failed_ips"] = failed_ips


def _public(job, compact=False):
    """نسخة عامة للمهمة. compact يحدّ حجم بيانات الواجهة فقط؛ التصدير يبقى كاملاً."""
    _build_result_sets(job)
    keys = ("id", "created_at", "mode", "target", "status", "stage", "stages", "stage_timings", "pct", "waiting",
            "decision", "logs", "subs_works", "subs_dead", "subs_junk", "subs_total", "ips_ready",
            "ips_count", "open_list", "results", "lan_rows", "counters", "dns", "error", "ports_spec",
            "source_stats", "features_summary", "successful_domains", "failed_domains", "successful_ips", "failed_ips")
    data = {k: job.get(k) for k in keys}
    if compact:
        # لا نرسل آلاف الصفوف للمتصفح دفعة واحدة؛ ملفات التصدير تبقى كاملة.
        limits = {"logs": 60, "subs_works": 40, "subs_dead": 40, "subs_junk": 40,
                  "open_list": 40, "results": 30, "lan_rows": 30,
                  "successful_domains": 40, "failed_domains": 40,
                  "successful_ips": 40, "failed_ips": 40}
        data["display_totals"] = {}
        for key, limit in limits.items():
            values = data.get(key) or []
            data["display_totals"][key] = len(values)
            if len(values) > limit:
                data[key] = values[:limit]
        data["display_limited"] = any(data["display_totals"][k] > limits[k] for k in limits)
        # Also cap nested payloads: one result can contain many subresources.
        for row in data.get("results") or []:
            if isinstance(row, dict):
                if isinstance(row.get("subresources"), list):
                    row["subresources"] = row["subresources"][:3]
                if isinstance(row.get("redirect_chain"), list):
                    row["redirect_chain"] = row["redirect_chain"][:5]
    return data


def run_job(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if not job:
        return
    P = job["params"]

    def log(msg):
        with JOBS_LOCK:
            job["logs"].append(f"[{time.strftime('%H:%M:%S')}] {msg}")
            if len(job["logs"]) > 500:
                job["logs"] = job["logs"][-500:]

    def stage(name, pct=None):
        now_stage=time.monotonic()
        with JOBS_LOCK:
            prev=job.get("stage"); started=job.get("_stage_started")
            if prev and started: job.setdefault("stage_timings",[]).append({"stage":prev,"seconds":round(now_stage-started,2)})
            job["stages"].append(name); job["stage"]=name; job["_stage_started"]=now_stage; job["pct"]=pct
        log(f"▶ المرحلة {len(job['stages'])}: {name}")

    def setpct(v):
        with JOBS_LOCK:
            job["pct"] = v

    def checkpoint(title, force=False):
        """وقفة: الفحص ينتظر قرارك. بدون قرار خلال 30 دقيقة = وقف."""
        if not P["pause"] and not force:
            return True
        with JOBS_LOCK:
            job["waiting"] = True
            job["decision"] = title
            job["status"] = "waiting"
            job["action"] = None
            job["event"].clear()
        job["event"].wait(timeout=CHECKPOINT_TIMEOUT)
        with JOBS_LOCK:
            ok = job.get("action") == "continue"
            job["waiting"] = False
            job["decision"] = ""
            job["status"] = "running" if ok else "stopped"
        if not ok:
            log("خرجنا بطلبك.")
        return ok

    def finish(status):
        with JOBS_LOCK:
            started=job.get("_stage_started")
            if started and job.get("stage"):
                job.setdefault("stage_timings",[]).append({"stage":job["stage"],"seconds":round(time.monotonic()-started,2)})
                job["_stage_started"]=None
            job["status"] = status
            job["pct"] = 100 if status == "done" else job.get("pct")
        if status == "done" and P["save_history"]:
            try:
                save_scan_summary(job)
                log("تم حفظ ملخص الفحص في السجل (SQLite).")
            except Exception as e:
                log(f"فشل حفظ السجل: {e}")

    try:
        mode = P["mode"]
        target = P["target"]
        ports = P["ports"]
        tout, wk, rt = P["timeout"], P["workers"], P["retries"]
        feats = P["features"]
        methods = tuple(P["methods"])
        ms = P["max_subs"]
        keep = P["keep"]
        log(f"بدء الفحص: {mode} | {target} | منافذ={len(ports)}")
        if len(ports) > 5000:
            log("تحذير: عدد المنافذ كبير جداً، الفحص سيكون بطيئاً خاصة على الهاتف.")
        if mode in ("single","ports_only","domain") and not is_ip(target):
            stage("فحص DNS المبدئي")
            pool=ThreadPoolExecutor(max_workers=1); fut=pool.submit(resolve,target)
            try: preflight=fut.result(timeout=5.0)
            except Exception: preflight=(); fut.cancel()
            finally: pool.shutdown(wait=False,cancel_futures=True)
            if not preflight: raise ValueError(f"فشل حل DNS للهدف {target}؛ أوقفنا الفحص مبكراً.")
            log(f"DNS preflight: تم الحل إلى {len(preflight)} عنوان.")
        dom = ""
        tg = []
        ips_all = []
        names, whois_map, icmp_ok = {}, {}, {}
        cidr = False

        if mode in ("domain", "list"):
            if mode == "domain":
                if bs.is_ip(target):
                    raise ValueError("وضع الدومين يحتاج اسم دومين. للـIP استعمل single.")
                dom = target.lower().rstrip(".")
            else:
                dom = ""
            subs = set()
            if mode == "list":
                log("وضع القائمة: ما نستعملوش المصادر العامة ولا تجربة الكلمات، الفحص على الملف المرفوع فقط.")
            elif P["offline"]:
                log("وضع بدون إنترنت: تخطينا المصادر العامة والتجربة بالكلمات.")
            else:
                stage("المصادر العامة (passive)")
                try:
                    subs |= run_passive(dom, workers=6)
                    with JOBS_LOCK: job["source_stats"]=list(LAST_SOURCE_STATS)
                except Exception as e:
                    log(f"خطأ في المصادر العامة: {e}")
                    with JOBS_LOCK: job["source_stats"]=[{"source":"passive sources","status":"error","count":0,"error":str(e)[:120]}]
                log(f"المصادر العامة: {len(subs)} امتداد")
                words = list(bs.DEFAULT_WORDS)
                stage("تجربة كلمات شائعة", 0)
                wc = bs.wildcard_check(dom)
                for i, w in enumerate(words, 1):
                    setpct(round(i * 100 / len(words), 1))
                    h = f"{w}.{dom}"
                    ips = bs.resolve(h)
                    if not ips:
                        continue
                    if wc["has_wc"] and not wc["rotating"] and set(ips) <= wc["ips"]:
                        continue
                    if h not in subs:
                        subs.add(h)
            if P["ip_file"]:
                stage("تحميل ملف IP")
                try:
                    loaded = bs.load_domains_from_file(P["ip_file"], None)
                    nets_in = sorted(x for x in loaded if "/" in x)
                    loaded = {x for x in loaded if "/" not in x}
                    for n in nets_in:
                        try:
                            hosts = [str(h) for h in ipaddress.ip_network(n, strict=False).hosts()]
                        except ValueError:
                            log(f"شبكة غير صالحة تم تخطيها: {n}")
                            continue
                        if len(hosts) > MAX_HOSTS:
                            log(f"الشبكة {n} فيها {len(hosts)} عنوان والحد {MAX_HOSTS}، تم تخطيها.")
                            continue
                        loaded |= set(hosts)
                    subs |= loaded
                    log(f"ملف IP: {len(loaded)} هدف محمّل" + (f" (من {len(nets_in)} شبكة)" if nets_in else ""))
                    fp = P.get("file_ports") or []
                    if fp:
                        ports = sorted(set(ports) | set(fp))
                        log(f"منافذ من الملف: {fp}")
                except OSError as e:
                    log(f"خطأ في ملف IP: {e}")

            # أسماء مولّدة (أرقام طويلة مثل alt10331620): تتخبّى ولا تتفحص ولا تتحفظ
            junk = sorted(s for s in subs if re.search(r"\d{5,}", s))
            junk_set = set(junk)
            clean = sorted(s for s in subs if s not in junk_set)
            with JOBS_LOCK:
                job["subs_junk"] = junk
                job["subs_total"] = len(subs)

            if P["resolve_save"] or P["resolve_only"]:
                stage("حل IP وحفظه", 0)
                with ThreadPoolExecutor(max_workers=16) as ex:
                    for k, (s, ips_s) in enumerate(zip(clean, ex.map(bs.resolve, clean)), 1):
                        setpct(round(k * 100 / max(len(clean), 1), 1))
                        if ips_s:
                            bs.PRESOLVED[s] = ips_s[0]
                lines = [f"{s} {bs.PRESOLVED[s]}" for s in clean if s in bs.PRESOLVED]
                with JOBS_LOCK:
                    job["ips_text"] = "\n".join(lines) + "\n"
                    job["ips_ready"] = True
                    job["ips_count"] = len(lines)
                log(f"تم حفظ {len(lines)} سطر في ملف IP (تحميل من النتائج).")

            works, dead = [], []
            # حل الأسماء بالتوازي (16 في نفس الوقت) بدل واحد واحد، باش ما يتأخرش الفحص على DNS بطيء
            stage("حل الامتدادات", 0)
            pre_res = {}
            with ThreadPoolExecutor(max_workers=16) as ex:
                for k, (s, ips_s) in enumerate(zip(clean, ex.map(bs._resolve_or_pre, clean)), 1):
                    pre_res[s] = ips_s
                    setpct(round(k * 100 / max(len(clean), 1), 1))
            for s in clean:
                if len(tg) >= ms:
                    break
                ips = pre_res.get(s) or []
                if ips:
                    tg.append((s, ips[0]))
                    works.append(f"{s} {ips[0]}")
                    bs.PRESOLVED.setdefault(s, ips[0])
                else:
                    dead.append(s)
            with JOBS_LOCK:
                job["subs_works"] = works
                job["subs_dead"] = dead
            log(f"تم حلّه: {len(works)} | لم يُحلّ: {len(dead)} | مخفية: {len(junk)}")

            if P["resolve_only"]:
                log("وقفنا قبل الفحص. قطع الإنترنت، وبعدين شغّل بـ'ملف IP' + offline.")
                finish("done")
                return
            if feats.get("dns") and not P["offline"] and dom:
                d = bs.dns_diag(dom)
                with JOBS_LOCK:
                    job["dns"] = d
            if not checkpoint(f"الامتدادات جاهزة ({len(tg)} هدف). تبدأ الفحص ولا تخرج؟ "
                              f"إذا تبي تقطع الإنترنت، قطعو الآن وبعدين اضغط ابدأ الفحص", force=True):
                finish("stopped")
                return
            ips_all = [ip for _, ip in tg]

        elif mode == "cidr":
            cidr = True
            ips, err = bs.parse_ip_range(target)
            if err:
                raise ValueError(err)
            if len(ips) > MAX_HOSTS:
                raise ValueError(f"النطاق فيه {len(ips)} عنوان، والحد {MAX_HOSTS}. استعمل benscan من الطرفية.")
            ips_all = list(ips)
            tg = [(ip, ip) for ip in ips_all]
            ports = bs._cap_network_ports(ports)
            stage("أجهزة الشبكة")
            bs.arp_sweep(ips_all, timeout=min(tout, 0.8), workers=min(wk, 64))
            if feats.get("ping"):
                with ThreadPoolExecutor(max_workers=max(1, min(64, len(ips_all)))) as ex:
                    for ip, (ok, _rtt) in zip(ips_all, ex.map(lambda i: bs.icmp_ping(i, 1.0), ips_all)):
                        icmp_ok[ip] = bool(ok)
            names = device_names(ips_all)
            if feats.get("whois"):
                for ip in ips_all[:10]:
                    w = bs.whois_lookup(ip)
                    if w:
                        whois_map[ip] = w
            dom = ""

        else:  # single / ports_only
            r = list(bs.resolve(target)) or ([target] if bs.is_ip(target) else [])
            if not r:
                raise ValueError("تعذر حل العنوان (DNS)")
            tg = [(target, r[0])]
            ips_all = [r[0]]
            dom = "" if bs.is_ip(target) else target

        # Apply optional diagnostics consistently to single/domain/CIDR targets.
        if feats.get("dns") and not P["offline"] and mode not in ("domain", "list") and not bs.is_ip(target):
            stage("تشخيص DNS")
            try:
                with JOBS_LOCK:
                    job["dns"] = bs.dns_diag(target)
            except Exception as e:
                log(f"تعذر تشخيص DNS: {e}")
        if feats.get("whois"):
            stage("WHOIS / ASN")
            for ip_w in list(dict.fromkeys(ips_all))[:10]:
                try:
                    w = bs.whois_lookup(ip_w, timeout=min(tout + 2, 8))
                    if w:
                        whois_map[ip_w] = w
                except Exception as e:
                    log(f"WHOIS {ip_w}: {e}")
            with JOBS_LOCK:
                job["whois_map"] = whois_map

        with JOBS_LOCK:
            job["scan_ips"] = list(ips_all)
        stage("فحص المنافذ", 0)
        om, cnt, allr = bs.phase1_tcp_sweep(
            tg, ports, tout, wk, rt, collect_all=True,
            on_progress=lambda d, t: setpct(round(d * 100 / max(t, 1), 1)))
        counters = {k: v for k, v in cnt.items() if k != "responded_ips"}
        open_list = [{"host": h, "ip": m.get("ip", h), "port": p, "tcp_ms": m.get("tcp_ms")}
                     for (h, p), m in sorted(om.items())]
        # Normalize KPI values from the actual scan collections before publishing them.
        # This prevents the UI from showing zero when the open-port list contains entries.
        counters["open"] = len(open_list)
        counters["closed"] = int(cnt.get("closed", 0) or 0)
        counters["filtered"] = int(cnt.get("filtered", 0) or 0)
        counters["error"] = int(cnt.get("error", 0) or 0)
        counters["tested"] = sum(counters[k] for k in ("open", "closed", "filtered", "error"))
        counters["responded_ip_count"] = len(cnt.get("responded_ips", []) or [])
        with JOBS_LOCK:
            job["counters"] = counters
            job["open_list"] = open_list
            job["open_count"] = len(open_list)
            job["tested_count"] = counters["tested"]
        log(f"المنافذ: مفتوح={cnt.get('open', 0)} مغلق={cnt.get('closed', 0)} مفلتر={cnt.get('filtered', 0)}")

        if cidr:
            rows = bs.lan_inventory(ips_all, icmp_ok, allr, cnt.get("responded_ips", []))
            for r in rows:
                r["device"] = names.get(r["ip"], "")
                if whois_map.get(r["ip"]):
                    r["whois"] = str(whois_map[r["ip"]])[:80]
            with JOBS_LOCK:
                job["lan_rows"] = rows

        # Port-only mode must finish immediately after the TCP sweep.
        # Catch-all detection performs extra network probes and is unnecessary
        # when the user explicitly selected a ports-only scan.
        catch = (bs.detect_port_catchall(tg, tout, wk)
                 if (mode != "ports_only" and tg and cnt.get("open")) else set())
        if catch:
            log(f"{len(catch)} هدف يقبل كل المنافذ (catch-all)، مخفي إلا إذا فعّلت keep.")

        results = []
        if mode == "ports_only":
            for rr in allr or []:
                if rr["state"] != "open":
                    continue
                if rr["host"] in catch and not keep:
                    continue
                results.append({"host": rr["host"], "ip": rr["ip"], "port": rr["port"],
                                "class": "TCP_OPEN", "status_line": f"tcp {rr.get('tcp_ms')} ms"})
        else:
            if not checkpoint(f"انتهى فحص المنافذ (مفتوح: {cnt.get('open', 0)}). متابعة فحص HTTP/TLS؟"):
                finish("stopped")
                return
            items = [(h, p, mm) for (h, p), mm in sorted(om.items()) if keep or h not in catch][:ms]
            stage("فحص HTTP/TLS", 0)
            from concurrent.futures import wait as _fwait, FIRST_COMPLETED
            per_port_limit = max(30.0, tout * 8)
            http_workers = max(1, min(wk, 16))
            http_pool = ThreadPoolExecutor(max_workers=http_workers)
            fut_map = {}
            for (h, p, mm) in items:
                ip = mm.get("ip", h)
                fut_map[http_pool.submit(bs.probe_port_full, h, [ip], p, tout, dom or h, methods, feats)] = (h, p, mm)
            total_items = max(len(items), 1)
            deadline = time.monotonic() + per_port_limit * (-(-len(items) // http_workers)) + 60
            pending = set(fut_map)
            done_n = 0
            while pending:
                if time.monotonic() > deadline:
                    break
                done_now, pending = _fwait(pending, timeout=1.0, return_when=FIRST_COMPLETED)
                for fut in done_now:
                    h, p, mm = fut_map[fut]
                    ip = mm.get("ip", h)
                    done_n += 1
                    setpct(round(done_n * 100 / total_items, 1))
                    try:
                        res = fut.result()
                    except Exception as e:
                        log(f"{h}:{p} خطأ: {e}")
                        continue
                    if not res:
                        log(f"{h}:{p} لا يرد")
                        continue
                    if not keep and res.get("auth") == "ISP_PORTAL":
                        continue
                    if not keep and res.get("class") == "CATCH_ALL":
                        continue
                    res["device"] = names.get(ip, "")
                    results.append(res)
                    log(f"{h}:{p} [{res.get('class', '')}] {res.get('status_line', '')}")
            for fut in pending:
                h, p, _mm = fut_map[fut]
                fut.cancel()
                done_n += 1
                setpct(round(done_n * 100 / total_items, 1))
                log(f"{h}:{p} انتهت المهلة (تجاوز {per_port_limit:.0f} ثانية)")
            http_pool.shutdown(wait=False, cancel_futures=True)

        with JOBS_LOCK:
            job["results"] = results
        finish("done")
    except Exception as e:
        with JOBS_LOCK:
            job["error"] = str(e)
        log(f"خطأ: {e}")
        finish("error")
    finally:
        with JOBS_LOCK:
            job["waiting"] = False


# ===================== الصفحات =====================
BASE_CSS = """
table{display:block;max-width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch;}
td,th{word-break:break-word;white-space:normal;vertical-align:top;}
.linklist,.ltr{overflow-wrap:anywhere;word-break:break-all;}
pre,code{white-space:pre-wrap;word-break:break-all;}
@media (max-width:640px){body{font-size:15px}.card{padding:12px}h3{font-size:18px}}
:root { --bg:#0f172a; --card:#1e293b; --line:#334155; --text:#f1f5f9; --muted:#94a3b8; --accent:#0ea5e9; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; }
* { box-sizing:border-box; }
body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); direction:rtl; }
header { background:#020617; padding:12px 16px; display:flex; gap:10px; align-items:center; flex-wrap:wrap; border-bottom:1px solid var(--line); position:sticky; top:0; z-index:5; }
header strong { color:var(--accent); margin-left:6px; }
header a { color:#cbd5e1; text-decoration:none; padding:6px 10px; border-radius:8px; font-size:14px; }
header a:hover, header a.active { background:var(--card); color:var(--accent); }
.wrap { max-width:1000px; margin:16px auto; padding:0 12px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px; margin-bottom:14px; }
.card h3, .card h4 { margin:0 0 10px; }
label { display:block; font-size:13px; color:var(--muted); margin:8px 0 4px; }
input[type=text], input[type=number], select { width:100%; padding:10px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:var(--text); font-size:14px; }
.row { display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:10px; }
.checks { display:flex; flex-wrap:wrap; gap:10px 14px; margin:12px 0; font-size:13px; }
.checks label { display:flex; align-items:center; gap:6px; margin:0; color:var(--text); cursor:pointer; }
.hint { color:var(--muted); font-size:12px; margin:4px 0 0; line-height:1.6; }
button, .btn { background:var(--accent); color:#020617; border:none; padding:10px 14px; border-radius:8px; font-weight:600; cursor:pointer; text-decoration:none; display:inline-block; font-size:14px; }
button.sec, .btn.sec { background:#334155; color:var(--text); }
button.danger { background:var(--err); color:#fff; }
button.ok { background:var(--ok); color:#052e16; }
.kpi-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(150px, 1fr)); gap:10px; margin-bottom:12px; }
.kpi { background:#0f172a; border:1px solid var(--line); border-radius:10px; padding:10px 12px; }
.kpi .k { font-size:11px; color:var(--muted); margin-bottom:4px; }
.kpi .v { font-size:15px; font-weight:700; direction:ltr; text-align:left; word-break:break-all; }
.tabs { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:10px; }
.tab-btn { background:#0f172a; color:var(--muted); border:1px solid var(--line); padding:7px 12px; border-radius:8px; font-size:13px; cursor:pointer; }
.tab-btn.active { background:var(--card); color:var(--accent); border-color:var(--accent); }
.kv-table td:first-child { color:var(--muted); width:170px; font-weight:600; }
pre.out { background:#020617; color:#e2e8f0; padding:12px; border-radius:8px; overflow:auto; font-size:12px; direction:ltr; text-align:left; max-height:360px; white-space:pre-wrap; }
table { width:100%; min-width:560px; border-collapse:collapse; font-size:13px; direction:ltr; text-align:left; }
/* Keep wide result tables usable on phones without stretching the whole page. */
.card table { display:block; max-width:100%; overflow-x:auto; -webkit-overflow-scrolling:touch; }
th, td { padding:8px; border-bottom:1px solid var(--line); vertical-align:top; }
@media(max-width:600px){ table{font-size:12px} th,td{padding:7px;white-space:nowrap} }
th { color:var(--muted); font-weight:600; }
.badge { padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; background:#334155; display:inline-block; }
.badge.ok { background:#14532d; color:#86efac; }
.badge.err { background:#7f1d1d; color:#fca5a5; }
.badge.warn { background:#78350f; color:#fcd34d; }
.badge.run { background:#0c4a6e; color:#7dd3fc; }
.meta { color:var(--muted); font-size:12px; }
.stage-panel { background:#0b1220; border:1px solid var(--line); border-radius:10px; padding:12px; margin-bottom:14px; }
.stage-panel .step { font-size:14px; padding:3px 0; color:var(--muted); }
.stage-panel .step.now { color:var(--text); font-weight:700; }
.stage-panel .step.done { color:#86efac; }
progress { width:100%; height:14px; accent-color:var(--accent); margin-top:8px; }
.decision { background:#422006; border:1px solid #92400e; border-radius:10px; padding:12px; margin-top:12px; }
.decision p { margin:0 0 10px; line-height:1.7; }
details { background:#0f172a; border:1px solid var(--line); border-radius:8px; padding:8px 12px; margin:8px 0; }
summary { cursor:pointer; font-weight:600; }
.ltr { direction:ltr; text-align:left; unicode-bidi:isolate; }
.linklist { direction:ltr; text-align:left; font-size:12px; line-height:1.8; max-height:260px; overflow:auto; }
"""

BASE_HEAD = """
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0ea5e9">
<link rel="manifest" href="/manifest.json">
<link rel="icon" href="/favicon.ico" type="image/svg+xml">
<style>""" + BASE_CSS + """</style>
<script>
if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => navigator.serviceWorker.register('/sw.js').catch(()=>{}));
}
</script>
<script>
(function(){
function initBenScanUI(){
const translations={
fr:{
"الفحص":"Scanner","فحص سريع (PROBE)":"Test rapide (PROBE)","السجل المحفوظ":"Historique enregistré","حول التطبيق":"À propos de l’application",
"بدء فحص جديد":"Démarrer un nouveau scan","وضع الفحص":"Mode de scan","هدف واحد (single)":"Cible unique (single)","منافذ فقط (ports)":"Ports uniquement (ports)","دومين + امتداداته (domain)":"Domaine + sous-domaines (domain)","نطاق شبكة (CIDR / LAN)":"Plage réseau (CIDR / LAN)",
"الهدف":"Cible","IP أو دومين أو نطاق شبكة حسب الوضع.":"IP, domaine ou plage réseau selon le mode.","ملف IP محفوظ (اختياري، مسار على الهاتف)":"Fichier IP enregistré (facultatif, chemin sur le téléphone)","الملف الشبكي (Profile)":"Profil réseau","قائمة المنافذ":"Liste des ports","مخصص":"Personnalisé","Timeout (ثانية، اختياري)":"Délai d’attente (secondes, facultatif)","حسب الملف الشبكي":"Selon le profil réseau","Workers (اختياري)":"Workers (facultatif)","أقصى عدد امتدادات":"Nombre maximal de sous-domaines",
"تتبع التحويلات":"Suivi des redirections","التقنية + CDN":"Technologie + CDN","أول 10 أجهزة":"10 premiers appareils","حالة الأجهزة":"État des appareils","للدومين":"Pour le domaine","موارد فرعية":"Ressources secondaires","أظهر catch-all وISP":"Afficher catch-all et ISP","المراحل وبدون إنترنت (للدومين)":"Étapes et mode hors ligne (domaine)","بلا مصادر عامة ولا تجربة كلمات":"Sans sources publiques ni test de mots","حل IP واحفظ (ملف للتحميل)":"Résoudre les IP et enregistrer (fichier à télécharger)","حل IP فقط ووقف قبل الفحص":"Résoudre les IP uniquement et arrêter avant le scan","وقفات بين المراحل":"Pauses entre les étapes","حفظ هذا الفحص في السجل (SQLite)":"Enregistrer ce scan dans l’historique (SQLite)","ابدأ الفحص":"Démarrer le scan","الجلسات في الذاكرة":"Sessions en mémoire","النتائج":"Résultats","الامتدادات":"Sous-domaines","السجل المباشر":"Journal en direct","الحالة":"État","التقدم":"Progression","المرحلة":"Étape","بانتظار قرارك:":"En attente de votre décision :","متابعة":"Continuer","وقف":"Arrêter","خروج":"Quitter","المجموع":"Total","تم حلّه":"Résolu","لم يُحلّ":"Non résolu","أسماء مولّدة مخفية":"Noms générés masqués","نتائج كل مصدر":"Résultats par source","المصدر":"Source","الحالة":"État","العدد":"Nombre","الخطأ":"Erreur","كل المنافذ المفتوحة":"Tous les ports ouverts","بلا HTTP":"Sans HTTP","زمن المراحل":"Durée des étapes","ثانية":"secondes","الخيارات المفعّلة":"Options activées","جدول الشبكة":"Tableau réseau","اسم الجهاز":"Nom de l’appareil","الشركة (MAC)":"Fabricant (MAC)","المنافذ":"Ports","تحذيرات":"Avertissements","لا توجد نتائج بعد.":"Aucun résultat pour le moment.","لم تبدأ المراحل بعد...":"Les étapes n’ont pas encore commencé…","خطأ":"Erreur",
"فحص سريع (PROBE - SMART)":"Test rapide (PROBE - SMART)","الهدف (IP / Domain / SNI)":"Cible (IP / domaine / SNI)","SNI مخصص (اختياري)":"SNI personnalisé (facultatif)","فحص تلقائي":"Scan automatique","فحص شامل (TLS/HTTP/WHOIS/QUIC)":"Scan complet (TLS/HTTP/WHOIS/QUIC)","مقارنة DNS (Local vs DoH)":"Comparer DNS (local vs DoH)","معلومات الاتصال":"Informations de connexion","اختبار SNI مخصص":"Tester un SNI personnalisé","النتيجة":"Résultat","نسخ JSON":"Copier JSON","ملخص سريع":"Résumé rapide","JSON الخام":"JSON brut","جاهز. اختر نوع الفحص وأدخل الهدف.":"Prêt. Choisissez le type de scan et saisissez la cible.","أدخل الهدف أولاً":"Saisissez d’abord la cible","جاري الفحص...":"Scan en cours…","تم النسخ":"Copié","لا توجد حقول ملخصة.":"Aucun champ résumé.",
"الفحوصات المحفوظة (SQLite)":"Scans enregistrés (SQLite)","لا توجد فحوصات محفوظة بعد.":"Aucun scan enregistré pour le moment.","حذف":"Supprimer","Time":"Heure","Mode":"Mode","Target":"Cible","Open":"Ouverts","Services":"Services",
"NETWORK SCANNER":"SCANNER RÉSEAU","حول التطبيق":"À propos de l’application","منصة أندرويد لاكتشاف الشبكات وتحليل الأجهزة والخدمات وتشخيص الاتصالات، تجمع أدوات الفحص في واجهة واحدة.":"Application Android de découverte réseau, d’analyse des appareils et services et de diagnostic des connexions, réunissant les outils dans une seule interface.","المطوّر:":"Développeur :","إصدار التطبيق:":"Version de l’application :","محرك الفحص:":"Moteur de scan :","حقوق النشر:":"Droits d’auteur :","اللغات:":"Langues :","العربية، الفرنسية، والوضع المزدوج.":"Arabe, français et mode bilingue.","للاستخدام على الشبكات والأجهزة التي تملكها أو لديك تصريح بفحصها فقط.":"À utiliser uniquement sur les réseaux et appareils que vous possédez ou que vous êtes autorisé à tester.","النطاقات الناجحة — DNS":"Domaines résolus — DNS","النطاقات الفاشلة — DNS":"Domaines non résolus — DNS","عناوين IP الناجحة — بها منفذ TCP مفتوح":"Adresses IP avec port TCP ouvert","عناوين IP دون منافذ مفتوحة في الفحص المحدد":"Adresses IP sans port ouvert dans le scan sélectionné","النطاق":"Domaine","السبب":"Raison","IP":"IP","HTTP/HTTPS":"HTTP/HTTPS","المنافذ المفتوحة":"Ports ouverts","حفظ النطاقات الناجحة":"Enregistrer les domaines résolus","حفظ النطاقات الفاشلة":"Enregistrer les domaines non résolus","حفظ IP الناجحة":"Enregistrer les IP avec ports ouverts","حفظ IP الفاشلة":"Enregistrer les IP sans port ouvert","لا توجد عناصر في هذه الفئة.":"Aucun élément dans cette catégorie.","DNS unresolved":"DNS non résolu","No open TCP ports found in selected scan":"Aucun port TCP ouvert trouvé dans le scan sélectionné","responded":"Réponse reçue","not confirmed":"Non confirmé","كل المنافذ المفتوحة":"Tous les ports ouverts","Host":"Hôte","Port":"Port","Class":"Classe","Code":"Code","Server":"Serveur","Tech/CDN":"Technologie/CDN","Title":"Titre","HTTP":"HTTP","زمن المراحل":"Durée des étapes","المرحلة":"Étape","ثانية":"secondes","الخيارات المفعّلة":"Options activées","طرق HTTP:":"Méthodes HTTP :","كشف التقنية و CDN":"Détection de la technologie et du CDN","فحص Ping":"Test Ping","فحص DNS":"Test DNS","الموارد الفرعية":"Ressources secondaires","لا توجد خيارات إضافية مفعّلة.":"Aucune option supplémentaire activée."
},
en:{
"الفحص":"Scan","فحص سريع (PROBE)":"Quick probe (PROBE)","السجل المحفوظ":"Saved history","حول التطبيق":"About",
"بدء فحص جديد":"Start a new scan","وضع الفحص":"Scan mode","هدف واحد (single)":"Single target (single)","منافذ فقط (ports)":"Ports only (ports)","دومين + امتداداته (domain)":"Domain + subdomains (domain)","نطاق شبكة (CIDR / LAN)":"Network range (CIDR / LAN)",
"الهدف":"Target","IP أو دومين أو نطاق شبكة حسب الوضع.":"IP, domain, or network range depending on mode.","ملف IP محفوظ (اختياري، مسار على الهاتف)":"Saved IP file (optional, phone path)","الملف الشبكي (Profile)":"Network profile","قائمة المنافذ":"Port list","مخصص":"Custom","Timeout (ثانية، اختياري)":"Timeout (seconds, optional)","حسب الملف الشبكي":"According to network profile","Workers (اختياري)":"Workers (optional)","أقصى عدد امتدادات":"Maximum subdomains",
"تتبع التحويلات":"Follow redirects","التقنية + CDN":"Technology + CDN","أول 10 أجهزة":"First 10 devices","حالة الأجهزة":"Device status","للدومين":"For domain","موارد فرعية":"Subresources","أظهر catch-all وISP":"Show catch-all and ISP","المراحل وبدون إنترنت (للدومين)":"Stages and offline mode (domain)","بلا مصادر عامة ولا تجربة كلمات":"No public sources or wordlist probing","حل IP واحفظ (ملف للتحميل)":"Resolve IPs and save (downloadable file)","حل IP فقط ووقف قبل الفحص":"Resolve IPs only and stop before scan","وقفات بين المراحل":"Pause between stages","حفظ هذا الفحص في السجل (SQLite)":"Save this scan to history (SQLite)","ابدأ الفحص":"Start scan","الجلسات في الذاكرة":"In-memory sessions","النتائج":"Results","الامتدادات":"Subdomains","السجل المباشر":"Live log","الحالة":"Status","التقدم":"Progress","المرحلة":"Stage","بانتظار قرارك:":"Waiting for your decision:","متابعة":"Continue","وقف":"Stop","خروج":"Exit","المجموع":"Total","تم حلّه":"Resolved","لم يُحلّ":"Unresolved","أسماء مولّدة مخفية":"Hidden generated names","نتائج كل مصدر":"Results by source","المصدر":"Source","العدد":"Count","الخطأ":"Error","كل المنافذ المفتوحة":"All open ports","بلا HTTP":"No HTTP","زمن المراحل":"Stage durations","ثانية":"seconds","الخيارات المفعّلة":"Enabled options","جدول الشبكة":"Network table","اسم الجهاز":"Device name","الشركة (MAC)":"Vendor (MAC)","المنافذ":"Ports","تحذيرات":"Warnings","لا توجد نتائج بعد.":"No results yet.","لم تبدأ المراحل بعد...":"Stages have not started yet…","خطأ":"Error",
"فحص سريع (PROBE - SMART)":"Quick scan (PROBE - SMART)","الهدف (IP / Domain / SNI)":"Target (IP / domain / SNI)","SNI مخصص (اختياري)":"Custom SNI (optional)","فحص تلقائي":"Auto scan","فحص شامل (TLS/HTTP/WHOIS/QUIC)":"Full scan (TLS/HTTP/WHOIS/QUIC)","مقارنة DNS (Local vs DoH)":"Compare DNS (Local vs DoH)","معلومات الاتصال":"Connection info","اختبار SNI مخصص":"Custom SNI test","النتيجة":"Result","نسخ JSON":"Copy JSON","ملخص سريع":"Quick summary","JSON الخام":"Raw JSON","جاهز. اختر نوع الفحص وأدخل الهدف.":"Ready. Choose a scan type and enter a target.","أدخل الهدف أولاً":"Enter a target first","جاري الفحص...":"Scanning…","تم النسخ":"Copied","لا توجد حقول ملخصة.":"No summary fields.",
"الفحوصات المحفوظة (SQLite)":"Saved scans (SQLite)","لا توجد فحوصات محفوظة بعد.":"No saved scans yet.","حذف":"Delete","Time":"Time","Mode":"Mode","Target":"Target","Open":"Open","Services":"Services",
"NETWORK SCANNER":"NETWORK SCANNER","حول التطبيق":"About BenScan","منصة أندرويد لاكتشاف الشبكات وتحليل الأجهزة والخدمات وتشخيص الاتصالات، تجمع أدوات الفحص في واجهة واحدة.":"An Android platform for network discovery, device and service analysis, and connection diagnostics in one interface.","المطوّر:":"Developer:","إصدار التطبيق:":"App version:","محرك الفحص:":"Scan engine:","حقوق النشر:":"Copyright:","اللغات:":"Languages:","العربية، الفرنسية، والوضع المزدوج.":"Arabic, French, and bilingual mode.","للاستخدام على الشبكات والأجهزة التي تملكها أو لديك تصريح بفحصها فقط.":"Use only on networks and devices you own or are authorized to test.","النطاقات الناجحة — DNS":"Successful domains — DNS","النطاقات الفاشلة — DNS":"Failed domains — DNS","عناوين IP الناجحة — بها منفذ TCP مفتوح":"IP addresses with open TCP ports","عناوين IP دون منافذ مفتوحة في الفحص المحدد":"IP addresses with no open ports in selected scan","النطاق":"Domain","السبب":"Reason","IP":"IP","HTTP/HTTPS":"HTTP/HTTPS","المنافذ المفتوحة":"Open ports","حفظ النطاقات الناجحة":"Save successful domains","حفظ النطاقات الفاشلة":"Save failed domains","حفظ IP الناجحة":"Save successful IPs","حفظ IP الفاشلة":"Save IPs without open ports","لا توجد عناصر في هذه الفئة.":"No items in this category.","DNS unresolved":"DNS unresolved","No open TCP ports found in selected scan":"No open TCP ports found in selected scan","responded":"Responded","not confirmed":"Not confirmed","كل المنافذ المفتوحة":"All open ports","Host":"Host","Port":"Port","Class":"Class","Code":"Code","Server":"Server","Tech/CDN":"Tech/CDN","Title":"Title","HTTP":"HTTP","زمن المراحل":"Stage durations","المرحلة":"Stage","ثانية":"seconds","الخيارات المفعّلة":"Enabled options","طرق HTTP:":"HTTP methods:","كشف التقنية و CDN":"Technology and CDN detection","فحص Ping":"Ping test","فحص DNS":"DNS check","الموارد الفرعية":"Subresources","لا توجد خيارات إضافية مفعّلة.":"No extra options enabled."
}};
const h=document.querySelector('header');if(!h || !document.body || document.getElementById('bsLang'))return;
const c=document.createElement('span');c.style.cssText='margin-inline-start:auto;display:flex;gap:6px;align-items:center;flex-wrap:wrap';
c.innerHTML='<select id="bsLang" aria-label="Language" style="width:auto;padding:5px"><option value="ar">العربية</option><option value="fr">Français</option><option value="en">English</option></select><button id="bsTheme" class="sec" type="button" style="padding:5px 8px">◐</button><span id="bsClock" class="meta"></span>';h.appendChild(c);
const sel=c.querySelector('#bsLang');
function storageGet(key){try{return localStorage.getItem(key)}catch(_){return null}}
function storageSet(key,value){try{localStorage.setItem(key,value)}catch(_){}}
const savedLang=storageGet('benscan_lang');sel.value=['ar','fr','en'].includes(savedLang)?savedLang:'ar';
function translateRoot(root){
 const lang=sel.value,dict=translations[lang];if(!dict||!root)return;
 const keys=Object.keys(dict).sort((x,y)=>y.length-x.length);
 if(!keys.length)return;
 const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);const nodes=[];let node;
 while(node=walker.nextNode())nodes.push(node);
 for(const n of nodes){
  if(c.contains(n))continue;
  if(n.parentElement&&n.parentElement.closest&&n.parentElement.closest('#logs'))continue;
  const old=n.nodeValue;if(!old||!old.trim())continue;
  let v=old;
  for(const k of keys){if(v.indexOf(k)!==-1)v=v.split(k).join(dict[k]);}
  if(v!==old)n.nodeValue=v;
 }
 const els=root.querySelectorAll?root.querySelectorAll('input[placeholder],textarea[placeholder],button[title],[aria-label]'):[];
 for(const el of els){for(const attr of ['placeholder','title','aria-label']){const v=el.getAttribute(attr);if(v&&dict[v])el.setAttribute(attr,dict[v]);}}
}
window.__bsTranslate=function(){if(sel.value!=='ar')translateRoot(document.body);};
function apply(){const lang=sel.value;document.documentElement.lang=lang;document.documentElement.dir=lang==='ar'?'rtl':'ltr';if(lang!=='ar')translateRoot(document.body);}
sel.onchange=()=>{storageSet('benscan_lang',sel.value);location.reload()};apply();
// لا مراقب للصفحة: الترجمة تُطبّق مرة واحدة بعد كل تحديث (انظر __bsTranslate)
const themeBtn=c.querySelector('#bsTheme');
function setTheme(mode){const light=mode==='light';document.body.classList.toggle('bs-light',light);storageSet('benscan_theme',light?'light':'dark');themeBtn.textContent=light?'☾':'☀';themeBtn.title=light?'Activer le mode sombre / تفعيل الوضع الداكن':'Activer le mode clair / تفعيل الوضع الفاتح';themeBtn.setAttribute('aria-label',themeBtn.title)}
setTheme(storageGet('benscan_theme')==='light'?'light':'dark');
themeBtn.onclick=()=>setTheme(document.body.classList.contains('bs-light')?'dark':'light');
const tick=()=>{const x=c.querySelector('#bsClock');if(x){const locale=sel.value==='fr'?'fr-FR':sel.value==='en'?'en-US':'ar-DZ';x.textContent=new Date().toLocaleString(locale,{year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'})}};tick();setInterval(tick,1000);
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',initBenScanUI,{once:true});else initBenScanUI();
})();
</script><style>
body.bs-light{--bg:#f1f5f9;--card:#fff;--line:#cbd5e1;--text:#0f172a;--muted:#475569}body.bs-light header{background:#e2e8f0}
table{max-width:100%;}table th,table td{vertical-align:top;}@media(max-width:600px){header{gap:6px;padding:9px;align-items:center}header a{font-size:12px;padding:5px 7px}header #bsLang{max-width:112px}.card{padding:12px;min-width:0}table{display:block;width:100%;max-width:100%;overflow-x:auto;overflow-y:hidden;white-space:nowrap;font-size:11px;-webkit-overflow-scrolling:touch;overscroll-behavior-x:contain}table th,table td{padding:7px 8px;min-width:68px}.wrap{padding:0 8px}pre.out{max-width:100%;overflow:auto}}
</style>
"""

NAV = """
<header>
  <strong>{ver}</strong>
  <a href="/" class="{h}">الفحص</a>
  <a href="/probe" class="{p}">فحص سريع (PROBE)</a>
  <a href="/history" class="{s}">السجل المحفوظ</a>
  <a href="/import">استيراد القوائم</a>
  <a href="/about" class="{a}">حول التطبيق</a>
</header>
"""


def nav(active):
    return NAV.format(ver=VERSION, h="active" if active == "home" else "", p="active" if active == "probe" else "",
                      s="active" if active == "history" else "", a="active" if active == "about" else "")


def index_page():
    with JOBS_LOCK:
        jobs = sorted(JOBS.values(), key=lambda x: x["created_at"], reverse=True)[:15]
        job_items = "".join(
            f"<li><a style='color:#38bdf8' href='/job/{esc(j['id'])}'>{esc(j['mode'])} — {esc(j['target'])}</a> "
            f"<span class='badge {'ok' if j['status'] == 'done' else ('err' if j['status'] == 'error' else 'run')}'>{esc(j['status'])}</span> "
            f"<span class='meta'>{esc(j['created_at'])}</span></li>" for j in jobs)
    jobs_html = f"<ul>{job_items}</ul>" if jobs else "<p class='meta'>لا توجد فحوصات حالية.</p>"
    return f"""<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>{VERSION}</title>{BASE_HEAD}</head>
<body>{nav('home')}
<div class="wrap">
  <div class="card">
    <h3>بدء فحص جديد</h3>
    <form method="post" action="/scan" enctype="multipart/form-data">
      <div class="row">
        <div>
          <label>وضع الفحص</label>
          <select name="mode" id="mode" onchange="modeChanged()">
            <option value="single">هدف واحد (single)</option>
            <option value="ports_only">منافذ فقط (ports)</option>
            <option value="domain">دومين + امتداداته (domain)</option>
            <option value="cidr">نطاق شبكة (CIDR / LAN)</option>
          </select>
          <p class="hint" id="mode_hint"></p>
        </div>
        <div>
          <label>الهدف</label>
          <input type="text" name="target" id="target" placeholder="benchochasite.com أو 192.168.8.0/24 (اتركه فارغاً إذا رفعت قائمة)">
          <p class="hint">IP أو دومين أو نطاق شبكة حسب الوضع.</p>
        </div>
      </div>

      <div class="row" id="ipfile_row">
        <div>
          <label>ملف IP محفوظ (اختياري، مسار على الهاتف)</label>
          <input type="file" name="ip_file_upload" accept=".txt,.csv"> <textarea name="ip_text" rows="3" style="width:100%" placeholder="أو الصق قائمة الامتدادات هنا (دومين أو IP في كل سطر)"></textarea>
          <p class="hint">سطور "اسم IP" تحفظت من قبل، باش تفحص بلا ما تحل الدومين من جديد.</p>
        </div>
      </div>

      <div class="row">
        <div>
          <label>الملف الشبكي (Profile)</label>
          <select name="profile">
            <option value="wifi" selected>wifi (منزل / فايبر)</option>
            <option value="lan">lan (سلكي)</option>
            <option value="4g">4g (هاتف)</option>
            <option value="slow">slow (شبكة بطيئة)</option>
          </select>
          <p class="hint">يضبط المهلة والعمال تلقائياً. اتركه إذا ما تعرفش.</p>
        </div>
        <div>
          <label>قائمة المنافذ</label>
          <select name="ports_preset">
            <option value="auto">Auto (8 منافذ)</option>
            <option value="25" selected>Common (25)</option>
            <option value="100">Top 100</option>
            <option value="all">كل المنافذ 1-65535 (ثقيل جداً)</option>
            <option value="custom">مخصص</option>
          </select>
          <input type="text" name="ports_custom" placeholder="80,443,8080" style="margin-top:6px">
        </div>
        <div>
          <label>Timeout (ثانية، اختياري)</label>
          <input type="number" step="0.1" name="timeout" placeholder="حسب الملف الشبكي">
        </div>
        <div>
          <label>Workers (اختياري)</label>
          <input type="number" name="workers" placeholder="حسب الملف الشبكي">
        </div>
        <div>
          <label>أقصى عدد امتدادات</label>
          <input type="number" name="max_subs" value="30">
        </div>
      </div>

      <div class="checks">
        <label><input type="checkbox" name="method_get" value="1" checked> GET</label>
        <label><input type="checkbox" name="method_head" value="1"> HEAD</label>
        <label><input type="checkbox" name="follow" value="1" checked> follow (تتبع التحويلات)</label>
        <label><input type="checkbox" name="tech" value="1" checked> tech (التقنية + CDN)</label>
        <label><input type="checkbox" name="whois" value="1"> whois (أول 10 أجهزة)</label>
        <label><input type="checkbox" name="ping" value="1"> ping (حالة الأجهزة)</label>
        <label><input type="checkbox" name="dns" value="1"> dns (للدومين)</label>
        <label><input type="checkbox" name="sub" value="1"> sub (موارد فرعية)</label>
        <label><input type="checkbox" name="sub_all" value="1"> CDN خارجي (السماح بفحص الموارد خارج النطاق)</label>
        <label><input type="checkbox" name="keep" value="1"> keep (أظهر catch-all وISP)</label>
      </div>

      <div class="card" style="background:#0b1220">
        <h4>المراحل وبدون إنترنت (للدومين)</h4>
        <div class="checks">
          <label><input type="checkbox" name="offline" value="1"> offline (بلا مصادر عامة ولا تجربة كلمات)</label>
          <label><input type="checkbox" name="resolve_save" value="1"> حل IP واحفظ (ملف للتحميل)</label>
          <label><input type="checkbox" name="resolve_only" value="1"> حل IP فقط ووقف قبل الفحص</label>
          <label><input type="checkbox" name="pause" value="1" checked> وقفات بين المراحل</label>
        </div>
        <p class="hint">حل IP واحفظ: يحل الامتدادات ويعطيك ملف "اسم IP" تحفظو باش تستعملو بلا إنترنت لاحقاً.
        حل IP فقط: يحل ويحفظ ويوقف قبل الفحص، باش تقطع الإنترنت بعدها.</p>
      </div>

      <div class="checks">
        <label><input type="checkbox" name="save_history" value="1"> <strong>حفظ هذا الفحص في السجل (SQLite)</strong></label>
      </div>
      <button type="submit">ابدأ الفحص</button>
    </form>
  </div>

  <div class="card">
    <h4>الجلسات في الذاكرة</h4>
    {jobs_html}
  </div>
</div>
<script>
const HINTS = {{
  single: 'فحص منافذ وخدمات هدف واحد (IP أو دومين).',
  ports_only: 'فحص المنافذ فقط بلا تحليل HTTP.',
  domain: 'جمع الامتدادات (مصادر عامة + كلمات) ثم فحصها. يسألك قبل الفحص.',
  cidr: 'فحص جهاز الشبكة المحلية: ARP والأسماء وجدول LAN.'
}};
function modeChanged() {{
  const m = document.getElementById('mode').value;
  document.getElementById('mode_hint').textContent = HINTS[m] || '';
  document.getElementById('ipfile_row').style.display = (m === 'domain') ? '' : 'none';
}}
modeChanged();
</script>
</body></html>"""


JOB_PAGE = """<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>تفاصيل الفحص</title>""" + BASE_HEAD + """</head>
<body>""" + NAV.format(ver=VERSION, h="", p="", s="", a="") + """
<div class="wrap">
  <div class="card">
    <h3 id="title">...</h3>
    <p class="meta">الحالة: <span id="st" class="badge">...</span> | التقدم: <span id="pg">0</span>%</p>
    <div class="stage-panel" id="panel"></div>
    <div id="decision"></div>
    <div style="display:flex; gap:8px; flex-wrap:wrap; margin-top:8px;" id="exports"></div>
  </div>
  <div class="card" id="subs_card" style="display:none">
    <h4>الامتدادات</h4>
    <div id="subs"></div>
  </div>
  <div class="card">
    <h4>النتائج</h4>
    <div id="res_area"></div>
  </div>
  <div class="card">
    <h4>السجل المباشر</h4>
    <pre class="out" id="logs"></pre>
  </div>
</div>
<script>
const jobId = "__JOB_ID__";
function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[s]));
}
function list(arr) {
  return (arr || []).map(x => esc(x)).join('<br>');
}
function render(d) {
  document.getElementById('title').textContent = d.mode + ' — ' + d.target;
  const st = document.getElementById('st');
  st.textContent = d.status;
  st.className = 'badge ' + (d.status === 'done' ? 'ok' : (d.status === 'error' ? 'err' : (d.status === 'waiting' ? 'warn' : 'run')));
  document.getElementById('pg').textContent = (d.pct ?? 0);

  // لوحة المراحل
  const stages = d.stages || [];
  const finished = d.status === 'done' || d.status === 'stopped' || d.status === 'error' || d.status === 'waiting';
  let panel = '';
  stages.forEach((s, i) => {
    const past = finished || i < stages.length - 1;
    panel += `<div class="step ${past ? 'done' : 'now'}">${past ? '✓' : '▶'} المرحلة ${i + 1}: ${esc(s)}</div>`;
  });
  if (d.pct !== null && d.pct !== undefined && stages.length) {
    panel += `<progress max="100" value="${d.pct}"></progress><div class="meta">${d.pct}%</div>`;
  }
  if (!stages.length) panel = '<p class="meta">لم تبدأ المراحل بعد...</p>';
  document.getElementById('panel').innerHTML = panel;

  // قرار المستخدم
  let dec = '';
  if (d.status === 'waiting') {
    const isStart = (d.decision || '').startsWith('الامتدادات جاهزة');
    const go = isStart ? 'ابدأ الفحص' : 'متابعة';
    const stop = isStart ? 'خروج' : 'وقف';
    dec = `<div class="decision"><p><b>بانتظار قرارك:</b> ${esc(d.decision)}</p>
      <form method="post" action="/job/${jobId}/next" style="display:flex; gap:8px;">
        <button class="ok" name="action" value="continue">${go}</button>
        <button class="danger" name="action" value="stop">${stop}</button>
      </form></div>`;
  }
  document.getElementById('decision').innerHTML = dec;

  // ملفات التصدير
  let ex = `<a class="btn sec" href="/api/job/${jobId}/export/json">JSON</a>
            <a class="btn sec" href="/api/job/${jobId}/export/csv">CSV</a>
            <a class="btn sec" href="/api/job/${jobId}/export/ports.txt">Ports TXT</a>
            <a class="btn sec" href="/api/job/${jobId}/export/html">HTML</a>`;
  if (d.lan_rows && d.lan_rows.length) ex += `<a class="btn sec" href="/api/job/${jobId}/export/lan.json">LAN JSON</a>`;
  if (d.ips_ready) ex += `<a class="btn sec" href="/api/job/${jobId}/export/subs_ips.txt">ملف IP (.txt)</a>`;
  if ((d.successful_domains || []).length || (d.successful_ips || []).length) ex += `<a class="btn sec" href="/api/job/${jobId}/export/results-success.json">JSON النتائج الناجحة</a>`;
  document.getElementById('exports').innerHTML = ex;

  // الامتدادات
  if (d.mode === 'domain' && (d.subs_total || ((d.display_totals || {}).subs_works ?? (d.subs_works || []).length) || ((d.display_totals || {}).subs_dead ?? (d.subs_dead || []).length) || ((d.display_totals || {}).subs_junk ?? (d.subs_junk || []).length) || (d.source_stats || []).length)) {
    document.getElementById('subs_card').style.display = '';
    let s = `<p class="meta">المجموع: ${d.subs_total ?? 0}</p>`;
    s += `<details open><summary>تم حلّه (${((d.display_totals || {}).subs_works ?? (d.subs_works || []).length)})</summary><div class="linklist">${list(d.subs_works)}</div></details>`;
    s += `<details open><summary>لم يُحلّ (${((d.display_totals || {}).subs_dead ?? (d.subs_dead || []).length)})</summary><div class="linklist">${list(d.subs_dead)}</div></details>`;
    if(d.source_stats&&d.source_stats.length){s+='<h4>نتائج كل مصدر</h4><table><tr><th>المصدر</th><th>الحالة</th><th>العدد</th><th>الخطأ</th></tr>';for(const q of d.source_stats)s+=`<tr><td>${esc(q.source)}</td><td>${esc(q.status)}</td><td>${esc(q.count)}</td><td>${esc(q.error||'-')}</td></tr>`;s+='</table>';}
    s += `<details><summary>أسماء مولّدة مخفية (${((d.display_totals || {}).subs_junk ?? (d.subs_junk || []).length)})</summary><div class="linklist">${list(d.subs_junk)}</div></details>`;
    if (d.dns) {
      s += `<p class="meta ltr">DNS A: ${esc((d.dns.A || []).join(', ') || '-')} | AAAA: ${esc((d.dns.AAAA || []).join(', ') || '-')} | CNAME: ${esc(d.dns.CNAME || '-')}</p>`;
    }
    document.getElementById('subs').innerHTML = s;
  }

  // فصل النتائج الناجحة والفاشلة مع إبقاء النطاقات والـIP في جداول مستقلة
  let html = '';
  const tableRows = (rows, cols) => rows.length
    ? '<table><tr>' + cols.map(c => '<th>' + c[0] + '</th>').join('') + '</tr>' +
      rows.map(r => '<tr>' + cols.map(c => '<td>' + esc(c[1](r) || '-') + '</td>').join('') + '</tr>').join('') + '</table>'
    : '<p class="meta">لا توجد عناصر في هذه الفئة.</p>';
  if ((d.successful_domains || []).length || (d.failed_domains || []).length) {
    html += '<h4>النطاقات الناجحة — DNS</h4>' +
      tableRows(d.successful_domains || [], [['النطاق', r => r.domain], ['IP', r => r.ip], ['HTTP/HTTPS', r => r.http_status]]) +
      '<a class="btn sec" href="/api/job/' + jobId + '/export/successful_domains.txt">حفظ النطاقات الناجحة</a> ';
    html += '<h4>النطاقات الفاشلة — DNS</h4>' +
      tableRows(d.failed_domains || [], [['النطاق', r => r.domain], ['السبب', r => r.reason]]) +
      '<a class="btn sec" href="/api/job/' + jobId + '/export/failed_domains.txt">حفظ النطاقات الفاشلة</a>';
  }
  if ((d.successful_ips || []).length || (d.failed_ips || []).length) {
    html += '<h4>عناوين IP الناجحة — بها منفذ TCP مفتوح</h4>' +
      tableRows(d.successful_ips || [], [['IP', r => r.ip], ['المنافذ المفتوحة', r => (r.open_ports || []).join(', ')]]) +
      '<a class="btn sec" href="/api/job/' + jobId + '/export/successful_ips.txt">حفظ IP الناجحة</a> ';
    html += '<h4>عناوين IP دون منافذ مفتوحة في الفحص المحدد</h4>' +
      tableRows(d.failed_ips || [], [['IP', r => r.ip], ['السبب', r => r.reason]]) +
      '<a class="btn sec" href="/api/job/' + jobId + '/export/failed_ips.txt">حفظ IP الفاشلة</a>';
  }
  if (d.results && d.results.length) {
    html += '<table><tr><th>Host</th><th>Port</th><th>Class</th><th>Code</th><th>Server</th><th>Tech/CDN</th><th>Title</th></tr>';
    for (const x of d.results) {
      html += `<tr><td>${esc(x.host)}</td><td>${esc(x.port)}</td><td>${esc(x.class || '')}</td><td>${esc(x.status_code || '-')}</td>
               <td>${esc(x.server || '-')}</td><td>${esc((x.cdn || '') + ' ' + (x.tech || ''))}</td><td>${esc(x.title || '')}</td></tr>`;
      if (x.redirect_chain && x.redirect_chain.length) {
        html += `<tr><td colspan="7"><strong>سلسلة التحويل:</strong> ${esc(x.redirect_chain.join(' → '))} <strong>الوجهة النهائية:</strong> ${esc(x.final_url || '-')} <strong>الحالة:</strong> ${esc(x.final_status || '-')}</td></tr>`;
      }
      if (x.subresources && x.subresources.length) {
        html += `<tr><td colspan="7"><strong>الموارد الفرعية:</strong> ${x.subresources.map(q => esc(q.url || q.host || '') + ' [' + esc(q.status || q.error || '-') + ']').join(' | ')}</td></tr>`;
      }
    }
    html += '</table>';
  } else if (d.open_list && d.open_list.length) {
    html += '<pre class="out">' + d.open_list.map(o => `${o.host}:${o.port} (${o.tcp_ms} ms)`).map(esc).join('\\n') + '</pre>';
  } else if (d.lan_rows && d.lan_rows.length) {
    html += '';
  } else if (!html) {
    html = '<p class="meta">لا توجد نتائج بعد.</p>';
  }
  if (d.open_list && d.open_list.length) {
    const httpKeys=new Set((d.results||[]).map(x=>String(x.host)+':'+String(x.port)));
    html += '<h4 style="margin-top:14px">كل المنافذ المفتوحة</h4><table><tr><th>Host</th><th>IP</th><th>Port</th><th>TCP ms</th><th>HTTP</th></tr>';
    for(const o of d.open_list) html += `<tr><td>${esc(o.host)}</td><td>${esc(o.ip)}</td><td>${esc(o.port)}</td><td>${esc(o.tcp_ms??'-')}</td><td>${httpKeys.has(String(o.host)+':'+String(o.port))?'HTTP/TLS':'بلا HTTP'}</td></tr>`;
    html += '</table>';
  }
  if(d.stage_timings&&d.stage_timings.length){html+='<h4>زمن المراحل</h4><table><tr><th>المرحلة</th><th>ثانية</th></tr>';for(const t of d.stage_timings)html+=`<tr><td>${esc(t.stage)}</td><td>${esc(t.seconds)}</td></tr>`;html+='</table>';}
  if(d.features_summary){
    const f=d.features_summary, labels={follow:'تتبع التحويلات',tech:'كشف التقنية و CDN',whois:'WHOIS / ASN',ping:'فحص Ping',dns:'فحص DNS',subresources:'الموارد الفرعية',subresources_allhosts:'الموارد الخارجية / CDN'};
    const enabled=Object.keys(labels).filter(k=>!!f[k]).map(k=>labels[k]);
    const methods=Array.isArray(f.methods)?f.methods.join(', '):'GET';
    html+='<h4>الخيارات المفعّلة</h4><div class="checks"><span class="badge ok">طرق HTTP: '+esc(methods)+'</span>';
    html+=enabled.length?enabled.map(x=>'<span class="badge">'+esc(x)+'</span>').join(''):'<span class="meta">لا توجد خيارات إضافية مفعّلة.</span>';
    html+='</div>';
  }
  if(d.counters){html+='<div class="kpi-grid"><div class="kpi"><div class="k">Open</div><div class="v">'+esc(d.counters.open??0)+'</div></div><div class="kpi"><div class="k">Closed</div><div class="v">'+esc(d.counters.closed??0)+'</div></div><div class="kpi"><div class="k">Filtered</div><div class="v">'+esc(d.counters.filtered??0)+'</div></div></div>';}
  if (d.lan_rows && d.lan_rows.length) {
    html += '<h4 style="margin-top:14px">جدول الشبكة</h4><table><tr><th>IP</th><th>الحالة</th><th>الاسم</th><th>الشركة (MAC)</th><th>المنافذ</th><th>تحذيرات</th></tr>';
    for (const r of d.lan_rows) {
      html += `<tr><td>${esc(r.ip)}</td><td>${esc(r.status)}</td><td>${esc(r.name || r.device || '-')}</td>
               <td>${esc(r.vendor || '-')}</td><td>${esc(r.ports || '-')}</td><td>${esc(r.risks || '')}</td></tr>`;
    }
    html += '</table>';
  }
  if (d.error) html += `<p><span class="badge err">خطأ</span> ${esc(d.error)}</p>`;
  document.getElementById('res_area').innerHTML = html;
  if (d.display_limited) {
    const note = document.createElement('p');
    note.className = 'hint';
    note.textContent = 'لأداء أفضل على الهاتف، عُرضت عيّنة محدودة (30 نتيجة كحد أقصى، و3 موارد فرعية لكل نتيجة). ملفات التصدير تحتوي على النتائج الكاملة.';
    document.getElementById('res_area').prepend(note);
  }

  document.getElementById('logs').textContent = (d.logs || []).join('\\n');
}
async function poll() {
  const ctl = new AbortController();
  const to = setTimeout(() => ctl.abort(), 5000);
  try {
    const r = await fetch(`/api/job/${jobId}`, {signal: ctl.signal});
    const d = await r.json();
    clearTimeout(to);
    render(d);
    if(window.__bsTranslate)window.__bsTranslate();
    if (d.status === 'running' || d.status === 'waiting') setTimeout(poll, 1200);
  } catch (e) {
    clearTimeout(to);
    setTimeout(poll, 2500);
  }
}
poll();
</script>
</body></html>"""


PROBE_PAGE = """<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>PROBE - SMART</title>""" + BASE_HEAD + """</head>
<body>""" + NAV.format(ver=VERSION, h="", p="active", s="", a="") + """
<div class="wrap">
  <div class="card">
    <h3>فحص سريع (PROBE - SMART)</h3>
    <div class="row">
      <div>
        <label>الهدف (IP / Domain / SNI)</label>
        <input type="text" id="target" placeholder="example.com أو 1.1.1.1">
      </div>
      <div>
        <label>SNI مخصص (اختياري)</label>
        <input type="text" id="custom_sni" placeholder="m.youtube.com">
      </div>
    </div>
    <div style="display:flex; gap:8px; flex-wrap:wrap; margin-top:12px;">
      <button onclick="runProbe('/api/probe/auto')">فحص تلقائي</button>
      <button class="sec" onclick="runProbe('/api/probe/full')">فحص شامل (TLS/HTTP/WHOIS/QUIC)</button>
      <button class="sec" onclick="runProbe('/api/probe/dns')">مقارنة DNS (Local vs DoH)</button>
      <button class="sec" onclick="runProbe('/api/probe/conn', false)">معلومات الاتصال</button>
      <button class="sec" onclick="runProbe('/api/probe/sni')">اختبار SNI مخصص</button>
    </div>
  </div>
  <div class="card">
    <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:10px;">
      <h4 style="margin:0">النتيجة</h4>
      <div style="display:flex; gap:8px; align-items:center;">
        <span class="meta" id="copy_msg"></span>
        <button class="sec" style="padding:6px 10px;font-size:12px" onclick="copyJson()">نسخ JSON</button>
      </div>
    </div>
    <div class="kpi-grid" id="kpi_grid" style="display:none"></div>
    <div class="tabs">
      <button class="tab-btn active" id="tab_summary" onclick="switchTab('summary')">ملخص سريع</button>
      <button class="tab-btn" id="tab_raw" onclick="switchTab('raw')">JSON الخام</button>
    </div>
    <div id="view_summary"><p class="meta">جاهز. اختر نوع الفحص وأدخل الهدف.</p></div>
    <div id="view_raw" style="display:none"><pre class="out" id="out">جاهز.</pre></div>
  </div>
</div>
<script>
let lastData = null;
function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[s]));
}
function switchTab(name) {
  document.getElementById('tab_summary').classList.toggle('active', name === 'summary');
  document.getElementById('tab_raw').classList.toggle('active', name === 'raw');
  document.getElementById('view_summary').style.display = name === 'summary' ? 'block' : 'none';
  document.getElementById('view_raw').style.display = name === 'raw' ? 'block' : 'none';
}
function badge(ok, text) {
  const cls = ok === true ? 'ok' : (ok === false ? 'err' : '');
  return `<span class="badge ${cls}">${esc(text)}</span>`;
}
function renderKpis(d) {
  const grid = document.getElementById('kpi_grid');
  const cards = [];
  if (d.ip) cards.push(['IP', d.ip]);
  if (d.local_ip) cards.push(['Local IP', d.local_ip]);
  if (d.public_ip) cards.push(['Public IP', d.public_ip]);
  if (d.ping && typeof d.ping.ok !== 'undefined') cards.push(['Ping', d.ping.ok ? `${d.ping.rtt_ms} ms` : 'Fail']);
  else if (typeof d.ping_ok !== 'undefined') cards.push(['Ping', d.ping_ok ? `${d.ping_ms} ms` : 'Fail']);
  if (d.protocol_hints && d.protocol_hints.tls_sni) cards.push(['TLS', d.protocol_hints.tls_sni]);
  else if (d.tls_version) cards.push(['TLS', d.tls_version]);
  if (d.quic_443) cards.push(['QUIC :443', d.quic_443.ok ? `${d.quic_443.ms} ms` : (d.quic_443.status || 'TIMEOUT')]);
  if (Array.isArray(d.open_ports)) cards.push(['Open Ports', d.open_ports.length ? d.open_ports.join(', ') : 'None']);
  if (!cards.length) { grid.style.display = 'none'; return; }
  grid.innerHTML = cards.map(([k, v]) => `<div class="kpi"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>`).join('');
  grid.style.display = 'grid';
}
function renderSummary(d) {
  const box = document.getElementById('view_summary');
  if (d.error) { box.innerHTML = `<p>${badge(false, 'خطأ')} <code>${esc(d.error)}</code></p>`; return; }
  const rows = [];
  if (d.target) rows.push(['Target', esc(d.target)]);
  if (d.ip) rows.push(['Resolved IP', `<code>${esc(d.ip)}</code>`]);
  if (d.reverse_ptr) rows.push(['Reverse PTR', `<code>${esc(d.reverse_ptr)}</code>`]);
  if (d.profile) rows.push(['Profile', esc(d.profile)]);
  if (d.isp) rows.push(['ISP', esc(d.isp)]);
  if (d.sni) rows.push(['SNI', `<code>${esc(d.sni)}</code> ${badge(d.ok, d.ok ? (d.tls_version + ' / ' + d.ms + 'ms') : (d.error || 'FAIL'))}`]);
  if (d.protocol_hints) {
    rows.push(['HTTP :80', `<code>${esc(d.protocol_hints.http_80 || '-')}</code>`]);
    rows.push(['TLS Hint', `<code>${esc(d.protocol_hints.tls_sni || '-')}</code>`]);
  }
  if (d.quic_443) {
    const q = d.quic_443;
    rows.push(['QUIC :443', `${badge(q.ok, q.ok ? 'OK' : (q.status || 'FAIL'))} <code>${q.ms ?? '-'} ms</code>`]);
  }
  if (d.dns_compare) {
    const dc = d.dns_compare;
    const mb = dc.match === null ? '' : badge(dc.match, dc.match ? 'MATCH' : 'DIFF');
    rows.push(['Local DNS', `<code>${esc((dc.local_dns || []).join(', ') || dc.local_error || '-')}</code>`]);
    rows.push(['DoH DNS', `<code>${esc((dc.doh_dns || []).join(', ') || dc.doh_error || '-')}</code> ${mb}`]);
  } else if (Array.isArray(d.local_dns) || Array.isArray(d.doh_dns)) {
    rows.push(['Local DNS', `<code>${esc((d.local_dns || []).join(', ') || d.local_error || '-')}</code>`]);
    rows.push(['DoH DNS', `<code>${esc((d.doh_dns || []).join(', ') || d.doh_error || '-')}</code>`]);
  }
  if (d.whois && typeof d.whois === 'object') {
    const w = d.whois;
    const loc = [w.city, w.region, w.country].filter(Boolean).join(', ');
    rows.push(['WHOIS Org', `<code>${esc(w.org || '-')}</code> (${esc(w.asn || '-')})`]);
    if (w.hostname) rows.push(['WHOIS Host', `<code>${esc(w.hostname)}</code>`]);
    if (loc) rows.push(['Location', esc(loc)]);
  }
  box.innerHTML = rows.length ? `<table class="kv-table">${rows.map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join('')}</table>`
                              : '<p class="meta">لا توجد حقول ملخصة.</p>';
}
async function runProbe(url, needTarget = true) {
  const target = document.getElementById('target').value.trim();
  const sni = document.getElementById('custom_sni').value.trim();
  if (needTarget && !target) { alert('أدخل الهدف أولاً'); return; }
  const out = document.getElementById('out');
  document.getElementById('view_summary').innerHTML = '<p class="meta">جاري الفحص...</p>';
  out.textContent = 'جاري الفحص...';
  try {
    const r = await fetch(url, { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({target, sni}) });
    const d = await r.json();
    lastData = d;
    out.textContent = JSON.stringify(d, null, 2);
    renderKpis(d);
    renderSummary(d);
  } catch (e) {
    document.getElementById('view_summary').innerHTML = `<p>${badge(false, 'خطأ اتصال')} ${esc(e)}</p>`;
    out.textContent = String(e);
  }
}
async function copyJson() {
  const txt = lastData ? JSON.stringify(lastData, null, 2) : document.getElementById('out').textContent;
  const msg = document.getElementById('copy_msg');
  try { await navigator.clipboard.writeText(txt); msg.textContent = 'تم النسخ'; }
  catch (_) {
    const ta = document.createElement('textarea'); ta.value = txt; document.body.appendChild(ta);
    ta.select(); document.execCommand('copy'); ta.remove(); msg.textContent = 'تم النسخ';
  }
  setTimeout(() => { msg.textContent = ''; }, 1800);
}
</script>
</body></html>"""


def history_page():
    rows = list_saved_scans()
    if rows:
        body = "<table><tr><th>Time</th><th>Mode</th><th>Target</th><th>Open</th><th>Services</th><th></th></tr>"
        for r in rows:
            body += (f"<tr><td>{esc(r['created_at'])}</td><td>{esc(r['mode'])}</td><td>{esc(r['target'])}</td>"
                     f"<td>{esc(r['open_count'])}</td><td>{esc(r['total_services'])}</td>"
                     f"<td><form method='post' action='/history/delete/{esc(r['id'])}' style='margin:0'>"
                     f"<button class='danger' style='padding:4px 8px;font-size:12px' type='submit'>حذف</button></form></td></tr>")
        body += "</table>"
    else:
        body = "<p class='meta'>لا توجد فحوصات محفوظة بعد.</p>"
    return f"""<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>السجل المحفوظ</title>{BASE_HEAD}</head>
<body>{nav('history')}<div class="wrap"><div class="card"><h3>الفحوصات المحفوظة (SQLite)</h3>{body}</div></div></body></html>"""


# ===================== مسارات PWA =====================
MANIFEST = {
    "name": "benScan Web", "short_name": "benScan", "start_url": "/", "display": "standalone",
    "background_color": "#0f172a", "theme_color": "#0ea5e9", "dir": "rtl", "lang": "ar",
    "icons": [{"src": "/favicon.ico", "sizes": "64x64", "type": "image/svg+xml"}],
}
SW_JS = """
const CACHE_NAME = 'benscan-v6';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(clients.claim()));
self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET') return;
  e.respondWith(fetch(e.request).catch(() => caches.match(e.request)));
});
"""
FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="14" fill="#0f172a"/>
<circle cx="32" cy="32" r="18" fill="none" stroke="#0ea5e9" stroke-width="4"/>
<circle cx="32" cy="32" r="6" fill="#38bdf8"/></svg>"""


@app.route("/manifest.json")
def manifest():
    return jsonify(MANIFEST)


@app.route("/sw.js")
def service_worker():
    return Response(SW_JS, mimetype="application/javascript")


@app.route("/favicon.ico")
def favicon():
    return Response(FAVICON_SVG, mimetype="image/svg+xml")


# ===================== المسارات =====================
@app.route("/")
def index():
    return index_page()



def _save_ip_upload(req):
    """يحفظ ملف الامتدادات المرفوع (أو النص الملصوق) بعد تنظيفه، ويعيد مساره. يعيد "" إذا لم يُرفع شيء."""
    up = req.files.get("ip_file_upload")
    pasted = (req.form.get("ip_text") or "").strip()
    has_file = bool(up and up.filename)
    if not has_file and not pasted:
        return "", {}
    raw = up.read(IMPORT_MAX_BYTES) if has_file else b""
    text = raw.decode("utf-8", errors="ignore") + "\n" + pasted
    parsed = parse_target_lines(text)
    ips, nets, doms = sorted_parsed(parsed)
    pre = parsed.get("pre", {})
    lines = [f"{d} {pre[d]}" if d in pre else d for d in doms] + ips + nets
    folder = os.path.join(os.getcwd(), "uploads")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "subs_" + os.urandom(4).hex() + ".txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path, {"ports": sorted(parsed.get("ports", set()))}


@app.route("/scan", methods=["POST"])
def start_scan():
    f = request.form
    mode = f.get("mode", "single")
    target = (f.get("target") or "").strip()
    saved_path, file_info = _save_ip_upload(request)
    ip_file = saved_path or (f.get("ip_file") or "").strip()
    if not target:
        if not ip_file:
            return redirect(url_for("index"))
        mode = "list"
        target = "قائمة الامتدادات (" + os.path.basename(ip_file) + ")"
    ports_preset = f.get("ports_preset", "auto")
    ports_custom = (f.get("ports_custom") or "").strip()
    timeout, workers, retries = pick_timing(f.get("profile", "wifi"), f.get("timeout"), f.get("workers"))
    methods = [m for m, k in (("GET", "method_get"), ("HEAD", "method_head")) if f.get(k)] or ["GET"]
    try:
        max_subs = int(f.get("max_subs") or 30)
    except ValueError:
        max_subs = 30
    params = {
        "mode": mode, "target": target,
        "ports": pick_ports(ports_preset, ports_custom),
        "timeout": timeout, "workers": workers, "retries": retries,
        "methods": methods,
        "features": {"follow": bool(f.get("follow")), "tech": bool(f.get("tech")),
                     "whois": bool(f.get("whois")), "ping": bool(f.get("ping")),
                     "dns": bool(f.get("dns")), "subresources": bool(f.get("sub")),                     "subresources_allhosts": bool(f.get("sub_all"))},
        "keep": bool(f.get("keep")),        "offline": bool(f.get("offline")),
        "resolve_save": bool(f.get("resolve_save")),
        "resolve_only": bool(f.get("resolve_only")),
        "pause": bool(f.get("pause")),
        "ip_file": ip_file,
        "file_ports": file_info.get("ports", []),
        "max_subs": max_subs,
        "save_history": bool(f.get("save_history")),
    }
    job_id = uuid.uuid4().hex[:10]
    job = {
        "id": job_id, "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "mode": mode, "target": target,
        "ports_spec": ports_custom if ports_preset == "custom" else ports_preset,
        "status": "running", "stage": "", "stages": [], "pct": None,
        "waiting": False, "decision": "", "logs": [],
        "subs_works": [], "subs_dead": [], "subs_junk": [], "subs_total": 0,
        "stage_timings": [], "source_stats": [],
        "features_summary": {"methods": methods, **params["features"]},
        "ips_ready": False, "ips_count": 0, "ips_text": "",
        "open_list": [], "results": [], "lan_rows": [], "counters": {}, "scan_ips": [],
        "successful_domains": [], "failed_domains": [], "successful_ips": [], "failed_ips": [],
        "dns": None, "error": None,
        "params": params, "event": threading.Event(), "action": None,
    }
    with JOBS_LOCK:
        JOBS[job_id] = job
        for old in list(JOBS)[:-MAX_JOBS]:
            JOBS.pop(old, None)
    threading.Thread(target=run_job, args=(job_id,), daemon=True).start()
    return redirect(url_for("view_job", job_id=job_id), code=303)


@app.route("/job/<job_id>")
def view_job(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if not job:
        return "الفحص غير موجود (ربما أعدت تشغيل السيرفر).", 404
    return JOB_PAGE.replace("__JOB_ID__", esc(job_id))


@app.route("/job/<job_id>/next", methods=["POST"])
def job_next(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job is None:
            return "الفحص غير موجود.", 404
        job["action"] = "continue" if request.form.get("action") == "continue" else "stop"
    job["event"].set()
    return redirect(url_for("view_job", job_id=job_id), code=303)


@app.route("/api/job/<job_id>")
def api_job(job_id):
    # Never build/copy the full result payload while holding JOBS_LOCK.
    # Result preparation can be expensive and must not block scan progress updates.
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return jsonify({"error": "not_found"}), 404
        status = job.get("status")
        if status in ("running", "waiting"):
            keys = ("id", "created_at", "mode", "target", "status", "stage",
                    "stages", "stage_timings", "pct", "waiting", "decision",
                    "logs", "subs_total", "ips_ready", "ips_count", "counters",
                    "error", "ports_spec", "source_stats", "features_summary")
            data = {k: job.get(k) for k in keys}
            # Mutable progress collections are copied while protected by the lock.
            for key in ("stages", "stage_timings", "logs", "source_stats"):
                if isinstance(data.get(key), list):
                    data[key] = list(data[key])
            if isinstance(data.get("counters"), dict):
                data["counters"] = dict(data["counters"])
        else:
            # The worker has marked the job terminal. Take a shallow snapshot and
            # do all expensive result-set construction/compaction after unlocking.
            snapshot = dict(job)
            data = None
    if data is None:
        data = _public(snapshot, compact=True)
    return jsonify(data)


@app.route("/api/job/<job_id>/export/<fmt>")
def export_job(job_id, fmt):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return "Job not found", 404
        data = _public(job)
    if fmt == "json":
        return Response(json.dumps(data.get("results") or [], ensure_ascii=False, indent=2),
                        mimetype="application/json",
                        headers={"Content-Disposition": f"attachment; filename=benscan_{job_id}.json"})
    if fmt == "lan.json":
        return Response(json.dumps(data.get("lan_rows") or [], ensure_ascii=False, indent=2),
                        mimetype="application/json",
                        headers={"Content-Disposition": f"attachment; filename=benscan_lan_{job_id}.json"})
    if fmt == "ports.txt":
        lines = [f"{o['host']}:{o['port']}" for o in data.get("open_list") or []]
        return Response("\n".join(lines) + "\n", mimetype="text/plain",
                        headers={"Content-Disposition": f"attachment; filename=benscan_ports_{job_id}.txt"})
    if fmt == "subs_ips.txt":
        return Response(job.get("ips_text") or "", mimetype="text/plain",
                        headers={"Content-Disposition": f"attachment; filename={esc(job['target'])}.subs_ips.txt"})
    text_exports = {
        "successful_domains.txt": ("successful_domains", lambda x: x.get("domain", "")),
        "failed_domains.txt": ("failed_domains", lambda x: x.get("domain", "")),
        "successful_ips.txt": ("successful_ips", lambda x: x.get("ip", "")),
        "failed_ips.txt": ("failed_ips", lambda x: x.get("ip", "")),
    }
    if fmt in text_exports:
        key, value_fn = text_exports[fmt]
        lines = [value_fn(x) for x in (data.get(key) or []) if value_fn(x)]
        return Response("\n".join(lines) + ("\n" if lines else ""), mimetype="text/plain",
                        headers={"Content-Disposition": f"attachment; filename=benscan_{job_id}_{fmt}"})
    if fmt == "results-success.json":
        payload = {"successful_domains": data.get("successful_domains") or [], "successful_ips": data.get("successful_ips") or []}
        return Response(json.dumps(payload, ensure_ascii=False, indent=2), mimetype="application/json",
                        headers={"Content-Disposition": f"attachment; filename=benscan_{job_id}_successful.json"})
    if fmt == "html":
        rows = data.get("open_list") or []
        body = "".join(f"<tr><td>{esc(x.get('host'))}</td><td>{esc(x.get('ip'))}</td><td>{esc(x.get('port'))}</td><td>{esc(x.get('tcp_ms'))}</td></tr>" for x in rows)
        page = "<!doctype html><html lang='ar'><meta charset='utf-8'><h1>BenScan report</h1><p>"+esc(data.get("target"))+"</p><table border='1'><tr><th>Host</th><th>IP</th><th>Port</th><th>TCP ms</th></tr>"+body+"</table></html>"
        return Response(page,mimetype="text/html",headers={"Content-Disposition":f"attachment; filename=benscan_{job_id}.html"})
    if fmt == "csv":
        buf = io.StringIO()
        cols = ["host", "ip", "port", "class", "status_code", "server", "cdn", "tech", "tls_version", "title"]
        w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in data.get("results") or []:
            w.writerow({k: r.get(k, "") for k in cols})
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=benscan_{job_id}.csv"})
    return "Unsupported format", 400


@app.route("/probe")
def probe_page():
    return PROBE_PAGE


def _probe_conn_data():
    local_ip = bs._probe_detect_local_ip()
    net_info = bs._probe_default_profile()
    pub_ip, isp = None, ""
    for url in ("https://api.ipify.org?format=json", "https://checkip.amazonaws.com", "http://ip-api.com/json/"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": bs.USER_AGENT})
            with urllib.request.urlopen(req, timeout=4) as r:
                raw = r.read().decode("utf-8", errors="ignore").strip()
            try:
                j = json.loads(raw)
                pub_ip = j.get("ip") or j.get("query")
                isp = j.get("isp") or ""
            except Exception:
                pub_ip = raw
            if pub_ip:
                break
        except Exception:
            continue
    return {"local_ip": local_ip, "profile": net_info[0] if net_info else "Unknown",
            "suggested_range": net_info[1] if net_info else "", "public_ip": pub_ip, "isp": isp}


def _probe_dns_data(domain):
    domain = (domain or "").strip()
    if not domain:
        return {"error": "domain_required"}
    local_ips, local_err = [], None
    try:
        local_ips = sorted({info[4][0] for info in socket.getaddrinfo(domain, None, socket.AF_INET)})
    except Exception as e:
        local_err = str(e)
    doh_ips, doh_err = [], None
    try:
        doh_ips = sorted(set(bs.doh_query(domain, "A")))
    except Exception as e:
        doh_err = str(e)
    match = bool(set(local_ips) & set(doh_ips)) if (local_ips and doh_ips) else None
    return {"domain": domain, "local_dns": local_ips, "local_error": local_err,
            "doh_dns": doh_ips, "doh_error": doh_err, "match": match}


def _probe_custom_sni_check(ip, sni, port=443, timeout=4.0):
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        t0 = time.monotonic()
        with socket.create_connection((ip, int(port)), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                ms = round((time.monotonic() - t0) * 1000, 1)
                return {"ok": True, "ip": ip, "port": int(port), "sni": sni,
                        "tls_version": ssock.version() or "TLS", "ms": ms}
    except Exception as e:
        return {"ok": False, "ip": ip, "port": int(port), "sni": sni, "error": str(e)[:120]}


@app.route("/api/probe/conn", methods=["POST", "GET"])
def api_probe_conn():
    return jsonify(_probe_conn_data())


@app.route("/api/probe/dns", methods=["POST"])
def api_probe_dns():
    data = request.get_json(silent=True) or {}
    return jsonify(_probe_dns_data(data.get("target", "")))


@app.route("/api/probe/auto", methods=["POST"])
def api_probe_auto():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    if not target:
        return jsonify({"error": "target_required"}), 400
    is_ip = bs.is_ip(target)
    if is_ip:
        ip = target
        ptr = bs._probe_ip_to_sni_only(ip)
    else:
        resolved = bs.resolve(target)
        ip = resolved[0] if resolved else None
        ptr = None
    open_ports = []
    ok_ping, rtt = False, None
    if ip:
        open_ports = [p for p in bs.AUTO_PORTS if bs.tcp_state_probe(ip, p, 1.5, retries=0)[0] == "open"]
        ok_ping, rtt = bs.icmp_ping(ip, 1.5)
    return jsonify({"target": target, "is_ip": is_ip, "ip": ip, "reverse_ptr": ptr,
                    "open_ports": open_ports, "ping_ok": ok_ping, "ping_ms": rtt})


@app.route("/api/probe/full", methods=["POST"])
def api_probe_full():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    if not target:
        return jsonify({"error": "target_required"}), 400
    is_ip = bs.is_ip(target)
    ip = target if is_ip else ((bs.resolve(target) or (None,))[0])
    out = {"target": target, "ip": ip,
           "reverse_ptr": bs._probe_ip_to_sni_only(ip) if ip else None,
           "dns_compare": _probe_dns_data(target) if not is_ip else None}
    if ip:
        open_ports = [p for p in bs.AUTO_PORTS if bs.tcp_state_probe(ip, p, 1.5, retries=0)[0] == "open"]
        out["open_ports"] = open_ports
        tls_sni, http_80 = bs._probe_protocol_hints(ip, open_ports, timeout=2.0)
        out["protocol_hints"] = {"tls_sni": tls_sni, "http_80": http_80}
        ok_ping, rtt = bs.icmp_ping(ip, 1.5)
        out["ping"] = {"ok": ok_ping, "rtt_ms": rtt}
        ok_q, qms, qbytes, qmsg = bs.udp_quic_probe(ip, 443, timeout=2.0)
        out["quic_443"] = {"ok": ok_q, "ms": qms, "bytes": qbytes, "status": qmsg}
        out["whois"] = bs.whois_lookup(ip, timeout=4.0)
    return jsonify(out)


@app.route("/api/probe/sni", methods=["POST"])
def api_probe_sni():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    sni = (data.get("sni") or target).strip()
    if not target:
        return jsonify({"error": "target_required"}), 400
    ip = target if bs.is_ip(target) else ((bs.resolve(target) or (None,))[0])
    if not ip:
        return jsonify({"error": "resolve_failed"}), 400
    return jsonify(_probe_custom_sni_check(ip, sni, port=443))


@app.route("/history")
def history():
    return history_page()


@app.route("/history/delete/<scan_id>", methods=["POST"])
def history_delete(scan_id):
    delete_saved_scan(scan_id)
    return redirect(url_for("history"))


@app.route("/about")
def about():
    return f"""<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>حول BenScan</title>{BASE_HEAD}</head>
<body>{nav('about')}
<div class="wrap">
  <div class="card" style="text-align:center">
    <h2 style="margin-top:8px">BenScan</h2>
    <p class="meta">NETWORK SCANNER</p>
    <h3>حول التطبيق</h3>
    <p>منصة أندرويد لاكتشاف الشبكات وتحليل الأجهزة والخدمات وتشخيص الاتصالات، تجمع أدوات الفحص في واجهة واحدة.</p>
    <p>تشمل الإمكانيات فحص الشبكة المحلية ومنافذ TCP، وتشخيص DNS وDoH، وتحليل HTTP/HTTPS وشهادات TLS/SSL، وفحص PROBE - SMART، وحفظ سجل الفحوصات وتصدير النتائج بصيغ JSON وCSV.</p>
    <p><strong>اللغات:</strong> العربية، الفرنسية، والوضع المزدوج.</p>
    <hr>
    <p><strong>المطوّر:</strong> بن شوشة عبد المؤمن</p>
    <p><strong>إصدار التطبيق:</strong> {APP_VERSION}</p>
    <p><strong>محرك الفحص:</strong> {ENGINE_VERSION}</p>
    <p><strong>حقوق النشر:</strong> © 2026 BenScan</p>
    <p class="meta">للاستخدام على الشبكات والأجهزة التي تملكها أو لديك تصريح بفحصها فقط.</p>
  </div>
</div>
</body></html>"""


def _find_available_port(host, preferred_port=5000, attempts=20):
    """Use the preferred port when free; otherwise select an available local port."""
    candidates = [preferred_port] + [0] * max(0, attempts - 1)
    for candidate in candidates:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind((host, candidate))
            selected = sock.getsockname()[1]
            sock.close()
            return selected
        except OSError:
            sock.close()
    raise RuntimeError("No available local port found")



# ===================== استيراد القوائم =====================
IMPORT_CACHE = {}
IMPORT_CACHE_LOCK = threading.Lock()
IMPORT_MAX_BYTES = 2 * 1024 * 1024
IMPORT_MAX_LINES = 50000
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_CIDR_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")


def parse_target_lines(text):
    """يحلل قائمة أهداف مختلطة: IP، CIDR، دومين، رابط كامل، وسطر 'هدف منفذ'."""
    ips, nets, doms, bad, ports = set(), set(), set(), [], set()
    pre = {}
    for lineno, raw in enumerate(text.splitlines()[:IMPORT_MAX_LINES], 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p for p in re.split(r"[\s,;]+", line) if p]
        tok = parts[0]
        second = parts[1] if len(parts) > 1 else ""
        pre_ip = None
        try:
            ipaddress.ip_address(second)
            pre_ip = second
        except ValueError:
            pass
        port_tok = (parts[2] if len(parts) > 2 else "") if pre_ip else second
        port = int(port_tok) if port_tok.isdigit() else None
        if _CIDR_RE.match(tok):
            try:
                nets.add(str(ipaddress.ip_network(tok, strict=False)))
            except ValueError:
                bad.append((lineno, line[:120], "شبكة CIDR غير صالحة"))
            continue
        t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", tok.lower()).split("@")[-1].split("/")[0]
        if t.count(":") == 1 and not t.startswith("["):
            t, p2 = t.split(":")
            if port is None and p2.isdigit():
                port = int(p2)
        t = t.strip("[]").rstrip(".")
        if not t:
            bad.append((lineno, line[:120], "سطر فارغ بعد التنظيف"))
            continue
        try:
            ips.add(str(ipaddress.ip_address(t)))
        except ValueError:
            if _DOMAIN_RE.match(t) or (_LABEL_RE.fullmatch(t) and len(t) <= 63):
                doms.add(t)
                if pre_ip:
                    pre[t] = pre_ip
            else:
                bad.append((lineno, line[:120], "ليس IP ولا دومين صالحاً"))
                continue
        if port is not None and 0 < port < 65536:
            ports.add(port)
    return {"ip": ips, "cidr": nets, "domain": doms, "invalid": bad, "ports": ports, "pre": pre}


def sorted_parsed(parsed):
    ips = sorted(parsed["ip"], key=lambda s: ipaddress.ip_address(s))
    nets = sorted(parsed["cidr"], key=lambda s: (ipaddress.ip_network(s).version,
                                                 int(ipaddress.ip_network(s).network_address),
                                                 ipaddress.ip_network(s).prefixlen))
    doms = sorted(parsed["domain"], key=lambda d: list(reversed(d.split("."))))
    return ips, nets, doms


def group_ips_24(ips):
    groups = {}
    for ip in ips:
        if ":" in ip:
            key = "IPv6"
        else:
            key = ".".join(ip.split(".")[:3]) + ".0/24"
        groups.setdefault(key, []).append(ip)
    return groups


def _import_list_html(items, limit=300):
    if not items:
        return '<p class="meta">لا شيء</p>'
    shown = "".join('<div class="ltr">' + esc(x) + "</div>" for x in items[:limit])
    more = ""
    if len(items) > limit:
        more = '<p class="meta">و' + str(len(items) - limit) + " أخرى، حمّل الملف للقائمة الكاملة</p>"
    return '<div class="linklist">' + shown + "</div>" + more


def _import_preview_html(token, parsed):
    ips, nets, doms = sorted_parsed(parsed)
    ip_groups = group_ips_24(ips)
    ip_html = "".join('<details><summary>' + esc(k) + " (" + str(len(v)) + ")</summary>" + _import_list_html(v) + "</details>"
                      for k, v in ip_groups.items()) or '<p class="meta">لا شيء</p>'
    dom_groups = {}
    for d in doms:
        dom_groups.setdefault(".".join(d.split(".")[-2:]), []).append(d)
    dom_html = "".join('<details><summary>' + esc(k) + " (" + str(len(v)) + ")</summary>" + _import_list_html(v) + "</details>"
                       for k, v in sorted(dom_groups.items())) or '<p class="meta">لا شيء</p>'
    bad_items = [str(ln) + ": " + raw + " — " + why for ln, raw, why in parsed["invalid"]]
    links = [("ip", "IP"), ("cidr", "CIDR"), ("domain", "دومينات"), ("ports", "المنافذ"), ("invalid", "المرفوضة")]
    dl = " ".join('<a class="btn sec" href="/import/export/' + token + "/" + k + '">' + label + " ⬇</a>" for k, label in links)
    summary = ('<p class="meta">IP: ' + str(len(ips)) + " | CIDR: " + str(len(nets)) + " | دومينات: " + str(len(doms))
               + " | منافذ: " + str(len(parsed["ports"])) + " | مرفوضة: " + str(len(parsed["invalid"])) + "</p>")
    return ('<div class="card"><h4>النتيجة</h4>' + summary +
            '<div style="display:flex;gap:8px;flex-wrap:wrap">' + dl + "</div></div>"
            '<div class="card"><h4>IP (' + str(len(ips)) + ') مجمّعة حسب /24</h4>' + ip_html + "</div>"
            '<div class="card"><h4>CIDR (' + str(len(nets)) + ")</h4>" + _import_list_html(nets) + "</div>"
            '<div class="card"><h4>دومينات (' + str(len(doms)) + ') مجمّعة حسب الدومين الأساسي</h4>' + dom_html + "</div>"
            '<div class="card"><h4>مرفوضة (' + str(len(bad_items)) + ")</h4>" + _import_list_html(bad_items) + "</div>")


def _import_page(token=None, error=None):
    head = ('<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1"><title>استيراد القوائم</title>'
            + BASE_HEAD + "</head><body>" + nav("") + '<div class="wrap">')
    form = ('<div class="card"><h3>استيراد قائمة أهداف</h3>'
            '<p class="meta">ألصق قائمة أو ارفع ملف .txt أو .csv. يقبل: IP، CIDR، دومين، رابط كامل، وسطر "هدف منفذ".</p>'
            '<form method="post" enctype="multipart/form-data">'
            '<textarea name="text" rows="6" style="width:100%" placeholder="10.0.0.1&#10;10.0.0.0/24&#10;example.com&#10;https://x.example.com/path 443"></textarea>'
            '<p><input type="file" name="file" accept=".txt,.csv"></p>'
            '<button class="btn" type="submit">تحليل وترتيب</button></form></div>')
    body = form
    if error:
        body += '<div class="card"><span class="badge err">خطأ</span> ' + esc(error) + "</div>"
    if token:
        with IMPORT_CACHE_LOCK:
            parsed = IMPORT_CACHE.get(token)
        if parsed:
            body += _import_preview_html(token, parsed)
    return head + body + "</div></body></html>"


@app.route("/import", methods=["GET"])
def import_form():
    return _import_page()


@app.route("/import", methods=["POST"])
def import_submit():
    text = request.form.get("text") or ""
    f = request.files.get("file")
    if f and f.filename:
        raw = f.read(IMPORT_MAX_BYTES + 1)
        if len(raw) > IMPORT_MAX_BYTES:
            return _import_page(error="الملف أكبر من 2MB"), 413
        text = raw.decode("utf-8", errors="ignore") + "\n" + text
    if not text.strip():
        return _import_page(error="لم تُدخل نصاً ولا ملفاً"), 400
    parsed = parse_target_lines(text)
    token = os.urandom(6).hex()
    with IMPORT_CACHE_LOCK:
        IMPORT_CACHE[token] = parsed
        while len(IMPORT_CACHE) > 20:
            IMPORT_CACHE.pop(next(iter(IMPORT_CACHE)))
    return _import_page(token=token)


@app.route("/import/export/<token>/<kind>")
def import_export(token, kind):
    with IMPORT_CACHE_LOCK:
        parsed = IMPORT_CACHE.get(token)
    if not parsed or kind not in ("ip", "cidr", "domain", "ports", "invalid"):
        return "not found", 404
    ips, nets, doms = sorted_parsed(parsed)
    if kind == "ip":
        lines = ips
    elif kind == "cidr":
        lines = nets
    elif kind == "domain":
        lines = doms
    elif kind == "ports":
        lines = [str(p) for p in sorted(parsed["ports"])]
    else:
        lines = [str(ln) + "\t" + raw + "\t" + why for ln, raw, why in parsed["invalid"]]
    return Response("\n".join(lines) + "\n", mimetype="text/plain",
                    headers={"Content-Disposition": "attachment; filename=list_" + kind + ".txt"})


if __name__ == "__main__":
    host = os.environ.get("BENSCAN_HOST", "127.0.0.1")
    requested_port = int(os.environ.get("BENSCAN_PORT", "5000"))
    port = _find_available_port(host, requested_port)
    print(f"BenScan test server: http://{host}:{port}")
    print("Stop with Ctrl+C")
    app.run(host=host, port=port, debug=False, threaded=True, use_reloader=False)