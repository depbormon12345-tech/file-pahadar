# checker_core.py — আসল চেকের মস্তিষ্ক
# এই ফাইলে কোনো print/input নেই। শুধু হিসাব।
# পরে Android অ্যাপ বানালে এই একই লজিক অ্যাপে বসবে, শুধু পর্দা বদলাবে।
import os, math, zipfile, hashlib

SUSPICIOUS_WORDS = ["crack", "hack", "free_money", "mod_apk", "keygen", "patch"]
# শুধু চালানো যায় এমন ফাইলে খোঁজা হয়। একা "password" বা "eval(" স্বাভাবিক, তাই বাদ।
SUSPICIOUS_CONTENT = [b"keylogger", b"eval(base64", b"eval(atob(", b"powershell -enc",
                      b"exec(base64"]
MAGIC = [
    (b"\xff\xd8\xff", "JPG"), (b"\x89PNG", "PNG"),
    (b"%PDF", "PDF"), (b"PK\x03\x04", "ZIP/APK"),
    (b"MZ", "EXE"), (b"\x7fELF", "ELF"),
]
SCRIPT_EXTS = [".sh", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr", ".jar", ".exe", ".msi"]
CODE_EXTS = tuple(SCRIPT_EXTS) + (".py", ".php", ".html", ".htm")
DISGUISE_EXTS = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".pdf", ".mp3", ".mp4",
                 ".txt", ".doc", ".docx", ".xls", ".xlsx")
# স্ক্যানারের নিজের কোডে খোঁজার শব্দগুলো লেখা আছে, তাই শুধু এই ফাইলগুলোতে লেখা-পরীক্ষা হয় না
_HERE = os.path.dirname(os.path.abspath(__file__))
OWN_FILES = {os.path.join(_HERE, n) for n in ("file_core.py", "url_core.py", "test_v9.py")}


def real_type(path):
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except Exception:
        return "UNREADABLE"
    for sign, name in MAGIC:
        if head.startswith(sign):
            return name
    return "TEXT/OTHER"


def file_hash(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
    except Exception:
        return None
    return h.hexdigest()


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    e = 0.0
    for c in counts:
        if c:
            p = c / total
            e -= p * math.log2(p)
    return e


def type_of(data):
    for sign, tname in MAGIC:
        if data.startswith(sign):
            return tname
    return "TEXT/OTHER"


def analyze(name, data, skip_content=False):
    """নাম আর ভেতরের শুরুর অংশ দেখে (level, reason) দেয়।"""
    base = os.path.basename(name)
    lower = base.lower()
    rtype = type_of(data)
    program = lower.endswith(tuple(SCRIPT_EXTS) + (".apk",))
    if lower.endswith(DISGUISE_EXTS) and rtype in ("EXE", "ELF"):
        return "danger", f"নামে {lower.rsplit('.', 1)[-1]} কিন্তু ভেতরে প্রোগ্রাম"
    if lower.endswith(CODE_EXTS) and not skip_content:
        low = data.lower()
        for word in SUSPICIOUS_CONTENT:
            if word in low:
                return "warn", "কোডের ভেতর সন্দেহজনক লেখা: " + word.decode()
    if lower.endswith((".txt", ".html", ".py", ".md")) and entropy(data) > 7.5:
        return "warn", "লেখা ফাইলের ভেতর ঘোলা/লুকানো কোডের মতো"
    if program or lower.endswith(".zip"):
        for word in SUSPICIOUS_WORDS:
            if word in lower:
                return "warn", "নামে '" + word + "' আছে"
    if lower.endswith(".apk"):
        return "warn", "APK — Play Store থেকে না হলে সাবধান"
    if program:
        return "warn", "প্রোগ্রাম/স্ক্রিপ্ট ফাইল"
    if base.startswith(".") and rtype in ("EXE", "ELF", "ZIP/APK"):
        return "warn", "লুকানো প্রোগ্রাম বা আর্কাইভ"
    return "ok", "ঠিক আছে"


def inspect_zip_deep(path):
    """ZIP-এর ভেতরের ফাইলগুলোর রিপোর্ট। কিছু চালায় না, এক স্তর পর্যন্ত দেখে।"""
    reports = []
    try:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                name = info.filename
                if name.endswith("/"):
                    continue
                try:
                    with z.open(info) as f:
                        data = f.read(200000)  # পুরোটা মেমরিতে তোলা হয় না
                except Exception:
                    reports.append({"file": name, "level": "warn", "real_type": "UNREADABLE",
                                    "reason": "পাসওয়ার্ড দেওয়া বা নষ্ট, ভেতর দেখা যায়নি"})
                    continue
                level, reason = analyze(name, data)
                reports.append({"file": name, "level": level,
                                "reason": reason, "real_type": type_of(data)})
    except Exception:
        reports.append({"file": os.path.basename(path), "level": "warn",
                        "real_type": "UNREADABLE", "reason": "ZIP খোলা গেল না"})
    return reports


def check_file(path, trusted=()):
    """একটা ফাইল চেক করে রিপোর্ট দেয়।
    trusted: ইউজার যেসব ফাইল নিজের বলে চিনিয়েছে তাদের ছাপ।
    """
    name = os.path.basename(path)
    digest = file_hash(path)
    result = {"file": name, "path": path, "level": "ok", "reason": "ঠিক আছে",
              "real_type": real_type(path), "hash": digest}
    try:
        with open(path, "rb") as f:
            data = f.read(200000)
    except Exception:
        result.update(level="warn", reason="ফাইল পড়া গেল না")
        return result
    level, reason = analyze(name, data, os.path.abspath(path) in OWN_FILES)
    if name.lower().endswith(".zip") and level != "danger":
        bad = [r for r in inspect_zip_deep(path) if r["level"] != "ok"]
        if bad:
            bad.sort(key=lambda r: r["level"] != "danger")
            level = bad[0]["level"]
            reason = f"ZIP-এর ভেতরে {bad[0]['file']}: {bad[0]['reason']}"
            if len(bad) > 1:
                reason += f" (আরও {len(bad) - 1}টা)"
    if digest in KNOWN_BAD_HASHES:
        level, reason = "danger", "পরিচিত খারাপ ফাইল"
    elif level == "warn" and digest in trusted:  # 🔴 কখনো চুপ করানো যায় না
        level, reason = "ok", "তুমি নিজের বলে চিনিয়েছ"
    result.update(level=level, reason=reason)
    return result


def scan_folder(folder):
    """ফোল্ডারের সব ফাইলের রিপোর্টের তালিকা দেয়।"""
    reports = []
    try:
        names = os.listdir(folder)
    except Exception:
        return reports
    for name in sorted(names):
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            reports.append(check_file(path))
    return reports


def scan_folder_recursive(folder, trusted=()):
    """সাবফোল্ডারসহ সব ফাইলের রিপোর্ট।"""
    reports = []
    for root, dirs, files in os.walk(folder):
        for name in sorted(files):
            reports.append(check_file(os.path.join(root, name), trusted))
    return reports


def snapshot(folder):
    """ফোল্ডারের সব ফাইলের নাম + ছাপের তালিকা।
    একই নামের ফাইল বদলালে ছাপ বদলে যাবে — সেটাই ধরা হবে।"""
    snap = {}
    for root, dirs, files in os.walk(folder):
        for name in files:
            path = os.path.join(root, name)
            snap[path] = file_hash(path)
    return snap


def diff_snapshot(old, new):
    """আগের আর এখনকার তালিকা মিলিয়ে বলে: নতুন, বদলানো, মুছে যাওয়া।"""
    added = [p for p in new if p not in old]
    changed = [p for p in new if p in old and new[p] != old[p]]
    removed = [p for p in old if p not in new]
    return added, changed, removed


KNOWN_BAD_HASHES = set()  # পরিচিত খারাপ ফাইলের SHA-256 এখানে যোগ করা যায়


def risk_score(path, trusted=()):
    return {"ok": 0, "warn": 40, "danger": 90}[check_file(path, trusted)["level"]]
