# File Pahadar V5.1 — URL scanning core; read-only
from __future__ import annotations
import csv, json, re, ipaddress, time
from pathlib import Path
from urllib.parse import urlsplit, unquote

SHORTENERS = {"bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rb.gy","ow.ly","tiny.cc"}
RISKY_TLDS = {".zip",".mov",".click",".top",".xyz",".work",".country"}
SUSPICIOUS_TERMS = ("login","verify","password","wallet","bank","urgent","security","account","payment","recover")

def check_url(raw_url):
    raw = str(raw_url or "").strip()
    findings = []
    if not raw: return {"url":raw,"host":"","level":"warn","risk_score":20,"reason":"Empty URL","signals":["Empty URL"]}
    candidate = raw if "://" in raw else "https://" + raw
    try: parts = urlsplit(candidate)
    except ValueError: return {"url":raw,"host":"","level":"danger","risk_score":90,"reason":"Malformed URL","signals":["Malformed URL"]}
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    if scheme not in ("http","https"): findings.append("Unusual URL scheme")
    if not host: findings.append("Missing hostname")
    if parts.username or parts.password: findings.append("Embedded username/password")
    try:
        ipaddress.ip_address(host.strip("[]"))
        findings.append("Direct IP address instead of a domain")
    except ValueError: pass
    try:
        ascii_host = host.encode("idna").decode("ascii")
        if "xn--" in ascii_host: findings.append("Punycode/internationalized hostname; possible lookalike")
    except UnicodeError: findings.append("Invalid internationalized hostname")
    if host in SHORTENERS: findings.append("URL shortener hides the final destination")
    if any(host.endswith(tld) for tld in RISKY_TLDS): findings.append("Uncommon or higher-abuse TLD")
    if "@" in parts.netloc: findings.append("At-sign may disguise the actual hostname")
    if len(raw) > 180: findings.append("Unusually long URL")
    path_query = unquote((parts.path + "?" + parts.query).lower())
    if any(term in path_query for term in SUSPICIOUS_TERMS): findings.append("Sensitive-account wording in URL")
    if any(ord(c) > 127 for c in host): findings.append("Non-ASCII hostname; inspect for lookalike characters")
    if host.count("-") >= 4: findings.append("Domain contains many hyphens")
    score = min(100, len(findings) * 20)
    level = "danger" if score >= 60 else ("warn" if score >= 20 else "ok")
    return {"url":raw,"host":host,"level":level,"risk_score":score,
            "reason":"; ".join(findings) if findings else "No basic URL red flags found; not proof of safety",
            "signals":findings}

def _urls_from_json(data):
    out=[]
    def walk(obj):
        if isinstance(obj, dict):
            u=obj.get("url") or obj.get("URL") or obj.get("uri")
            if isinstance(u,str) and u.strip().lower().startswith(("http://","https://")):
                out.append({"url":u.strip(),"source_type":"json"})
            for v in obj.values(): walk(v)
        elif isinstance(obj,list):
            for v in obj: walk(v)
    walk(data)
    return out

def _urls_from_html(text):
    pattern = r"""(?i)href\s*=\s*["'](https?://[^"']+)["']"""
    return [{"url":u,"source_type":"html"} for u in re.findall(pattern, text)]

def _urls_from_csv(text):
    out=[]
    try:
        rows=csv.DictReader(text.splitlines())
        for row in rows:
            for key,val in row.items():
                if key and key.lower() in ("url","uri","link","website") and val and val.strip().lower().startswith(("http://","https://")):
                    out.append({"url":val.strip(),"source_type":"csv"})
    except Exception: pass
    return out

def load_url_sources(folder):
    records=[]; errors=[]
    for p in sorted(Path(folder).iterdir()):
        if not p.is_file() or p.suffix.lower() not in (".json",".html",".htm",".csv",".txt"): continue
        try:
            text=p.read_text(encoding="utf-8-sig",errors="replace")
            ext=p.suffix.lower()
            if ext==".json":
                try: found=_urls_from_json(json.loads(text))
                except json.JSONDecodeError as e: errors.append({"file":p.name,"error":"Invalid JSON: "+str(e)}); continue
            elif ext in (".html",".htm"): found=_urls_from_html(text)
            elif ext==".csv": found=_urls_from_csv(text)
            else: found=[{"url":line.strip(),"source_type":"text"} for line in text.splitlines() if line.strip().lower().startswith(("http://","https://"))]
            for item in found:
                item["source_file"]=p.name
                records.append(item)
        except OSError as e: errors.append({"file":p.name,"error":str(e)})
    seen=set(); unique=[]
    for r in records:
        if r["url"] not in seen: seen.add(r["url"]); unique.append(r)
    return unique, errors

def scan_url_records(records):
    results=[]
    for rec in records:
        r=check_url(rec["url"])
        r.update({"source_file":rec.get("source_file"),"source_type":rec.get("source_type")})
        results.append(r)
    return results

def save_security_report(results, output, errors=None):
    p=Path(output); p.parent.mkdir(parents=True,exist_ok=True)
    payload={"created_at":time.strftime("%Y-%m-%dT%H:%M:%S%z"),
      "product":"File Pahadar V5.1","scan_mode":"read-only imported URL analysis",
      "coverage":{"browser_history":"only when exported/imported","bookmarks":"only when exported/imported",
                  "download_history":"only when exported/imported","real_time_browser_interception":False,
                  "online_reputation_lookup":False},
      "summary":{"total_urls":len(results),"ok":sum(x["level"]=="ok" for x in results),
                 "warn":sum(x["level"]=="warn" for x in results),"danger":sum(x["level"]=="danger" for x in results)},
      "limitations":["Heuristic URL checks are not a malware/phishing verdict.",
       "No online threat-intelligence service is queried in this build.",
       "A clean result does not establish that a site is safe."],
      "source_errors":errors or [],"urls":results}
    p.write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding="utf-8")


# Read-only local file inspection. This is a lightweight triage check, not antivirus.
import hashlib
import os

RISKY_EXTENSIONS = {
    ".apk", ".apks", ".xapk", ".exe", ".dll", ".bat", ".cmd",
    ".ps1", ".sh", ".jar", ".scr", ".vbs", ".js"
}
DOUBLE_EXTENSION_RE = re.compile(
    r"(?i)\.(pdf|jpg|jpeg|png|doc|docx|xls|xlsx|txt)\.(apk|exe|scr|bat|cmd|js|vbs)$"
)

def scan_file_readonly(file_path, max_bytes=25 * 1024 * 1024):
    """Inspect file name, size, signature and SHA-256 without modifying it."""
    p = Path(file_path)
    findings = []
    result = {
        "path": str(p), "name": p.name, "exists": p.is_file(),
        "level": "ok", "risk_score": 0, "sha256": None,
        "size_bytes": None, "signals": [], "reason": "No basic file red flags found"
    }
    if not p.is_file():
        result.update(level="warn", risk_score=20, reason="File not found or not a regular file",
                      signals=["File unavailable"])
        return result
    try:
        size = p.stat().st_size
        result["size_bytes"] = size
        if size > max_bytes:
            result.update(level="warn", risk_score=20,
                          reason=f"File exceeds scan limit ({max_bytes} bytes)",
                          signals=["Not fully scanned due to size limit"])
            return result
        digest = hashlib.sha256()
        with p.open("rb") as stream:
            head = stream.read(16)
            digest.update(head)
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        result["sha256"] = digest.hexdigest()

        ext = p.suffix.lower()
        if ext in RISKY_EXTENSIONS:
            findings.append("Executable or installable file type; inspect before opening")
        if DOUBLE_EXTENSION_RE.search(p.name):
            findings.append("Double extension may disguise the real file type")

        signatures = {
            "APK/ZIP": b"PK\x03\x04",
            "Windows executable": b"MZ",
            "PDF": b"%PDF-",
            "PNG": b"\x89PNG\r\n\x1a\n",
            "JPEG": b"\xff\xd8\xff",
        }
        detected = next((label for label, sig in signatures.items() if head.startswith(sig)), None)
        result["detected_signature"] = detected
        if ext == ".pdf" and detected not in (None, "PDF"):
            findings.append("File extension and detected signature may not match")
        if ext in (".png", ".jpg", ".jpeg") and detected not in (None, "PNG", "JPEG"):
            findings.append("Image extension and detected signature may not match")

        result["signals"] = findings
        result["risk_score"] = min(100, len(findings) * 25)
        result["level"] = "warn" if findings else "ok"
        result["reason"] = "; ".join(findings) if findings else "No basic file red flags found; not proof of safety"
        return result
    except (OSError, PermissionError) as exc:
        result.update(level="warn", risk_score=20, reason=f"Could not read file: {exc}",
                      signals=["Read error"])
        return result

def scan_folder_readonly(folder, max_files=500, max_bytes=25 * 1024 * 1024):
    """Recursively inspect regular files; never move, delete, or edit them."""
    root = Path(folder).expanduser()
    results = []
    errors = []
    if not root.is_dir():
        return results, [f"Folder does not exist or is not accessible: {root}"]
    try:
        for index, p in enumerate(root.rglob("*")):
            if index >= max_files:
                errors.append(f"Stopped at safety limit of {max_files} entries")
                break
            if p.is_file():
                results.append(scan_file_readonly(p, max_bytes=max_bytes))
    except (OSError, PermissionError) as exc:
        errors.append(str(exc))
    return results, errors
