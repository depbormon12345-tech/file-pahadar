# File Pahadar অ্যাপ: ভেতরে ছোট সার্ভার, পর্দায় WebView (বাংলা ঠিকমতো দেখায়)
import os, json, html, secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from file_core import scan_folder_recursive
from url_core import check_url

TOKEN = secrets.token_hex(16)
claimed = False  # প্রথম যে পাতা খোলে (আমাদের অ্যাপ) সে-ই চাবি পায়
TRUSTED = os.path.join(os.environ.get("ANDROID_PRIVATE", "."), "trusted.json")
DOWNLOAD = "/storage/emulated/0/Download"
ICON = {"ok": "🟢", "warn": "🟡", "danger": "🔴"}

try:
    from jnius import autoclass
    SDK = autoclass("android.os.Build$VERSION").SDK_INT
except ImportError:
    SDK = 0


def has_access():
    if SDK >= 30:
        return autoclass("android.os.Environment").isExternalStorageManager()
    return os.access(DOWNLOAD, os.R_OK) or SDK == 0


def ask_access():
    if SDK >= 30:
        activity = autoclass("org.kivy.android.PythonActivity").mActivity
        Intent = autoclass("android.content.Intent")
        Settings = autoclass("android.provider.Settings")
        uri = autoclass("android.net.Uri").parse("package:" + activity.getPackageName())
        activity.startActivity(Intent(
            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, uri))
    elif SDK:
        from android.permissions import request_permissions, Permission
        request_permissions([Permission.READ_EXTERNAL_STORAGE])


def load_trusted():
    try:
        with open(TRUSTED) as f:
            return set(json.load(f))
    except (OSError, ValueError):
        return set()


def button(action, label, extra=""):
    return (f'<form method="post"><input type="hidden" name="do" value="{action}">'
            f'{extra}<button>{label}</button></form>')


def scan():
    if not has_access():
        ask_access()
        return "<p>ফাইল পড়ার অনুমতি দিয়ে ফিরে এসে আবার স্ক্যান চাপো।</p>"
    folder = DOWNLOAD if os.path.isdir(DOWNLOAD) else "."
    reports = scan_folder_recursive(folder, load_trusted())
    bad = sorted((r for r in reports if r["level"] != "ok"),
                 key=lambda r: r["level"] != "danger")
    out = f"<p>মোট: {len(reports)} | সাবধান: {len(bad)}</p>"
    for r in bad:
        out += (f'<div>{ICON[r["level"]]} <b>{html.escape(r["file"])}</b><br>'
                f'{html.escape(r["reason"])}')
        if r["level"] == "warn" and r["hash"]:
            out += button("trust", "এটা আমার ফাইল",
                          f'<input type="hidden" name="v" value="{r["hash"]}">')
        out += "</div>"
    return out


class Handler(BaseHTTPRequestHandler):
    def allowed(self):
        return (self.headers.get("Host") in ("127.0.0.1:5000", "localhost:5000")
                and f"k={TOKEN}" in self.headers.get("Cookie", ""))

    def page(self, body=""):
        text = ('<!doctype html><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width,initial-scale=1">'
                '<style>body{font-family:sans-serif;margin:16px;overflow-wrap:anywhere}'
                'button,input{font-size:18px;padding:12px;width:100%;box-sizing:border-box;'
                'margin:4px 0}div{border-bottom:1px solid #ccc;padding:8px 0}</style>'
                '<h2>File Pahadar</h2><p>আসল অ্যান্টিভাইরাস নয়। কোনো ফাইল মুছবে না।</p>'
                + button("scan", "ফাইল স্ক্যান")
                + button("url", "URL চেক", '<input name="v" placeholder="URL লেখো">')
                + body)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", f"k={TOKEN}; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(text.encode("utf-8", "replace"))

    def do_GET(self):
        global claimed
        if claimed and not self.allowed():
            return self.send_error(403)
        claimed = True
        self.page()

    def do_POST(self):
        if not self.allowed():
            return self.send_error(403)
        size = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(size).decode())
        do, value = form.get("do", [""])[0], form.get("v", [""])[0]
        if do == "url":
            r = check_url(value)
            return self.page(f'<p>{ICON[r["level"]]} {html.escape(r["reason"])}</p>')
        if do == "trust":
            with open(TRUSTED, "w") as f:
                json.dump(sorted(load_trusted() | {value}), f)
        self.page(scan())


HTTPServer(("127.0.0.1", 5000), Handler).serve_forever()
