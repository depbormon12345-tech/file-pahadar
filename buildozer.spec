[app]
title = File Pahadar
package.name = filepahadar
package.domain = org.pahadar
source.dir = .
source.include_exts = py
version = 0.1
requirements = python3,pyjnius,android
orientation = portrait
android.permissions = INTERNET,READ_EXTERNAL_STORAGE,MANAGE_EXTERNAL_STORAGE
android.api = 35
android.archs = arm64-v8a,armeabi-v7a
android.accept_sdk_license = True
p4a.bootstrap = webview
p4a.port = 5000

[buildozer]
log_level = 2
