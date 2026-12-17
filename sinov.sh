#!/bin/bash
# Virtual telefonda: o'rnatish, ochish, ekrandagi matn va xatolarni tekshirish
APK=$1; P=uz.tarmoqdarslari.app.sinov
echo "SINOV android $(adb shell getprop ro.build.version.release) api $(adb shell getprop ro.build.version.sdk)"
adb install -r "$APK" 2>&1 | sed 's/^/SINOV ornatish: /' | tee /tmp/orn; grep -q Success /tmp/orn || exit 1
adb logcat -c; adb shell am start -W -n $P/uz.tarmoqdarslari.app.MainActivity 2>&1 | grep -E "Status|TotalTime|Error" | sed 's/^/SINOV ochish: /'
for i in 1 2 3 4 5 6; do sleep 8; adb shell uiautomator dump /sdcard/u.xml >/dev/null 2>&1; adb pull /sdcard/u.xml /tmp/u.xml >/dev/null 2>&1; grep -q "Tarmoq simulyatori" /tmp/u.xml && break; done
echo "SINOV jarayon: $(adb shell pidof $P)"
grep -oE 'text="[^"]{3,60}"' /tmp/u.xml | head -12 | sed 's/^/SINOV ekran: /'
adb logcat -d | grep -E "FATAL EXCEPTION|Capacitor/Console.*[Ee]rror" | head -15 | sed 's/^/SINOV xato: /'
adb shell dumpsys webviewupdate 2>/dev/null | grep -m1 "Current WebView" | sed 's/^/SINOV webview: /'
[ -n "$(adb shell pidof $P)" ]
