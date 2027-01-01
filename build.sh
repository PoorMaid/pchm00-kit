#!/bin/sh
set -e

ROOT=/home/user/Doubao/chats/38444890552300034/pchm00-root
NDK=/home/user/android-ndk-r26d
JDK=$(ls -d /home/user/jdk-11* | head -1)
BT=/home/user/bt-tmp/android-9
PLAT=/home/user/plat-tmp/android-9
CC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang
OUT=$ROOT/build

rm -rf "$OUT"
mkdir -p "$OUT/res" "$OUT/gen" "$OUT/classes" "$OUT/lib/arm64-v8a"
python3 - "$ROOT/app/AndroidManifest.xml" "$OUT/android.manifest.xml" "${VERSION:-1.7.0}" "$(cat "$ROOT/ci/vcode.txt")" <<'PY2'
import re, sys
src, dst, ver, code = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
s = open(src, encoding="utf-8").read()
s = re.sub(r'android:versionCode="[^"]*"', 'android:versionCode="' + code + '"', s, count=1)
s = re.sub(r'android:versionName="[^"]*"', 'android:versionName="' + ver + '"', s, count=1)
open(dst, "w", encoding="utf-8").write(s)
PY2

"$BT/aapt2" compile --dir "$ROOT/app/res" -o "$OUT/res.zip"

"$BT/aapt2" link -o "$OUT/base.apk" \
    -I "$PLAT/android.jar" \
    --manifest "$OUT/android.manifest.xml" \
    "$OUT/res.zip" \
    --auto-add-overlay \
    --java "$OUT/gen" \
    --min-sdk-version 28 \
    --target-sdk-version 28 \
    --version-code "$(cat "$ROOT/ci/vcode.txt")" \
    --version-name "${VERSION:-0.6.0}"

"$JDK/bin/javac" -source 8 -target 8 -encoding UTF-8 \
    -bootclasspath "$PLAT/android.jar" \
    -cp "$PLAT/android.jar" \
    -d "$OUT/classes" \
    "$ROOT/app/java/com/tyxy/pchm00kit/MainActivity.java" \
    "$OUT/gen/com/tyxy/pchm00kit/R.java" 2>&1 | grep -v "bootstrap class path" || true

"$BT/d8" --lib "$PLAT/android.jar" --min-api 28 --output "$OUT" \
    "$OUT/classes/com/tyxy/pchm00kit/"*.class

"$CC" -O2 -shared -fPIC -D_GNU_SOURCE -Wno-unused-parameter \
    -o "$OUT/lib/arm64-v8a/libpchm00kit.so" \
    "$ROOT/native/src/out.c" \
    "$ROOT/native/src/probe.c" \
    "$ROOT/native/src/trigger.c" \
    "$ROOT/native/src/exploit.c" \
    "$ROOT/native/src/audit.c" \
    "$ROOT/native/src/jni.c" \
    -I "$ROOT/native/include"

python3 - "$OUT" <<'PY'
import sys, os, zipfile, shutil
out = sys.argv[1]
base = os.path.join(out, "base.apk")
stage = os.path.join(out, "staged.apk")
shutil.copyfile(base, stage)
with zipfile.ZipFile(stage, "a") as z:
    z.write(os.path.join(out, "classes.dex"), "classes.dex", zipfile.ZIP_DEFLATED)
    z.write(os.path.join(out, "lib/arm64-v8a/libpchm00kit.so"),
            "lib/arm64-v8a/libpchm00kit.so", zipfile.ZIP_STORED)
shutil.move(stage, base)
print("staged", os.path.getsize(base))
PY

"$BT/zipalign" -f 4 "$OUT/base.apk" "$OUT/aligned.apk"

KS=$ROOT/kit.jks
if [ ! -f "$KS" ]; then
    "$JDK/bin/keytool" -genkeypair -v -keystore "$KS" -alias kit \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -storepass kitpass -keypass kitpass \
        -dname "CN=PCHM00 Kit, O=Tyxy, C=CN" >/dev/null 2>&1
fi

"$JDK/bin/java" -jar "$BT/lib/apksigner.jar" sign \
    --ks "$KS" --ks-pass pass:kitpass --key-pass pass:kitpass \
    --ks-key-alias kit \
    --out "$OUT/pchm00-kit.apk" "$OUT/aligned.apk"

"$JDK/bin/java" -jar "$BT/lib/apksigner.jar" verify --print-certs "$OUT/pchm00-kit.apk" | head -5

ls -l "$OUT/pchm00-kit.apk"
sha256sum "$OUT/pchm00-kit.apk"
