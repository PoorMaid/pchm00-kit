#!/bin/sh
set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}
VERSION=${VERSION:-0.0.0}
VCODE=${VCODE:-1}

BT=$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -1)
PLAT=$(ls -d "$SDK"/platforms/android-* 2>/dev/null | sort -V | tail -1)
if [ -z "$BT" ] || [ -z "$PLAT" ]; then
    echo "missing build-tools or platform under $SDK" >&2
    exit 1
fi

NDK=${ANDROID_NDK_HOME:-}
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
    NDK=$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1)
fi
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
    yes | "$SDK/cmdline-tools/latest/bin/sdkmanager" "ndk;26.3.11579264" >/dev/null 2>&1 || true
    NDK=$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1)
fi

CC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android28-clang
JR=$PLAT/android.jar
OUT=$ROOT/build

rm -rf "$OUT"
mkdir -p "$OUT/res" "$OUT/gen" "$OUT/classes" "$OUT/lib/arm64-v8a"
python3 - "$ROOT/app/AndroidManifest.xml" "$OUT/android.manifest.xml" "$VERSION" "$(cat "$ROOT/ci/vcode.txt")" <<'PY2'
import re, sys
src, dst, ver, code = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
s = open(src, encoding="utf-8").read()
s = re.sub(r'android:versionCode="[^"]*"', 'android:versionCode="' + code + '"', s, count=1)
s = re.sub(r'android:versionName="[^"]*"', 'android:versionName="' + ver + '"', s, count=1)
open(dst, "w", encoding="utf-8").write(s)
PY2

"$BT/aapt2" compile --dir "$ROOT/app/res" -o "$OUT/res.zip"
"$BT/aapt2" link -o "$OUT/base.apk" \
    -I "$JR" \
    --manifest "$OUT/android.manifest.xml" \
    "$OUT/res.zip" \
    --auto-add-overlay \
    --java "$OUT/gen" \
    --min-sdk-version 28 \
    --target-sdk-version 28 \
    --version-code "$VCODE" \
    --version-name "$VERSION"

javac -source 8 -target 8 -encoding UTF-8 \
    -bootclasspath "$JR" -cp "$JR" \
    -d "$OUT/classes" \
    "$ROOT/app/java/com/tyxy/pchm00kit/MainActivity.java" \
    "$OUT/gen/com/tyxy/pchm00kit/R.java"

"$BT/d8" --lib "$JR" --min-api 28 --output "$OUT" "$OUT/classes/com/tyxy/pchm00kit/"*.class

"$CC" -O2 -shared -fPIC -D_GNU_SOURCE -Wno-unused-parameter \
    -o "$OUT/lib/arm64-v8a/libpchm00kit.so" \
    "$ROOT"/native/src/out.c \
    "$ROOT"/native/src/probe.c \
    "$ROOT"/native/src/trigger.c \
    "$ROOT"/native/src/exploit.c \
    "$ROOT"/native/src/audit.c \
    "$ROOT"/native/src/jni.c \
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
PY

"$BT/zipalign" -f 4 "$OUT/base.apk" "$OUT/aligned.apk"

KS=$ROOT/ci/release.jks
if [ -n "${KEYSTORE_B64:-}" ]; then
    mkdir -p "$ROOT/ci"
    printf '%s' "$KEYSTORE_B64" | base64 -d > "$KS"
fi
if [ ! -f "$KS" ]; then
    mkdir -p "$ROOT/ci"
    keytool -genkeypair -v -keystore "$KS" -alias kit \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -storepass kitpass -keypass kitpass \
        -dname "CN=PCHM00 Kit, O=Tyxy, C=CN" >/dev/null 2>&1
fi

if ! grep -q "全向诊断" "$OUT/lib/arm64-v8a/libpchm00kit.so"; then
  echo "native module missing audit code, abort"
  exit 1
fi
NAME=pchm00-kit-$VERSION-arm64-v8a
java -jar "$BT/lib/apksigner.jar" sign \
    --ks "$KS" --ks-pass pass:kitpass --key-pass pass:kitpass \
    --ks-key-alias kit \
    --out "$OUT/$NAME.apk" "$OUT/aligned.apk"

java -jar "$BT/lib/apksigner.jar" verify --print-certs "$OUT/$NAME.apk" | head -4

python3 - "$OUT" "$NAME" <<'PY'
import sys, os, zipfile, hashlib
out, name = sys.argv[1], sys.argv[2]
apk = os.path.join(out, name + ".apk")
zp = os.path.join(out, name + ".zip")
with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(apk, name + "/" + name + ".apk")
print("apk_bytes", os.path.getsize(apk))
print("apk_sha256", hashlib.sha256(open(apk, "rb").read()).hexdigest())
print("zip_bytes", os.path.getsize(zp))
print("zip_sha256", hashlib.sha256(open(zp, "rb").read()).hexdigest())
PY
