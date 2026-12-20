#!/usr/bin/env bash
# Build BaguaCrypt + BaguaChat thành APK (không cần Gradle).
# Yêu cầu: JDK 17+, Android SDK có build-tools và platforms;android-36.
# Dùng:  ANDROID_HOME=~/Android/Sdk ./build.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_HOME:?hãy đặt ANDROID_HOME trỏ tới Android SDK}"
BT=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -1)
JAR="$ANDROID_HOME/platforms/android-36/android.jar"
[ -f "$JAR" ] || { echo "Thiếu $JAR (cài platforms;android-36)"; exit 1; }
rm -rf build && mkdir -p build/classes build/dex
"$BT/aapt2" compile --dir res -o build/res.zip
"$BT/aapt2" link -o build/base.apk -I "$JAR" --manifest AndroidManifest.xml \
  --min-sdk-version 26 --target-sdk-version 36 --version-code 12 --version-name m98 build/res.zip
javac --release 8 -encoding UTF-8 -classpath "$JAR" -d build/classes src/com/baguacrypt/app/*.java
"$BT/d8" --min-api 26 --lib "$JAR" --output build/dex $(find build/classes -name '*.class')
cp build/base.apk build/app.apk
(cd build/dex && zip -q ../app.apk classes.dex)
"$BT/zipalign" -f 4 build/app.apk build/aligned.apk
[ -f build/debug.keystore ] || keytool -genkeypair -keystore build/debug.keystore -storepass android -keypass android \
  -alias key -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=BaguaCrypt"
"$BT/apksigner" sign --ks build/debug.keystore --ks-pass pass:android --key-pass pass:android \
  --out BaguaCrypt-m98.apk build/aligned.apk
echo "Xong: $(pwd)/BaguaCrypt-m98.apk"
