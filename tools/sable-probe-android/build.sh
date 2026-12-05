#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-/tmp/android-sdk}"
BUILD_TOOLS_DIR="${BUILD_TOOLS_DIR:-$ANDROID_SDK_ROOT/build-tools/34.0.0}"
PLATFORM_JAR="${PLATFORM_JAR:-$ANDROID_SDK_ROOT/platforms/android-34/android.jar}"
OUT_APK="${OUT_APK:-$SCRIPT_DIR/build/sable-probe.apk}"
KEYSTORE_PATH="${KEYSTORE_PATH:-/tmp/sable-probe.keystore}"

for req in "$BUILD_TOOLS_DIR/aapt2" "$BUILD_TOOLS_DIR/d8" "$BUILD_TOOLS_DIR/zipalign" "$BUILD_TOOLS_DIR/apksigner" "$PLATFORM_JAR"; do
    if [[ ! -e "$req" ]]; then
        echo "Missing required Android build tool: $req" >&2
        exit 1
    fi
done

BUILD_DIR="$SCRIPT_DIR/build"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/res_flat" "$BUILD_DIR/gen" "$BUILD_DIR/classes" "$BUILD_DIR/dex" "$(dirname "$OUT_APK")"

# 1. Compile XML/vector resources
"$BUILD_TOOLS_DIR/aapt2" compile --dir "$SCRIPT_DIR/res" -o "$BUILD_DIR/res_flat/"

# 2. Link base APK + generate R.java
"$BUILD_TOOLS_DIR/aapt2" link \
    -I "$PLATFORM_JAR" \
    --manifest "$SCRIPT_DIR/AndroidManifest.xml" \
    --java "$BUILD_DIR/gen" \
    -o "$BUILD_DIR/base.unsigned.apk" \
    "$BUILD_DIR/res_flat/"*.flat

# 3. Compile Java sources
mapfile -t JAVA_SRCS < <(find "$SCRIPT_DIR/src" "$BUILD_DIR/gen" -name '*.java' | sort)
javac -source 11 -target 11 -classpath "$PLATFORM_JAR" -d "$BUILD_DIR/classes" "${JAVA_SRCS[@]}"

# 4. Dex classes
mapfile -t CLASS_FILES < <(find "$BUILD_DIR/classes" -name '*.class' | sort)
"$BUILD_TOOLS_DIR/d8" --min-api 24 --lib "$PLATFORM_JAR" --output "$BUILD_DIR/dex" "${CLASS_FILES[@]}"

# 5. Package classes.dex into base APK root
cp "$BUILD_DIR/base.unsigned.apk" "$BUILD_DIR/with_dex.unsigned.apk"
jar uf "$BUILD_DIR/with_dex.unsigned.apk" -C "$BUILD_DIR/dex" classes.dex

# 6. Zipalign
"$BUILD_TOOLS_DIR/zipalign" -f -p 4 "$BUILD_DIR/with_dex.unsigned.apk" "$BUILD_DIR/aligned.unsigned.apk"

# 7. Generate ephemeral signing key if missing & sign APK (v1 + v2 + v3)
if [[ ! -f "$KEYSTORE_PATH" ]]; then
    keytool -genkeypair \
        -keystore "$KEYSTORE_PATH" \
        -storepass android \
        -keypass android \
        -alias sableprobe \
        -keyalg RSA \
        -keysize 2048 \
        -validity 10000 \
        -dname "CN=Sable Probe,O=Sable,C=NL" >/dev/null 2>&1
fi

"$BUILD_TOOLS_DIR/apksigner" sign \
    --ks "$KEYSTORE_PATH" \
    --ks-key-alias sableprobe \
    --ks-pass pass:android \
    --key-pass pass:android \
    --v1-signing-enabled true \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$OUT_APK" \
    "$BUILD_DIR/aligned.unsigned.apk"

"$BUILD_TOOLS_DIR/apksigner" verify --verbose "$OUT_APK"
echo "Built signed APK: $OUT_APK"
