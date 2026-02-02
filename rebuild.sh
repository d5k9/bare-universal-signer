#!/usr/bin/env bash

set -euo pipefail
set -x

# Paths
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${ROOT_DIR}"

ANDROID_LIB_DIR="${ROOT_DIR}/android-lib"
JNI_LIBS_DIR="${ANDROID_LIB_DIR}/src/main/jniLibs"
AAR_OUTPUT_DIR="${ROOT_DIR}/libs/android"

# 1. Resolve Android SDK
SDK_PATH="${ANDROID_HOME:-}"

if [ -z "${SDK_PATH}" ] && [ -f "${ROOT_DIR}/../../local.properties" ]; then
  SDK_PATH="$(grep '^sdk.dir=' "${ROOT_DIR}/../../local.properties" | cut -d'=' -f2- || true)"
fi

if [ -z "${SDK_PATH}" ] && [ -d "${HOME}/Library/Android/sdk" ]; then
  SDK_PATH="${HOME}/Library/Android/sdk"
fi

if [ -z "${SDK_PATH}" ]; then
  echo "ERROR: Android SDK not found."
  echo "Set ANDROID_HOME or create ../../local.properties with sdk.dir=/path/to/sdk"
  exit 1
fi

export ANDROID_HOME="${SDK_PATH}"
echo "Using ANDROID_HOME=${ANDROID_HOME}"

# local.properties for android-lib
cat > "${ANDROID_LIB_DIR}/local.properties" <<EOF
sdk.dir=${ANDROID_HOME}
EOF

# gradle.properties for android-lib
cat > "${ANDROID_LIB_DIR}/gradle.properties" <<EOF
android.useAndroidX=true
android.enableJetifier=true
android.suppressUnsupportedCompileSdk=36
EOF

# 2. Original build() helper
build() {
    local platform=$1
    local arch=$2
    # Use ${:-} defaults: set -u would fail on missing positional args
    local signer_platform=${3:-}
    local simulator=${4:-}
    local build_dir="${ROOT_DIR}/build/build-${platform}-${arch}${simulator:+-simulator}"

    rm -fr "${build_dir}"

    local generate_cmd="npx bare-make generate --platform ${platform} --arch ${arch}"
    if [ -n "${simulator}" ]; then
        generate_cmd="${generate_cmd} --simulator"
    fi
    if [ -n "${signer_platform}" ]; then
        generate_cmd="${generate_cmd} --define SIGNER_PLATFORM=${signer_platform}"
    fi
    generate_cmd="${generate_cmd} -b ${build_dir}"

    ${generate_cmd}
    npx bare-make build -b "${build_dir}"
    npx bare-make install --link -b "${build_dir}"
}

# 3. Cleanup
rm -fr "${ROOT_DIR}/build" "${ROOT_DIR}/prebuilds" "${JNI_LIBS_DIR}" "${AAR_OUTPUT_DIR}"
mkdir -p "${ROOT_DIR}/build" "${AAR_OUTPUT_DIR}"

pids=()

# 4. Android builds
build android arm64 &
pids+=($!)
build android arm &
pids+=($!)
build android ia32 &
pids+=($!)
build android x64 &
pids+=($!)

# 5. iOS builds
build ios arm64 iphoneos &
pids+=($!)
build ios arm64 iphonesimulator yes &
pids+=($!)

failed=0
for pid in "${pids[@]}"; do
    if ! wait "$pid"; then
        failed=1
    fi
done

if [ $failed -ne 0 ]; then
    echo "One or more builds failed"
    exit 1
fi

# 6. Map prebuilds -> android-lib/src/main/jniLibs/<ABI>/libbare-signer.so
mkdir -p "${JNI_LIBS_DIR}"

copy_android_lib() {
    local prebuild_dir=$1
    local abi=$2

    local base="${ROOT_DIR}/prebuilds/${prebuild_dir}"
    local src_so="${base}/libbare-signer.so"
    local src_bare="${base}/bare-signer.bare"

    local src=""
    if [ -f "${src_so}" ]; then
        src="${src_so}"
    elif [ -f "${src_bare}" ]; then
        src="${src_bare}"
    fi

    if [ -n "${src}" ]; then
        local dst_dir="${JNI_LIBS_DIR}/${abi}"
        local dst="${dst_dir}/libbare-signer.so"
        mkdir -p "${dst_dir}"
        cp "${src}" "${dst}"
        echo "Mapped ${src} -> ${dst}"
    else
        echo "WARN: no artifact for ${prebuild_dir} (${abi}), skipping"
    fi
}

copy_android_lib "android-arm64" "arm64-v8a"
copy_android_lib "android-arm"   "armeabi-v7a"
copy_android_lib "android-ia32"  "x86"
copy_android_lib "android-x64"   "x86_64"

# 7. Select Gradle
GRADLE_CMD=""

if [ -x "${ROOT_DIR}/../../gradlew" ]; then
    GRADLE_CMD="${ROOT_DIR}/../../gradlew"
fi

if [ -z "${GRADLE_CMD}" ] && command -v gradle >/dev/null 2>&1; then
    GRADLE_CMD="gradle"
fi

if [ -z "${GRADLE_CMD}" ]; then
    echo "ERROR: Gradle wrapper ../../gradlew not found and 'gradle' not available in PATH." >&2
    exit 1
fi

# 8. Build AAR via android-lib
"${GRADLE_CMD}" -p "${ANDROID_LIB_DIR}" --no-daemon clean copyAarToNpmAndroid

echo "✅ AAR ready at: ${AAR_OUTPUT_DIR}/bare-signer-android.aar"
