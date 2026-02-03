#!/usr/bin/env bash

set -ex # Exit on error, print all commands

# rm -fr build/build-darwin-arm64
# npx bare-make generate --platform darwin --arch arm64 -b build/build-darwin-arm64
# npx bare-make build -b build/build-darwin-arm64
# npx bare-make install --link -b build/build-darwin-arm64

# rm -fr build/build-ios
# npx bare-make generate --platform ios --arch arm64 -b build/build-ios --define SIGNER_PLATFORM=iphoneos
# npx bare-make build -b build/build-ios
# npx bare-make install --link -b build/build-ios

# rm -fr build/build-ios-simulator
# npx bare-make generate --platform ios --simulator --arch arm64 -b build/build-ios-simulator --define SIGNER_PLATFORM=iphonesimulator
# npx bare-make build -b build/build-ios-simulator
# npx bare-make install --link -b build/build-ios-simulator

export ANDROID_HOME=${HOME}/Library/Android/sdk

# rm -fr build/build-android-arm64
# npx bare-make generate --platform android --arch arm64 -b build/build-android-arm64
# npx bare-make build -b build/build-android-arm64
# npx bare-make install --link -b build/build-android-arm64

# rm -fr build/build-android-arm
# npx bare-make generate --platform android --arch arm -b build/build-android-arm
# npx bare-make build -b build/build-android-arm
# npx bare-make install --link -b build/build-android-arm

# rm -fr build/build-android-ia32
# npx bare-make generate --platform android --arch ia32 -b build/build-android-ia32
# npx bare-make build -b build/build-android-ia32
# npx bare-make install --link -b build/build-android-ia32

# rm -fr build/build-android-x64
# npx bare-make generate --platform android --arch x64 -b build/build-android-x64
# npx bare-make build -b build/build-android-x64
# npx bare-make install --link -b build/build-android-x64

build() {
    local platform=$1
    local arch=$2
    local simulator=$3
    local build_dir="build/build-${platform}-${arch}${simulator:+-simulator}"
    rm -fr ${build_dir}

    local generate_cmd="npx bare-make generate --platform ${platform} --arch ${arch}"
    if [ -n "${simulator}" ]; then
        generate_cmd="${generate_cmd} --simulator"
    fi
    generate_cmd="${generate_cmd} -b ${build_dir}"

    ${generate_cmd}
    npx bare-make build -b ${build_dir}
    npx bare-make install --link -b ${build_dir}
}

rm -fr build
rm -fr prebuilds
mkdir -p build

build android arm64
build android arm
build android ia32
build android x64
build ios arm64
build ios arm64 yes
build darwin arm64

