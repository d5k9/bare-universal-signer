#!/usr/bin/env bash

rm -fr build-ios-simulator build-ios
npx bare-make generate --platform ios --arch arm64 -b build-ios --define SIGNER_PLATFORM=iphoneos
npx bare-make build -b build-ios
npx bare-make install --link -b build-ios

rm -fr build-ios
npx bare-make generate --platform ios --simulator --arch arm64 -b build-ios-simulator --define SIGNER_PLATFORM=iphonesimulator
npx bare-make build -b build-ios-simulator
npx bare-make install --link -b build-ios-simulator

export ANDROID_HOME=${HOME}/Library/Android/sdk

rm -fr build-android-arm64
npx bare-make generate --platform android --arch arm64 -b build-android-arm64
npx bare-make build -b build-android-arm64
npx bare-make install --link -b build-android-arm64

rm -fr build-android-arm
npx bare-make generate --platform android --arch arm -b build-android-arm
npx bare-make build -b build-android-arm
npx bare-make install --link -b build-android-arm

rm -fr build-android-ia32
npx bare-make generate --platform android --arch ia32 -b build-android-ia32
npx bare-make build -b build-android-ia32
npx bare-make install --link -b build-android-ia32

rm -fr build-android-x64
npx bare-make generate --platform android --arch x64 -b build-android-x64
npx bare-make build -b build-android-x64
npx bare-make install --link -b build-android-x64
