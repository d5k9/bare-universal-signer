#!/usr/bin/env bash

rm -fr build-ios-simulator build-ios

npx bare-make generate --platform ios --arch arm64 -b build-ios --define SIGNER_PLATFORM=iphoneos
npx bare-make build -b build-ios
npx bare-make install --link -b build-ios

npx bare-make generate --platform ios --simulator --arch arm64 -b build-ios-simulator --define SIGNER_PLATFORM=iphonesimulator
npx bare-make build -b build-ios-simulator
npx bare-make install --link -b build-ios-simulator