# bare-signer

Lightweight native signer packaged as an Android `.aar`, distributed via `npm`.

## Install

```bash
npm install
```

If you use this repo directly via `file:` or `git:`, `npm install` will run `./rebuild.sh`
and generate:

```text
node_modules/bare-signer/libs/android/bare-signer-android.aar
```

## Usage (Android)

Add to your **app module** `build.gradle.kts`:

```kotlin
dependencies {
    implementation(
        files("$rootDir/node_modules/bare-signer/libs/android/bare-signer-android.aar")
    )
}
```

Load the native library once (e.g. in your Application or before first use):

```kotlin
    init {
        System.loadLibrary("bare-signer-android")
    }
```

Initialize helpers (e.g. in Application or an entry Activity):

```kotlin
val secureStorage = SecureStorage(this)
val biometricHelper = BiometricHelper(this)

SecureDataHelper.initialize(this, secureStorage, biometricHelper)
```

## Packages

- npm: `bare-signer`
- Android package: `com.idyllicvision.bare.signer`
