# bare-signer (Android library)

A small Android library that bundles **SecureStorage**, **BiometricHelper**, and **SecureDataHelper**
under the package `com.idyllicvision.bare.signer`. It’s meant to be reused across apps and to work
nicely with projects that use **bare-kit**.

> **Where this module lives in this repo**
>
> `external/bare-signer/android-lib`

---

## Requirements

- Android Gradle Plugin 8.x
- Gradle 8.x
- JDK 17 (recommended)
- Android SDK installed and `sdk.dir` set (via `<project-root>/local.properties` or `ANDROID_HOME` env var)
- Kotlin 1.9+

> If your app uses AndroidX (almost all do), ensure you have `android.useAndroidX=true` in *both*
> the root `gradle.properties` and this module’s `gradle.properties`.

---

## Build (from this repository)

From the root of the main project:

```bash
./gradlew :external:bare-signer:android-lib:clean           :external:bare-signer:android-lib:assembleRelease
```

Artifacts will be produced inside:

```
external/bare-signer/android-lib/build/outputs/aar/        # AAR
```

## Use this library in your **current** app (same monorepo)

1) **Include the module** in your root `settings.gradle.kts`:
```kotlin
pluginManagement {
  repositories { google(); mavenCentral(); gradlePluginPortal() }
}
dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
  repositories { google(); mavenCentral() }
}

rootProject.name = "your-app"
include(":app")

// add the library module
include(":external:bare-signer:android-lib")
project(":external:bare-signer:android-lib").projectDir =
    file("external/bare-signer/android-lib")
```

2) **Depend on the module** from your app’s `app/build.gradle.kts`:
```kotlin
dependencies {
  implementation(project(":external:bare-signer:android-lib"))
  // … your other deps
}
```

3) **(If you use bare‑kit)** keep your existing JNI setup. The signer library itself does not ship .so
files; it only provides the Kotlin helpers. If you later add native binaries for this module, make
sure they are packaged either in its AAR or added to your app’s `jniLibs`:

```kotlin
android {
  sourceSets["main"].jniLibs.srcDirs(
      "src/main/addons",           // output of bare-link
      "libs/bare-kit/jni"          // your existing bare-kit .so files
      // "external/bare-signer/android-lib/android-dist/jni" // if you decide to place .so here
  )
}
```

4) **Initialize in your Activity**:
```kotlin
import com.idyllicvision.bare.signer.*

// … inside your Activity.onCreate(..)
val secureStorage = SecureStorage(this)
val biometricHelper = BiometricHelper(this)
SecureDataHelper.initialize(this, secureStorage, biometricHelper)
```

Now you can call:
```kotlin
SecureDataHelper.saveEncryptedTextNative("hello", 60L)
val decrypted = SecureDataHelper.getDecryptedTextNative(60L)
```

---

## Use this library in a **different** Android project

You have two simple options:

### Option A — Copy the module folder
- Copy the entire `external/bare-signer/android-lib` folder into your new repo (e.g. to `libs/bare-signer/android-lib`).
- Add the same `include(...)` stanza to that project’s `settings.gradle.kts`.
- Add `implementation(project(":libs:bare-signer:android-lib"))` to the app module.
- Build. Done.

### Option B — Make it a separate Git repository
- Turn `external/bare-signer` (or even `external/bare-signer/android-lib`) into its **own** Git repo.
- Add it as a Git submodule to apps that need it, or just clone it into `libs/bare-signer/android-lib`.
- Then follow Option A steps in that app.

> We intentionally avoid Maven/Central publishing to keep the workflow local and simple.

---

## Troubleshooting

- **Plugin version errors**  
  If you see something like *“plugin is already on the classpath with an unknown version”* — keep the
  AGP version only in the **root build** and remove duplicate `classpath("com.android.tools.build:gradle:…")`
  from nested places. In this layout, the library module uses the root’s plugin version.

- **AndroidX warning**  
  Add `android.useAndroidX=true` to `gradle.properties` (root and module).

- **SDK path not found**  
  Create `<repo-root>/local.properties` with
  ```
  sdk.dir=/Users/<you>/Library/Android/sdk
  ```

- **Duplicate JNI libs**  
  If you see *“Duplicate resources (.so)”* — ensure each ABI `.so` is included **once** (either from `addons`,
  or `libs/bare-kit/jni`, or the signer’s own `jni`, but not duplicated).

- **`TextEncoder is not defined` in worklet JS**  
  In bare-kit environments, use `Buffer.from(string, "utf8")` instead of `TextEncoder`.

---

## License

Apache-2.0 (see `LICENSE`).

