# Refactor SecureStorage and SecureDataHelper lifecycle management

## Overview

Two related changes: (1) Refactor SecureStorage so entryName is a method parameter instead of a constructor parameter, eliminating the ConcurrentHashMap in SecureDataHelper. (2) Rework SecureDataHelper's lifecycle: initialize takes only an activity (constructs BiometricHelper and SecureStorage internally), supports re-initialization by tearing down existing state first (thread-safe), and adds a deinitialize method.

## Context

- Files involved:
  - `android-lib/src/main/java/com/idyllicvision/bare/signer/SecureStorage.kt`
  - `android-lib/src/main/java/com/idyllicvision/bare/signer/SecureDataHelper.kt`
  - `android-lib/README.md` (update usage example)
  - App caller: `app/src/main/java/com/example/app2/MainActivity.kt` (simplify initialization call)
- No changes needed in native C code or JNI bridge (they already pass key name to SecureDataHelper)
- BiometricHelper stays unchanged (already takes activity in constructor)

## Development Approach

- Regular approach (code first)
- Complete each task fully before moving to the next

## Implementation Steps

### Task 1: Refactor SecureStorage to accept entryName as method parameter

**Files:**
- Modify: `android-lib/src/main/java/com/idyllicvision/bare/signer/SecureStorage.kt`

- [x] Remove `entryName` from constructor parameters (keep only `context`)
- [x] Remove `encryptedDataKey` and `ivKey` instance fields
- [x] Add `entryName: String` parameter to: `getDecryptCipher`, `saveEncryptedData`, `decryptData`, `hasStoredData`, `clearEncryptedText`
- [x] Compute `"encrypted_text_$entryName"` and `"encryption_iv_$entryName"` locally inside each method that needs them
- [x] `getEncryptCipher` stays unchanged (no entry-specific logic)
- [x] Run project test suite

### Task 2: Rework SecureDataHelper lifecycle and simplify storage

**Files:**
- Modify: `android-lib/src/main/java/com/idyllicvision/bare/signer/SecureDataHelper.kt`

- [x] Replace `storageCache: ConcurrentHashMap<String, SecureStorage>` with a single `storage: SecureStorage?` field
- [x] Remove `getStorage(name)` method
- [x] Update all instance methods to pass `name` directly to SecureStorage method calls
- [x] Rework `initialize(activity)` companion method:
  - Accept only `activity: FragmentActivity`
  - Use `synchronized(this)` for thread safety
  - If already initialized (activity is set), tear down first: set biometricHelper and storage to null
  - Construct new `BiometricHelper(activity)` and `SecureStorage(activity.applicationContext)` internally
  - Store the new activity, biometricHelper, and storage
- [x] Add `deinitialize()` companion method:
  - Use `synchronized(this)` for thread safety
  - Set biometricHelper, storage, and activity to null on the instance
- [x] Run project test suite

### Task 3: Update callers and documentation

**Files:**
- Modify: `app/src/main/java/com/example/app2/MainActivity.kt`
- Modify: `android-lib/README.md`

- [ ] Simplify MainActivity: remove manual BiometricHelper/SecureStorage construction, call `SecureDataHelper.initialize(this)` with just the activity
- [ ] Update README.md usage example to match new API
- [ ] Run full test suite
- [ ] Run linter/format check (`npm test`)
- [ ] Move this plan to `docs/plans/completed/`
