# Named Multi-Entry Secure Storage

## Overview

Add support for storing multiple named entries (mnemonics and private keys) in secure storage.
Currently the system stores a single mnemonic. After this change, callers can store and retrieve
multiple pieces of secret data identified by a `name` parameter.

Key changes:
- Add `name` as a top-level parameter to all JS functions (default: `"mnemonic"` or `"private_key"`)
- Remove `account` from public API — `name` replaces it (on Apple, `name` maps to Keychain `account` internally)
- Add `secretType: 'mnemonic' | 'privateKey'` to `sign`/`getPublicKey` — when `'privateKey'`, the `mnemonic` parameter is reinterpreted as raw private key bytes and used directly (no BIP39/HD derivation)
- Rename lower-level C binding exports: `storeMnemonic`/`readMnemonic`/`deleteMnemonic` → `storeData`/`readData`/`deleteData`
- Add `importPrivateKey`, `readPrivateKey`, `deletePrivateKey` JS functions
- Android: namespace SharedPreferences keys by name, single shared AES key
- Apple: `name` maps to Keychain `account` field

## Context

### Files involved
- `binding.c` — JS-to-native bridge, opts parsing, async work dispatch
- `binding.h` — C function declarations for platform implementations
- `binding_android.c` — Android JNI bridge to SecureDataHelper
- `binding_darwin.c` — Apple Keychain implementation
- `shared.c` — Utility functions
- `src/index.js` — Public JS API
- `src/binding.js` — Native binding loader
- `types/index.d.ts` — TypeScript declarations
- `types/binding.d.ts` — Binding type declarations
- `android-lib/.../SecureStorage.kt` — Android AES/GCM encryption with KeyStore
- `android-lib/.../SecureDataHelper.kt` — Synchronous JNI-callable wrappers
- `test.js` — Unit tests

### Design decisions
- **Single shared AES key** on Android (alias: `secure_text_key`). All named entries encrypted with the same key. Delete uses `preserveKey = true`.
- **`name` replaces `account`** in the public API. On Apple, `name` maps to the Keychain `account` field (`kSecAttrAccount`).
- **Default names**: `"mnemonic"` for mnemonic functions, `"private_key"` for private key functions.
- **No Android backward compat** for old unsuffixed key names. All entries use `encrypted_text_{name}` / `encryption_iv_{name}`.
- **Apple backward compat preserved**: default `name="mnemonic"` matches existing Keychain `account="mnemonic"`.
- **Apple Keychain stores raw bytes** natively via `CFData`. No base64 or annotation needed.
- **Android encrypts to base64** before SharedPreferences, so raw bytes are transparent.
- **`name` is a top-level JS parameter**, not inside `opts`.
- **`mnemonic` parameter reused for private keys**: in `sign`/`getPublicKey`, when `secretType === 'privateKey'`, the `mnemonic` parameter holds raw private key bytes. If provided, used directly; if omitted, read from storage by `name`.

## Development Approach
- **Testing approach**: Regular (code first, then tests)
- Complete each task fully before moving to the next
- Run `./rebuild.sh && npm test` after each task
- Run `./build-android-lib.sh` after Android/Kotlin changes

## Implementation Steps

### Task 1: Add `name` to C opts struct and parsing

- [x] Add `char *name` field to `bare_signer_biometric_opts_t` in `binding.c`
- [x] Remove `char *account` field from the struct (replaced by `name`)
- [x] Parse `"name"` from JS opts object in `bare_signer_biometric_opts_parse()`, remove `"account"` parsing
- [x] Free `name` in `bare_signer_biometric_opts_free()`, remove `account` free
- [x] Run `./rebuild.sh && npm test` — must pass

### Task 2: Rename C binding exports from mnemonic to data

- [x] Rename exported JS names in `bare_signer_exports()`: `"storeMnemonic"` → `"storeData"`, `"readMnemonic"` → `"readData"`, `"deleteMnemonic"` → `"deleteData"`
- [x] Rename C entry-point functions: `bare_signer_store_mnemonic` → `bare_signer_store_data`, etc.
- [x] Rename work context types: `bare_signer_store_mnemonic_work_context_t` → `bare_signer_store_data_work_context_t`, etc.
- [x] Rename async worker functions (`_async_do`, `_async_done`) accordingly
- [x] Update `src/index.js` to call `binding.storeData`, `binding.readData`, `binding.deleteData`
- [x] Run `./rebuild.sh && npm test` — must pass

### Task 3: Rename internal platform-level C functions

- [x] In `binding.c`: rename `store_mnemonic_in_keystore` → `store_data_in_keystore`, `get_mnemonic_from_keystore` → `get_data_from_keystore`, `delete_mnemonic_from_keystore` → `delete_data_from_keystore`
- [x] In `binding.h`: rename Android functions (`store_mnemonic_in_android_keystore` → `store_data_in_android_keystore`, etc.)
- [x] In `binding.h`: rename Apple functions (`store_mnemonic_in_apple_keychain` → `store_data_in_apple_keychain`, etc.)
- [x] In `binding_android.c`: rename the three functions to match
- [x] In `binding_darwin.c`: rename the three functions to match
- [x] Rename local variables: `mnemonic` → `data`, `out_mnemonic` → `out_data`, `mnemonic_size` → `data_size` in platform functions and work context structs
- [x] Update all callsites in `binding.c`
- [x] Run `./rebuild.sh && npm test` — must pass

### Task 4: Thread `name` through C to platform functions

- [x] Update dispatch functions in `binding.c` to pass `opts->name` to platform functions
- [x] Update function signatures in `binding.h` to accept `const char *name`
- [x] Update Android functions in `binding_android.c` to accept `name` (pass-through only for now)
- [x] Update Apple functions in `binding_darwin.c` to accept `name` (pass-through only for now)
- [x] Run `./rebuild.sh && npm test` — must pass

### Task 5: Apple — use `name` as Keychain account

- [ ] In `binding_darwin.c`: if `name` is non-NULL and non-empty, use it as `account_name` in store/read/delete
- [ ] If `name` is NULL, fall back to `SIGNER_DEFAULT_ACCOUNT` (`"mnemonic"`)
- [ ] Run `./rebuild.sh && npm test` — must pass

### Task 6: Android — namespace SharedPreferences keys by `name`

- [ ] In `SecureStorage.kt`: change constructor to accept `entryName: String`
- [ ] Derive keys as `"encrypted_text_$entryName"` and `"encryption_iv_$entryName"`
- [ ] Keep `KEY_ALIAS`, `PREFS_NAME`, `TRANSFORMATION`, `GCM_TAG_LENGTH` as shared constants
- [ ] In `SecureDataHelper.kt`: add `name` parameter to `saveEncryptedTextNative`, `getDecryptedTextNative`, `deleteEncryptedTextNative`
- [ ] In `SecureDataHelper.kt`: create `SecureStorage` instances per name (cache in a map keyed by name)
- [ ] In `SecureDataHelper.kt`: update sync methods to accept and forward `name`
- [ ] In `binding_android.c`: pass `name` through JNI as `jstring` to Kotlin static methods
- [ ] Update JNI method signatures accordingly
- [ ] Run `./build-android-lib.sh` — must compile
- [ ] Run `./rebuild.sh && npm test` — must pass

### Task 7: Update existing JS functions to pass `name`

- [ ] Update `createMnemonic` to accept `name = 'mnemonic'` and merge into opts for binding call
- [ ] Update `importMnemonic` to accept `name = 'mnemonic'` and merge into opts
- [ ] Update `readMnemonic` to accept `name = 'mnemonic'` and merge into opts
- [ ] Update `deleteMnemonic` to accept `name = 'mnemonic'` and merge into opts
- [ ] Run `./rebuild.sh && npm test` — must pass

### Task 8: Add private key JS functions

- [ ] Add `importPrivateKey({ privateKey, name = 'private_key', opts = {} })` in `src/index.js`
  - `privateKey` must be `Uint8Array`, no BIP39 validation
  - Calls `binding.storeData(buffer, offset, length, { ...opts, name })`
- [ ] Add `readPrivateKey({ name = 'private_key', opts = {} })` in `src/index.js`
  - Returns `Uint8Array`
- [ ] Add `deletePrivateKey({ name = 'private_key', opts = {} })` in `src/index.js`
- [ ] Run `./rebuild.sh && npm test` — must pass

### Task 9: Add `secretType` parameter to sign/getPublicKey

- [ ] Update `sign()` to accept `name = 'mnemonic'` and `secretType = 'mnemonic'`
  - When `secretType === 'mnemonic'` (default): current behavior. If `mnemonic` param provided, use it as mnemonic string; otherwise read from storage by `name`. Then BIP39 → seed → HD derive → sign.
  - When `secretType === 'privateKey'`: the `mnemonic` parameter is reinterpreted as raw private key bytes (`Uint8Array`). If provided, use directly; if not, read from storage by `name`. Use as private key for the specified curve. `password` and `path` are ignored.
- [ ] Update `getPublicKey()` with same `name` and `secretType` parameters
  - When `secretType === 'privateKey'`: compute public key directly from raw private key bytes
- [ ] Add JSDoc documenting that when `secretType === 'privateKey'`, the `mnemonic` parameter holds raw private key bytes (if set, used directly; if omitted, read from secure storage)
- [ ] Update `Signer` class to accept `name` and `secretType` in constructor, forward in all operations
- [ ] Run `./rebuild.sh && npm test` — must pass

### Task 10: Update TypeScript declarations

- [ ] Add `name?: string` to all function parameter types in `types/index.d.ts`
- [ ] Add `secretType?: 'mnemonic' | 'privateKey'` to `sign`, `getPublicKey`, and `Signer`
- [ ] Remove `account` from `KeychainOptions` type
- [ ] Add `importPrivateKey`, `readPrivateKey`, `deletePrivateKey` declarations
- [ ] Update `types/binding.d.ts` with `storeData`/`readData`/`deleteData`
- [ ] Add JSDoc: `name` maps to Keychain `account` on Apple
- [ ] Run `npm test` — must pass

### Task 11: Add tests

- [ ] Test: `importPrivateKey` stores raw bytes, `readPrivateKey` retrieves them unchanged
- [ ] Test: store two mnemonics under different names, read both back correctly
- [ ] Test: `deleteMnemonic({ name: 'x' })` removes only that entry
- [ ] Test: `createMnemonic` with explicit `name` stores under that name
- [ ] Test: default names — `createMnemonic()` uses `"mnemonic"`, `importPrivateKey()` uses `"private_key"`
- [ ] Test: `sign({ secretType: 'privateKey', mnemonic: rawKeyBytes, ... })` uses raw key (both curves)
- [ ] Test: `getPublicKey({ secretType: 'privateKey', mnemonic: rawKeyBytes, ... })` returns correct public key
- [ ] Test: `sign`/`getPublicKey` with `secretType: 'privateKey'` reading from storage by name
- [ ] Run `npm test` — all tests must pass

### Task 12: Verify acceptance criteria

- [ ] Multiple named entries coexist without collision
- [ ] `importPrivateKey` round-trips raw bytes
- [ ] `sign`/`getPublicKey` with `secretType: 'privateKey'` work with inline and stored keys, both curves
- [ ] Run full `npm test`
- [ ] Run `./rebuild.sh` — clean build
- [ ] Run `./build-android-lib.sh` — clean build

## Technical Details

### JS API (after change)

```js
// Mnemonic functions (name defaults to "mnemonic"):
createMnemonic({ name, wordCount, returnMnemonic, storeMnemonic, opts })
importMnemonic({ mnemonic, name, validate, opts })
readMnemonic({ name, opts })
deleteMnemonic({ name, opts })

// Private key functions (name defaults to "private_key"):
importPrivateKey({ privateKey, name, opts })
readPrivateKey({ name, opts })
deletePrivateKey({ name, opts })

// Signing (name defaults to "mnemonic", secretType defaults to "mnemonic"):
sign({ mnemonic, password, path, curve, data, name, secretType, opts })
getPublicKey({ mnemonic, password, path, curve, name, secretType, opts })

// Signer class:
new Signer({ autoLockMs, name, secretType, opts })
```

### sign/getPublicKey behavior by secretType

The `mnemonic` parameter is reused for both secret types. When `secretType === 'privateKey'`,
it holds raw private key bytes instead of a BIP39 phrase. If omitted, the value is read from
secure storage using `name`.

| secretType | `mnemonic` param meaning | If omitted, reads | Derivation | password/path |
|------------|-------------------------|-------------------|-----------|---------------|
| `'mnemonic'` (default) | BIP39 mnemonic string | storage by `name` | BIP39 → seed → HD path → child key | Used |
| `'privateKey'` | Raw private key `Uint8Array` | storage by `name` | None — used directly | Ignored |

### opts parameter (platform-specific biometric settings only)

| Field | Type | Platform | Description |
|-------|------|----------|-------------|
| `requireBiometric` | `boolean` | Android | Require BIOMETRIC_STRONG auth |
| `allowDeviceCredential` | `boolean` | Android | Allow PIN/password/pattern fallback |
| `title` | `string` | Both | Biometric prompt title |
| `subtitle` | `string` | Android | Prompt subtitle |
| `description` | `string` | Android | Prompt description |
| `cancel` | `string` | Android | Negative button text |
| `service` | `string` | Apple | Keychain service name |
| `access_control` | `string` | Apple | Access control policy |

`account` removed from opts. Use `name` top-level parameter instead.
On Apple, `name` maps to the Keychain `account` field (`kSecAttrAccount`).

### C struct

```c
typedef struct {
  char *name;                     // Entry identifier
                                  // Apple: maps to kSecAttrAccount
                                  // Android: suffix for SharedPreferences keys
  char *service;                  // Apple only: kSecAttrService
  char *access_control;           // Apple only
  bool require_biometric;         // Android
  bool allow_device_credential;   // Android
  char *title;                    // Both: biometric prompt title
  char *subtitle;                 // Android
  char *description;              // Android
  char *cancel;                   // Android
} bare_signer_biometric_opts_t;
```

### Android storage layout

All entries use suffixed keys in SharedPreferences file `secure_prefs`:
- `encrypted_text_{name}` — Base64-encoded AES/GCM ciphertext
- `encryption_iv_{name}` — Base64-encoded GCM initialization vector

KeyStore alias: `secure_text_key` (single shared key for all entries)

### Name resolution flow
1. JS function sets `name` default (`"mnemonic"` or `"private_key"`) if caller omits it
2. `name` merged into opts: `{ ...opts, name }`
3. C parses `name` from opts object
4. Platform functions receive `name`:
   - **Apple**: used as `account` in Keychain queries
   - **Android**: used as suffix in SharedPreferences keys

## Post-Completion

**Manual verification:**
- Test on Android device: store mnemonic + private key under different names, biometric prompt, read both back
- Test on iOS device: same multi-entry test, verify Keychain isolation by account
- Test `sign` with `secretType: 'privateKey'` on real device with both curves
