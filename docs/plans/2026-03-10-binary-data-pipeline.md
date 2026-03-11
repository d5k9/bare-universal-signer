# Binary Data Pipeline

## Overview

Convert the secure storage data pipeline from null-terminated C strings to length-prefixed binary buffers.
Currently, data flows as `const char *` through C, `NewStringUTF`/`String` through JNI/Kotlin, and `strlen()`
determines length. This breaks for arbitrary binary data (e.g., raw private keys containing `0x00` bytes).

Key changes:
- C layer: pass `data + data_len` instead of null-terminated `const char *`
- Android JNI: use `jbyteArray` instead of `NewStringUTF`/`jstring`
- Kotlin: accept/return `ByteArray` instead of `String`
- Apple: use explicit length instead of `strlen()` for `CFDataCreate`
- JS: remove hex-encoding workaround for private keys
- Read path: track actual data length instead of using `strlen()` on returned buffer

## Context

### Files involved
- `binding.c` — work context structs, async workers, JS-to-C bridge
- `binding.h` — platform function declarations
- `binding_android.c` — JNI bridge (`NewStringUTF` → `NewByteArray`)
- `binding_darwin.c` — Apple Keychain (`strlen()` → explicit length)
- `android-lib/.../SecureStorage.kt` — encrypt/decrypt (`String` → `ByteArray`)
- `android-lib/.../SecureDataHelper.kt` — sync wrappers (`String` → `ByteArray`)
- `src/index.js` — remove hex-encoding workaround
- `types/index.d.ts` — no API changes expected (public API unchanged)
- `test.js` — update/add tests for binary round-trip

### Design decisions
- **Unified pipeline**: both mnemonics and private keys flow as raw bytes. No separate String path.
- **Buffer size**: keep `bare_signer_DATA_LEN = 256`. Sufficient for private keys (32 bytes) and mnemonics (~240 bytes).
- **data_len field**: add `size_t data_len` to work context structs to track actual data length through async boundary.
- **Kotlin encryption**: `cipher.doFinal(ByteArray)` and `Base64.encodeToString()` work on `ByteArray` directly — no UTF-8 conversion needed.
- **Apple Keychain**: `CFDataCreate` already accepts `(UInt8 *, length)` — just pass explicit length instead of `strlen()`.
- **Backward compatibility**: data already stored as encrypted bytes in Base64. The storage format doesn't change — only the in-memory transport between layers changes. However, previously stored data was UTF-8 encoded before encryption, so existing entries will decode to valid UTF-8 bytes, which is a valid `ByteArray`.

## Development Approach
- **Testing approach**: Regular (code first, then tests)
- Complete each task fully before moving to the next
- Run `./rebuild.sh && npm test` after each task
- Run `./build-android-lib.sh` after Android/Kotlin changes
- **CRITICAL: every task MUST include new/updated tests** for code changes in that task
- **CRITICAL: all tests must pass before starting next task**
- **CRITICAL: update this plan file when scope changes during implementation**

## Testing Strategy
- **Unit tests**: required for every task (via `npm test`)
- Tests run on macOS (Apple Keychain path), so Android JNI changes are verified by compilation only

## Progress Tracking
- Mark completed items with `[x]` immediately when done
- Add newly discovered tasks with ➕ prefix
- Document issues/blockers with ⚠️ prefix

## Implementation Steps

### Task 1: Add `data_len` to C work context and store path

- [x] Add `size_t data_len` field to `bare_signer_store_data_work_context_t` in `binding.c`
- [x] Set `ctx->data_len = data_len` when copying data in `bare_signer_store_data()` (line ~797)
- [x] Remove null-termination: delete `ctx->data[data_len] = '\0'` (line ~798)
- [x] Update `store_data_in_keystore()` signature to accept `const char *data, size_t data_len` in `binding.c`
- [x] Update `bare_signer_store_data_async_do()` to pass `ctx->data_len`
- [x] Update `store_data_in_keystore()` body to forward `data_len` to platform functions
- [x] Update platform function declarations in `binding.h`: add `size_t data_len` parameter to `store_data_in_android_keystore()` and `store_data_in_apple_keychain()`
- [x] Run `./rebuild.sh && npm test` — must pass

### Task 2: Add `data_len` to C work context and read path

- [ ] Add `size_t data_len` field to `bare_signer_read_data_work_context_t` in `binding.c`
- [ ] Update `get_data_from_keystore()` signature: change `size_t *data_size` semantics to return actual bytes read (not including null terminator)
- [ ] In `bare_signer_read_data_async_do()`: after `get_data_from_keystore()` succeeds, store returned length in `ctx->data_len`
- [ ] In `bare_signer_read_data_async_done()`: use `ctx->data_len` instead of `strlen(ctx->data)` (line ~539) for `js_create_arraybuffer`
- [ ] Update `get_data_from_keystore()` body to forward length semantics to platform functions
- [ ] Update platform function declarations in `binding.h`: ensure `get_data_from_android_keystore()` and `get_data_from_apple_keychain()` return actual byte count via `data_size`
- [ ] Run `./rebuild.sh && npm test` — must pass

### Task 3: Apple — use explicit length instead of `strlen()`

- [ ] In `store_data_in_apple_keychain()`: add `size_t data_len` parameter, use it in `CFDataCreate()` instead of `strlen(data)` (line ~116)
- [ ] In `store_data_in_apple_keychain()`: replace `strlen(data) == 0` check with `data_len == 0` (line ~80)
- [ ] In `get_data_from_apple_keychain()`: set `*data_size = len` (byte count, not `len + 1`) and remove null-termination of `out_data` (line ~273)
- [ ] Write tests: store and retrieve 32 random bytes containing `0x00` via `importPrivateKey`/`readPrivateKey` (after JS hex removal in Task 6, test binary round-trip at C level for now)
- [ ] Run `./rebuild.sh && npm test` — must pass

### Task 4: Android JNI — switch from `jstring` to `jbyteArray` for data

- [ ] In `store_data_in_android_keystore()`: add `size_t data_len` parameter
- [ ] Replace `NewStringUTF(env, data)` with `NewByteArray(env, data_len)` + `SetByteArrayRegion()`
- [ ] Replace null/empty check (`data == NULL || *data == '\0'`) with `data == NULL || data_len == 0`
- [ ] Update JNI method signature string for `saveEncryptedTextNative`: change first `Ljava/lang/String;` to `[B` (byte array)
- [ ] In `get_data_from_android_keystore()`: change return type handling from `jstring`/`GetStringUTFChars` to `jbyteArray`/`GetByteArrayElements`
- [ ] Update JNI method signature string for `getDecryptedTextNative`: change return type from `Ljava/lang/String;` to `[B`
- [ ] Copy byte array contents to `out_data` buffer, set `*data_size` to array length
- [ ] Run `./build-android-lib.sh` — must compile (Kotlin changes in next task)

### Task 5: Kotlin — switch from `String` to `ByteArray`

- [ ] In `SecureStorage.kt`: change `saveEncryptedText(cipher, text: String)` to `saveEncryptedData(cipher, data: ByteArray)`
- [ ] Remove `text.toByteArray(Charsets.UTF_8)` — encrypt `data` directly with `cipher.doFinal(data)`
- [ ] Change `decryptText(cipher): String` to `decryptData(cipher): ByteArray`
- [ ] Remove `String(decrypted, Charsets.UTF_8)` — return `cipher.doFinal(encrypted)` directly
- [ ] In `SecureDataHelper.kt`: change `saveEncryptedTextSync(text: String, ...)` to `saveEncryptedDataSync(data: ByteArray, ...)`
- [ ] Change `text.isEmpty()` validation to `data.isEmpty()`
- [ ] Change `getDecryptedTextSync(...): String` to `getDecryptedDataSync(...): ByteArray`
- [ ] Update `saveEncryptedTextNative` → `saveEncryptedDataNative`: change `text: String` to `data: ByteArray`
- [ ] Update `getDecryptedTextNative` → `getDecryptedDataNative`: change return type from `String` to `ByteArray`
- [ ] Run `./build-android-lib.sh` — must compile

### Task 6: Remove JS hex-encoding workaround

- [ ] In `importPrivateKey()`: pass `privateKey` bytes directly to `binding.storeData()` without hex encoding (remove lines ~244-246)
- [ ] In `readPrivateKey()`: return raw bytes from `binding.readData()` without hex decoding (remove `decodeHexPrivateKey`)
- [ ] In `sign()` (`secretType === 'privateKey'` path): read raw bytes directly, remove hex decoding (lines ~66-67)
- [ ] In `getPublicKey()` (`secretType === 'privateKey'` path): same — remove hex decoding (lines ~116-117)
- [ ] In `Signer._ensureUnlocked()` (`secretType === 'privateKey'` path): remove hex decoding (lines ~300-301)
- [ ] Remove `decodeHexPrivateKey()` function (lines ~15-20) if no longer referenced
- [ ] Write tests for binary round-trip: store raw 32-byte key with `0x00` bytes, read it back, verify identical
- [ ] Run `./rebuild.sh && npm test` — must pass

### Task 7: Verify acceptance criteria

- [ ] Verify `importPrivateKey` round-trips raw bytes containing `0x00`
- [ ] Verify mnemonics still work unchanged (store + read + sign)
- [ ] Verify `sign`/`getPublicKey` with `secretType: 'privateKey'` work with inline and stored keys
- [ ] Run full `npm test`
- [ ] Run `./rebuild.sh` — clean build
- [ ] Run `./build-android-lib.sh` — clean build

### Task 8: [Final] Update documentation

- [ ] Update TypeScript declarations if any signatures changed
- [ ] Remove any stale comments about hex encoding

## Technical Details

### Data flow after change

**Store path:**
```
JS: binding.storeData(buffer, offset, length, opts)
  → C: bare_signer_store_data() copies bytes + length to ctx
  → C async: store_data_in_keystore(data, data_len, ...)
  → Android: jbyteArray via SetByteArrayRegion(data, data_len)
     → Kotlin: saveEncryptedDataNative(data: ByteArray, ...)
     → SecureStorage: cipher.doFinal(data) → Base64 → SharedPreferences
  → Apple: CFDataCreate(data, data_len)
     → Keychain: SecItemAdd with raw CFData
```

**Read path:**
```
  ← Apple: CFDataGetLength/CFDataGetBytePtr → memcpy to out_data, set data_size
  ← Android: Kotlin returns ByteArray → JNI GetByteArrayElements → memcpy to out_data, set data_size
  ← C async: ctx->data_len = returned data_size
  ← C done: js_create_arraybuffer(ctx->data_len), memcpy
  ← JS: ArrayBuffer with raw bytes
```

### JNI signature changes

| Method | Before | After |
|--------|--------|-------|
| `saveEncryptedDataNative` | `(Ljava/lang/String;Ljava/lang/String;JZZ...)V` | `([BLjava/lang/String;JZZ...)V` |
| `getDecryptedDataNative` | `(Ljava/lang/String;JZZ...)Ljava/lang/String;` | `(Ljava/lang/String;JZZ...)[B` |

### Kotlin method renames

| Before | After |
|--------|-------|
| `saveEncryptedText(cipher, text: String)` | `saveEncryptedData(cipher, data: ByteArray)` |
| `decryptText(cipher): String` | `decryptData(cipher): ByteArray` |
| `saveEncryptedTextSync(text: String, ...)` | `saveEncryptedDataSync(data: ByteArray, ...)` |
| `getDecryptedTextSync(...): String` | `getDecryptedDataSync(...): ByteArray` |
| `saveEncryptedTextNative(text: String, ...)` | `saveEncryptedDataNative(data: ByteArray, ...)` |
| `getDecryptedTextNative(...): String` | `getDecryptedDataNative(...): ByteArray` |

## Post-Completion

**Manual verification:**
- Test on Android device: store private key with null bytes, read back, verify identical
- Test on iOS device: same binary round-trip test
- Test backward compatibility: read previously stored mnemonic after upgrade
