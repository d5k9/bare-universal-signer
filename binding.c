#include <assert.h>
#include <bare.h>
#include <js.h>
#include <utf.h>
#include <string.h>
#include <stdio.h>
#include "signer/signer.hpp"

#if defined(__APPLE__)
  #include <CoreFoundation/CoreFoundation.h>
  #include <Security/Security.h>
#endif

#if defined(__APPLE__)
static char *
dup_osstatus_message(OSStatus status) {
  CFStringRef message = SecCopyErrorMessageString(status, NULL);
  if (message != NULL) {
    char buffer[256];
    if (CFStringGetCString(message, buffer, sizeof(buffer), kCFStringEncodingUTF8)) {
      CFRelease(message);
      return strdup(buffer);
    }
    CFRelease(message);
  }

  char fallback[64];
  snprintf(fallback, sizeof(fallback), "keychain error (%d)", (int) status);
  return strdup(fallback);
}
#endif

static js_value_t *
bare_addon_sign(js_env_t *env, js_callback_info_t *info) {
  int err;

  const size_t args_num = 7;  
  size_t argc = args_num;
  js_value_t *argv[args_num];
  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);
  assert(argc == 7);
  
  bool ok;
  err = js_is_string(env, argv[0], &ok);
  assert(err == 0);
  if (!ok) {
    printf("[bare_addon_sign] argument 1 is not a string\n");

    js_value_t *code;
    err = js_create_string_latin1(env, (const latin1_t *) "ERROR_ARG1", -1, &code);
    assert(err == 0);
    js_value_t *error_msg;
    err = js_create_string_latin1(env, (const latin1_t *) "argument 1 is not a string", -1, &error_msg);
    assert(err == 0);
    js_value_t *result;
    err = js_create_error(env, code, error_msg, &result);
    assert(err == 0);

    return result;
  }

  const size_t LN = 4024;
  unsigned char mnemonic[LN];
  unsigned char password[LN];
  unsigned char path[LN];
  unsigned char curve_str[LN];
  size_t actual_ln;

  err = js_get_value_string_latin1(env, argv[0], (latin1_t *) &mnemonic, LN, &actual_ln);
  assert(err == 0);
  
  if (actual_ln >= LN) {
    fprintf(stderr, "mnemonic is too long: %zu\n", actual_ln);
    return NULL;
  }
  mnemonic[actual_ln] = '\0';
  
  err = js_get_value_string_latin1(env, argv[1], (latin1_t *) &password, LN, &actual_ln);
  assert(err == 0);
  if (actual_ln >= LN) {
    fprintf(stderr, "password is too long: %zu\n", actual_ln);
    return NULL;
  }
  password[actual_ln] = '\0';
  
  err = js_get_value_string_latin1(env, argv[2], (latin1_t *) &path, LN, &actual_ln);
  assert(err == 0);
  if (actual_ln >= LN) {
    fprintf(stderr, "path is too long: %zu\n", actual_ln);
    return NULL;
  }
  path[actual_ln] = '\0';

  err = js_get_value_string_latin1(env, argv[3], (latin1_t *) &curve_str, LN, &actual_ln);
  assert(err == 0);
  if (actual_ln >= LN) {
    fprintf(stderr, "curve is too long: %zu\n", actual_ln);
    return NULL;
  }
  curve_str[actual_ln] = '\0';

  Curve curve;
  if (strcmp((const char*)curve_str, "secp256k1") == 0) {
    curve = CURVE_SECP256K1;
  } else if (strcmp((const char*)curve_str, "ed25519") == 0) {
    curve = CURVE_ED25519;
  } else {
    fprintf(stderr, "unknown curve: %s\n", curve_str);
    js_value_t *code;
    err = js_create_string_latin1(env, (const latin1_t *) "ERROR_CURVE", -1, &code);
    assert(err == 0);
    js_value_t *error_msg;
    err = js_create_string_latin1(env, (const latin1_t *) "unsupported curve", -1, &error_msg);
    assert(err == 0);
    js_value_t *result;
    err = js_create_error(env, code, error_msg, &result);
    assert(err == 0);
    return result;
  }

  void *data;
  err = js_get_arraybuffer_info(env, argv[4], &data, NULL);
  assert(err == 0);

  int64_t offset;
  err = js_get_value_int64(env, argv[5], &offset);
  assert(err == 0);

  int64_t data_len;
  err = js_get_value_int64(env, argv[6], &data_len);
  assert(err == 0);

  const size_t sig_len = 64;
  uint8_t signature[sig_len];
  
  SIGNER_result_t result_sign = SIGNER_sign_with_mnemonic(
    (const char*) mnemonic, 
    (const char*) password, 
    (const char*) path, 
    curve,
    &((uint8_t*)data)[offset], 
    data_len, 
    signature,
    sig_len
  );
  
  if (result_sign.error_code != SUCCESS) {
    fprintf(stderr, "signing failed: %s\n", result_sign.error_message);
    js_value_t *code;
    err = js_create_string_latin1(env, (const latin1_t *) "ERROR_SIGN", -1, &code);
    assert(err == 0);
    js_value_t *error_msg;
    err = js_create_string_latin1(env, (const latin1_t *) result_sign.error_message, -1, &error_msg);
    assert(err == 0);
    js_value_t *result;
    err = js_create_error(env, code, error_msg, &result);
    assert(err == 0);
    return result;
  }

  void *sig_data;

  js_value_t *result;
  err = js_create_arraybuffer(env, sig_len, &sig_data, &result);
  assert(err == 0);

  memcpy(sig_data, signature, sig_len);

  return result;
}

static js_value_t *
bare_addon_get_public_key(js_env_t *env, js_callback_info_t *info) {
  int err;

  const size_t args_num = 4;  
  size_t argc = args_num;
  js_value_t *argv[args_num];
  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);
  assert(argc == 4);

  const size_t LN = 4024;
  unsigned char mnemonic[LN];
  unsigned char password[LN];
  unsigned char path[LN];
  unsigned char curve_str[LN];
  size_t actual_ln;

  err = js_get_value_string_latin1(env, argv[0], (latin1_t *) &mnemonic, LN, &actual_ln);
  assert(err == 0);
  if (actual_ln >= LN) {
    fprintf(stderr, "mnemonic is too long: %zu\n", actual_ln);
    return NULL;
  }
  mnemonic[actual_ln] = '\0';
  
  err = js_get_value_string_latin1(env, argv[1], (latin1_t *) &password, LN, &actual_ln);
  assert(err == 0);
  if (actual_ln >= LN) {
    fprintf(stderr, "password is too long: %zu\n", actual_ln);
    return NULL;
  }
  password[actual_ln] = '\0';
  
  err = js_get_value_string_latin1(env, argv[2], (latin1_t *) &path, LN, &actual_ln);
  assert(err == 0);
  if (actual_ln >= LN) {
    fprintf(stderr, "path is too long: %zu\n", actual_ln);
    return NULL;
  }
  path[actual_ln] = '\0';

  err = js_get_value_string_latin1(env, argv[3], (latin1_t *) &curve_str, LN, &actual_ln);
  assert(err == 0);
  if (actual_ln >= LN) {
    fprintf(stderr, "curve is too long: %zu\n", actual_ln);
    return NULL;
  }
  curve_str[actual_ln] = '\0';

  Curve curve;
  if (strcmp((const char*)curve_str, "secp256k1") == 0) {
    curve = CURVE_SECP256K1;
  } else if (strcmp((const char*)curve_str, "ed25519") == 0) {
    curve = CURVE_ED25519;
  } else {
    fprintf(stderr, "unknown curve: %s\n", curve_str);
    js_value_t *code;
    err = js_create_string_latin1(env, (const latin1_t *) "ERROR_CURVE", -1, &code);
    assert(err == 0);
    js_value_t *error_msg;
    err = js_create_string_latin1(env, (const latin1_t *) "unsupported curve", -1, &error_msg);
    assert(err == 0);
    js_value_t *result;
    err = js_create_error(env, code, error_msg, &result);
    assert(err == 0);
    return result;
  }

  // 33 bytes for secp256k1 compressed, 32 bytes for ed25519
  const size_t pubkey_len = (curve == CURVE_SECP256K1) ? 33 : 32;
  uint8_t public_key[pubkey_len];
  
  SIGNER_result_t result_pubkey = SIGNER_get_public_key(
    (const char*) mnemonic, 
    (const char*) password, 
    (const char*) path, 
    curve,
    public_key,
    pubkey_len
  );
  
  if (result_pubkey.error_code != SUCCESS) {
    fprintf(stderr, "get public key failed: %s\n", result_pubkey.error_message);
    js_value_t *code;
    err = js_create_string_latin1(env, (const latin1_t *) "ERROR_PUBKEY", -1, &code);
    assert(err == 0);
    js_value_t *error_msg;
    err = js_create_string_latin1(env, (const latin1_t *) result_pubkey.error_message, -1, &error_msg);
    assert(err == 0);
    js_value_t *result;
    err = js_create_error(env, code, error_msg, &result);
    assert(err == 0);
    return result;
  }

  void *pubkey_data;
  js_value_t *result;
  err = js_create_arraybuffer(env, pubkey_len, &pubkey_data, &result);
  assert(err == 0);

  memcpy(pubkey_data, public_key, pubkey_len);

  return result;
}

static js_value_t*
mk_error(js_env_t *env, const char *code_str, const char *msg_str) {
    js_value_t *code;
    int err = js_create_string_latin1(env, (const latin1_t *) code_str ? code_str : "ERROR_UNKNOWN", -1, &code);
    if (err != 0) return NULL;

    js_value_t *error_msg;
    err = js_create_string_latin1(env, (const latin1_t *) msg_str ? msg_str : "unknown error", -1, &error_msg);
    if (err != 0) return NULL;

    js_value_t *result;
    err = js_create_error(env, code, error_msg, &result);
    if (err != 0) return NULL;

    return result;
}

// return 0 on success
int
save_and_read_keychain_item(char **error_msg) {

#if defined(__APPLE__)
  if (error_msg != NULL) {
    *error_msg = NULL;
  }

  const char *service_c = "bare-signer-demo-service";
  const char *account_c = "bare-signer-demo-account";
  const UInt8 payload[] = "bare-signer-keychain-test";

  CFStringRef service = NULL;
  CFStringRef account = NULL;
  CFDataRef value = NULL;
  CFMutableDictionaryRef add_query = NULL;
  CFMutableDictionaryRef read_query = NULL;
  CFTypeRef result = NULL;
  SecAccessControlRef access_control = NULL;
  CFErrorRef access_error = NULL;
  OSStatus status;
  int rc = 1;

  service = CFStringCreateWithCString(kCFAllocatorDefault, service_c, kCFStringEncodingUTF8);
  if (service == NULL) {
    if (error_msg != NULL) *error_msg = strdup("CFStringCreateWithCString failed for service");
    goto cleanup;
  }

  account = CFStringCreateWithCString(kCFAllocatorDefault, account_c, kCFStringEncodingUTF8);
  if (account == NULL) {
    if (error_msg != NULL) *error_msg = strdup("CFStringCreateWithCString failed for account");
    goto cleanup;
  }

  value = CFDataCreate(kCFAllocatorDefault, payload, sizeof(payload) - 1);
  if (value == NULL) {
    if (error_msg != NULL) *error_msg = strdup("CFDataCreate failed");
    goto cleanup;
  }

  access_control = SecAccessControlCreateWithFlags(
    NULL,
    kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
    kSecAccessControlBiometryAny,
    // kSecAccessControlUserPresence,
    &access_error
  );
  if (access_control == NULL) {
    if (error_msg != NULL) {
      if (access_error != NULL) {
        CFStringRef desc = CFErrorCopyDescription(access_error);
        if (desc != NULL) {
          char buffer[256];
          if (CFStringGetCString(desc, buffer, sizeof(buffer), kCFStringEncodingUTF8)) {
            *error_msg = strdup(buffer);
          } else {
            *error_msg = strdup("SecAccessControlCreateWithFlags failed");
          }
          CFRelease(desc);
        } else {
          *error_msg = strdup("SecAccessControlCreateWithFlags failed");
        }
      } else {
        *error_msg = strdup("SecAccessControlCreateWithFlags failed");
      }
    }
    if (access_error != NULL) {
      CFRelease(access_error);
      access_error = NULL;
    }
    goto cleanup;
  }

  if (access_error != NULL) {
    CFRelease(access_error);
    access_error = NULL;
  }

  add_query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  if (add_query == NULL) {
    if (error_msg != NULL) *error_msg = strdup("CFDictionaryCreateMutable failed");
    goto cleanup;
  }

  CFDictionarySetValue(add_query, kSecClass, kSecClassGenericPassword);
  CFDictionarySetValue(add_query, kSecAttrService, service);
  CFDictionarySetValue(add_query, kSecAttrAccount, account);
  CFDictionarySetValue(add_query, kSecValueData, value);
  CFDictionarySetValue(add_query, kSecAttrAccessControl, access_control);
  access_control = NULL;

  SecItemDelete(add_query);
  status = SecItemAdd(add_query, NULL);
  if (status != errSecSuccess) {
    if (error_msg != NULL) *error_msg = dup_osstatus_message(status);
    goto cleanup;
  }

  printf("[C] keychain item saved\n");

  read_query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  if (read_query == NULL) {
    if (error_msg != NULL) *error_msg = strdup("CFDictionaryCreateMutable failed (read)");
    goto cleanup;
  }

  CFDictionarySetValue(read_query, kSecClass, kSecClassGenericPassword);
  CFDictionarySetValue(read_query, kSecAttrService, service);
  CFDictionarySetValue(read_query, kSecAttrAccount, account);
  CFDictionarySetValue(read_query, kSecReturnData, kCFBooleanTrue);
  CFDictionarySetValue(read_query, kSecMatchLimit, kSecMatchLimitOne);

  status = SecItemCopyMatching(read_query, &result);
  if (status != errSecSuccess) {
    if (error_msg != NULL) *error_msg = dup_osstatus_message(status);
    goto cleanup;
  }

  if (result != NULL && CFGetTypeID(result) == CFDataGetTypeID()) {
    CFDataRef data = (CFDataRef) result;
    CFIndex len = CFDataGetLength(data);
    const UInt8 *bytes = CFDataGetBytePtr(data);
    printf("[C] keychain item read (%ld bytes): %.*s\n", (long) len, (int) len, (const char *) bytes);
  } else {
    if (error_msg != NULL) *error_msg = strdup("SecItemCopyMatching returned unexpected result");
    goto cleanup;
  }

  SecItemDelete(add_query);
  rc = 0;

cleanup:
  if (result != NULL) CFRelease(result);
  if (read_query != NULL) CFRelease(read_query);
  if (add_query != NULL) {
    SecItemDelete(add_query);
    CFRelease(add_query);
  }
  if (access_control != NULL) CFRelease(access_control);
  if (access_error != NULL) CFRelease(access_error);
  if (value != NULL) CFRelease(value);
  if (account != NULL) CFRelease(account);
  if (service != NULL) CFRelease(service);
  return rc;
#else
  (void)error_msg;
  fprintf(stderr, "[C] Keychain APIs are unavailable on this platform\n");
  return 1;
#endif
}

static js_value_t *
bare_addon_create_mnemonic(js_env_t *env, js_callback_info_t *info) {
  int err;
  js_value_t *result = NULL;

  printf("[C] Creating mnemonic...\n");
  char *error_msg = NULL;
  char *error_code = NULL;
  int r = save_and_read_keychain_item(&error_msg);
  if (r != 0) {
    error_code = strdup("ERROR_KEYCHAIN");
    goto cleanup;
  }

  size_t argc = 1;
  js_value_t *argv[1];
  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);
  assert(argc == 1);

  int32_t word_count;
  err = js_get_value_int32(env, argv[0], &word_count);
  assert(err == 0);

  // Validate word count
  if (word_count != 12 && word_count != 15 && word_count != 18 && word_count != 21 && word_count != 24) {
    js_value_t *code;
    err = js_create_string_latin1(env, (const latin1_t *) "ERROR_WORD_COUNT", -1, &code);
    assert(err == 0);
    js_value_t *error_msg;
    err = js_create_string_latin1(env, (const latin1_t *) "word count must be 12, 15, 18, 21, or 24", -1, &error_msg);
    assert(err == 0);
    js_value_t *result;
    err = js_create_error(env, code, error_msg, &result);
    assert(err == 0);
    return result;
  }

  // Allocate buffer for mnemonic (24 words * 8 avg chars + 23 spaces + null = ~216)
  enum { MNEMONIC_LEN = 256 }; // simulate constexpr
  char mnemonic[MNEMONIC_LEN];
  
  SIGNER_result_t result_mnemonic = SIGNER_create_mnemonic(word_count, mnemonic, MNEMONIC_LEN);
  
  if (result_mnemonic.error_code != SUCCESS) {
    fprintf(stderr, "create mnemonic failed: %s\n", result_mnemonic.error_message);
    js_value_t *code;
    err = js_create_string_latin1(env, (const latin1_t *) "ERROR_MNEMONIC", -1, &code);
    assert(err == 0);
    js_value_t *error_msg;
    err = js_create_string_latin1(env, (const latin1_t *) result_mnemonic.error_message, -1, &error_msg);
    assert(err == 0);
    js_value_t *result;
    err = js_create_error(env, code, error_msg, &result);
    assert(err == 0);
    return result;
  }

  err = js_create_string_latin1(env, (const latin1_t *) mnemonic, -1, &result);
  assert(err == 0);

cleanup:
  if (result == NULL) {
    result = mk_error(env, error_code, error_msg);
  }
  if (error_code) free(error_code);
  if (error_msg) free(error_msg);

  return result;
}

static js_value_t *
bare_addon_exports(js_env_t *env, js_value_t *exports) {
  int err;

#define V(name, fn) \
  { \
    js_value_t *val; \
    err = js_create_function(env, name, -1, fn, NULL, &val); \
    assert(err == 0); \
    err = js_set_named_property(env, exports, name, val); \
    assert(err == 0); \
  }

  V("sign", bare_addon_sign)
  V("getPublicKey", bare_addon_get_public_key)
  V("createMnemonic", bare_addon_create_mnemonic)
#undef V

  return exports;
}

BARE_MODULE(bare_addon, bare_addon_exports)
