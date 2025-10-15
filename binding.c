#include <assert.h>
#include <bare.h>
#include <js.h>
#include <utf.h>
#include <string.h>
#include <stdio.h>
#include "signer/signer.hpp"

#ifdef __ANDROID__
#include <android/log.h>
#endif

int
get_mnemonic_from_keystore(char *out_mnemonic, size_t *mnemonic_size, char *out_error, size_t *error_size);

static js_value_t*
mk_error(js_env_t *env, const char *code_str, const char *msg_str);

void
log_message(const char *format, ...) {
  va_list args;
  va_start(args, format);
#ifdef __ANDROID__
  __android_log_vprint(ANDROID_LOG_INFO, "bare", format, args);
#else
  vprintf(format, args);
  printf("\n");
#endif
  va_end(args);
}

  #if defined(__ANDROID__)
#include <jni.h>
#include <dlfcn.h>

JavaVM *javaVM = NULL;

static void
ensure_javavm_initialized(void) {
  if (javaVM != NULL) {
    return;
  }

  // Dynamically load the get_global_jvm function from libapp2.so
  void* handle = dlopen("libapp2.so", RTLD_LAZY);
  if (handle == NULL) {
    fprintf(stderr, "[bare] Failed to dlopen libapp2.so: %s\n", dlerror());
    return;
  }

  typedef JavaVM* (*get_jvm_func)(void);
  get_jvm_func get_jvm = (get_jvm_func)dlsym(handle, "get_global_jvm");

  if (get_jvm == NULL) {
    fprintf(stderr, "[bare] Failed to find get_global_jvm: %s\n", dlerror());
    dlclose(handle);
    return;
  }

  javaVM = get_jvm();
  printf("[bare] JavaVM initialized: %p\n", javaVM);

  // Don't dlclose - keep the handle open while we use the JavaVM
}
#endif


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
bare_signer_sign(js_env_t *env, js_callback_info_t *info) {
  int err;

  const size_t args_num = 8;
  size_t argc = args_num;
  js_value_t *argv[args_num];
  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);
  assert(argc == 8);
  
  bool ok;
  err = js_is_string(env, argv[0], &ok);
  assert(err == 0);
  if (!ok) {
    printf("[bare_signer_sign] argument 1 is not a string\n");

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

  bool _get_mnemonic_from_keystore;
  err = js_get_value_bool(env, argv[7], &_get_mnemonic_from_keystore);
  assert(err == 0);

  if (_get_mnemonic_from_keystore) {
    size_t mnemonic_len = LN;
    memset(mnemonic, 0, LN);
    size_t error_len = LN;
    char error_msg[LN];
    err = get_mnemonic_from_keystore((char*) mnemonic, &mnemonic_len, error_msg, &error_len);
    if (err != 0) {
      js_value_t *error = mk_error(env, "KEYSTORE_ERROR", error_msg);
      err = js_throw(env, error);
      assert(err == 0);
      return NULL;
    }
  } else {
    err = js_get_value_string_latin1(env, argv[0], (latin1_t *) &mnemonic, LN, &actual_ln);
    assert(err == 0);

    if (actual_ln >= LN) {
      fprintf(stderr, "mnemonic is too long: %zu\n", actual_ln);
      return NULL;
    }
    mnemonic[actual_ln] = '\0';
  }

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
    log_message("Signing failed: %s", result_sign.error_message);
    js_value_t *error = mk_error(env, "SIGN_ERROR", result_sign.error_message);
    err = js_throw(env, error);
    assert(err == 0);
    return NULL;
  }
  log_message("Signed successfully");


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
    int err = js_create_string_latin1(env, (const latin1_t *) (code_str ? code_str : "ERROR_UNKNOWN"), -1, &code);
    if (err != 0) return NULL;

    js_value_t *error_msg;
    err = js_create_string_latin1(env, (const latin1_t *) (msg_str ? msg_str : "unknown error"), -1, &error_msg);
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
  *error_msg = strdup("Keychain APIs are unavailable on this platform");
  return 1;
#endif
}

// Helper to safely copy string to buffer and update size
static int
safe_copy_string(const char *src, char *dest, size_t *dest_size) {
  if (dest == NULL || dest_size == NULL || *dest_size == 0) {
    return -1;
  }

  size_t src_len = strlen(src);
  size_t bytes_to_copy = (src_len + 1 > *dest_size) ? (*dest_size - 1) : src_len;

  memcpy(dest, src, bytes_to_copy);
  dest[bytes_to_copy] = '\0';
  *dest_size = bytes_to_copy + 1;

  return (src_len + 1 > *dest_size) ? -1 : 0;
}

#if defined(__ANDROID__)


// Helper to find application class using the app's ClassLoader
static jclass
find_app_class(JNIEnv *env, const char *class_name) {
  // Get the current thread's context class loader via ActivityThread
  jclass activityThreadClass = (*env)->FindClass(env, "android/app/ActivityThread");
  if (!activityThreadClass) {
    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
    return NULL;
  }

  jmethodID currentActivityThreadMethod = (*env)->GetStaticMethodID(
    env, activityThreadClass, "currentActivityThread", "()Landroid/app/ActivityThread;");
  if (!currentActivityThreadMethod) {
    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
    return NULL;
  }

  jobject activityThread = (*env)->CallStaticObjectMethod(env, activityThreadClass, currentActivityThreadMethod);
  if (!activityThread) {
    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
    return NULL;
  }

  jmethodID getApplicationMethod = (*env)->GetMethodID(
    env, activityThreadClass, "getApplication", "()Landroid/app/Application;");
  if (!getApplicationMethod) {
    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
    return NULL;
  }

  jobject application = (*env)->CallObjectMethod(env, activityThread, getApplicationMethod);
  if (!application) {
    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
    return NULL;
  }

  jclass contextClass = (*env)->FindClass(env, "android/content/Context");
  jmethodID getClassLoaderMethod = (*env)->GetMethodID(
    env, contextClass, "getClassLoader", "()Ljava/lang/ClassLoader;");

  jobject classLoader = (*env)->CallObjectMethod(env, application, getClassLoaderMethod);
  if (!classLoader) {
    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
    return NULL;
  }

  jclass classLoaderClass = (*env)->FindClass(env, "java/lang/ClassLoader");
  jmethodID loadClassMethod = (*env)->GetMethodID(
    env, classLoaderClass, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");

  jstring classNameStr = (*env)->NewStringUTF(env, class_name);
  jclass targetClass = (jclass)(*env)->CallObjectMethod(env, classLoader, loadClassMethod, classNameStr);

  (*env)->DeleteLocalRef(env, classNameStr);

  if ((*env)->ExceptionCheck(env)) {
    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
    return NULL;
  }

  return targetClass;
}

void
store_mnemonic_in_android_keystore(const char *mnemonic) {
  ensure_javavm_initialized();
  assert(javaVM != NULL);
  JNIEnv *env = NULL;
  jint result = (*javaVM)->AttachCurrentThread(javaVM, &env, NULL);
  assert(result == JNI_OK && env != NULL);

// new
  jclass helperClass = find_app_class(env, "com.example.app2.SecureDataHelper");
  if (!helperClass) {
    __android_log_print(ANDROID_LOG_ERROR, "bare", "Failed to find SecureDataHelper class");
    goto done;
  }

  __android_log_print(ANDROID_LOG_INFO, "bare", "Successfully found SecureDataHelper class");

  jmethodID saveMethod = (*env)->GetStaticMethodID(
    env, helperClass, "saveEncryptedTextNative", "(Ljava/lang/String;J)V");

  if (!saveMethod) {
    __android_log_print(ANDROID_LOG_ERROR, "bare", "Failed to find saveEncryptedTextNative method");
    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
    goto done;
  }

  jstring mnemonicStr = (*env)->NewStringUTF(env, mnemonic);
  if (!mnemonicStr) {
    __android_log_print(ANDROID_LOG_ERROR, "bare", "Failed to create Java string");
    goto done;
  }

  __android_log_print(ANDROID_LOG_INFO, "bare", "Calling saveEncryptedTextNative with mnemonic");

    // timeout 60 sec
    (*env)->CallStaticVoidMethod(env, helperClass, saveMethod, mnemonicStr, 60L);

  if ((*env)->ExceptionCheck(env)) {
    __android_log_print(ANDROID_LOG_ERROR, "bare", "Exception calling saveEncryptedTextNative");
    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
  } else {
    __android_log_print(ANDROID_LOG_INFO, "bare", "saveEncryptedTextNative called successfully");
  }

  (*env)->DeleteLocalRef(env, mnemonicStr);

done:
  (*javaVM)->DetachCurrentThread(javaVM);
}

// Returns 0 on success, -1 on error
// On input: *mnemonic_size and *error_size contain buffer sizes
// On output: *mnemonic_size and *error_size contain actual bytes written (including null terminator)
int
get_mnemonic_from_android_keystore(char *out_mnemonic, size_t *mnemonic_size, char *out_error, size_t *error_size) {
  ensure_javavm_initialized();
  if (javaVM == NULL) {
    if (out_error && error_size) {
      safe_copy_string("JavaVM not initialized", out_error, error_size);
    }
    return -1;
  }

  JNIEnv *env = NULL;
  jint result = (*javaVM)->AttachCurrentThread(javaVM, &env, NULL);
  if (result != JNI_OK || env == NULL) {
    if (out_error && error_size) {
      safe_copy_string("Failed to attach thread", out_error, error_size);
    }
    return -1;
  }

  int ret = -1;

  jclass helperClass = find_app_class(env, "com.example.app2.SecureDataHelper");
  if (!helperClass) {
    if (out_error && error_size) {
      safe_copy_string("Failed to find SecureDataHelper class", out_error, error_size);
    }
    __android_log_print(ANDROID_LOG_ERROR, "bare", "Failed to find SecureDataHelper class");
    goto done;
  }

  jmethodID getMethod = (*env)->GetStaticMethodID(
    env, helperClass, "getDecryptedTextNative", "(J)Ljava/lang/String;");

  if (!getMethod) {
    if (out_error && error_size) {
      safe_copy_string("Failed to find getDecryptedTextNative method", out_error, error_size);
    }
    __android_log_print(ANDROID_LOG_ERROR, "bare", "Failed to find getDecryptedTextNative method");
    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
    goto done;
  }

  __android_log_print(ANDROID_LOG_INFO, "bare", "Calling getDecryptedTextNative with 60s timeout");
  jstring mnemonicStr = (jstring)(*env)->CallStaticObjectMethod(env, helperClass, getMethod, 60L);

  // Check for exceptions
  if ((*env)->ExceptionCheck(env)) {
    jthrowable exception = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);

    // Get exception message
    jclass throwableClass = (*env)->FindClass(env, "java/lang/Throwable");
    jmethodID getMessageMethod = (*env)->GetMethodID(env, throwableClass, "getMessage", "()Ljava/lang/String;");
    jstring messageStr = (jstring)(*env)->CallObjectMethod(env, exception, getMessageMethod);

    if (messageStr) {
      const char* message = (*env)->GetStringUTFChars(env, messageStr, NULL);
      if (out_error && error_size) {
        safe_copy_string(message, out_error, error_size);
      }
      __android_log_print(ANDROID_LOG_ERROR, "bare", "Exception: %s", message);
      (*env)->ReleaseStringUTFChars(env, messageStr, message);
      (*env)->DeleteLocalRef(env, messageStr);
    } else {
      if (out_error && error_size) {
        safe_copy_string("Unknown exception occurred", out_error, error_size);
      }
      __android_log_print(ANDROID_LOG_ERROR, "bare", "Unknown exception occurred");
    }

    (*env)->DeleteLocalRef(env, exception);
    (*env)->DeleteLocalRef(env, throwableClass);
    goto done;
  }

  // Success - extract the string
  if (mnemonicStr) {
    const char* mnemonic = (*env)->GetStringUTFChars(env, mnemonicStr, NULL);
    if (out_mnemonic && mnemonic_size) {
      if (safe_copy_string(mnemonic, out_mnemonic, mnemonic_size) == 0) {
        __android_log_print(ANDROID_LOG_INFO, "bare", "Successfully retrieved mnemonic (%zu bytes)", *mnemonic_size);
        ret = 0;
      } else {
        if (out_error && error_size) {
          safe_copy_string("Mnemonic buffer too small", out_error, error_size);
        }
        __android_log_print(ANDROID_LOG_ERROR, "bare", "Mnemonic buffer too small");
      }
    }
    (*env)->ReleaseStringUTFChars(env, mnemonicStr, mnemonic);
    (*env)->DeleteLocalRef(env, mnemonicStr);
  } else {
    if (out_error && error_size) {
      safe_copy_string("Returned string is null", out_error, error_size);
    }
    __android_log_print(ANDROID_LOG_ERROR, "bare", "Returned string is null");
  }

done:
  (*javaVM)->DetachCurrentThread(javaVM);
  return ret;
}
#endif

int
get_mnemonic_from_keystore(char *out_mnemonic, size_t *mnemonic_size, char *out_error, size_t *error_size) {
#ifdef __ANDROID__
  return get_mnemonic_from_android_keystore(out_mnemonic, mnemonic_size, out_error, error_size);
#else
  if (out_error != NULL && error_size != NULL) {
    const char *msg = "retrieving mnemonic from the keystore is not implemented on this platform";
    safe_copy_string(msg, out_error, error_size);
  } else if (error_size != NULL) {
    *error_size = 0;
  }
  if (mnemonic_size != NULL) *mnemonic_size = 0;
  return -1;
#endif
}

static js_value_t *
bare_signer_create_mnemonic(js_env_t *env, js_callback_info_t *info) {
  int err;
  js_value_t *result = NULL;

  printf("[SIGNER]  Creating mnemonic...\n");

  // todo: remove
#if defined(__ANDROID__)
  // ensure_javavm_initialized();
  // char buf[100];
  // snprintf(buf, sizeof(buf), "vm initialized: %p", javaVM);
  // err = js_create_string_latin1(env, (const latin1_t *) buf, -1, &result);
  // assert(err == 0);
  // return result;
#endif

  char *error_msg = NULL;
  char *error_code = NULL;
  #ifdef __APPLE__
  int r = save_and_read_keychain_item(&error_msg);
  if (r != 0) {


    error_code = strdup("ERROR_KEYCHAIN");
    goto cleanup;
  }
  #endif

  size_t argc = 3;
  js_value_t *argv[3];
  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);
  assert(argc == 3);

  int32_t word_count;
  err = js_get_value_int32(env, argv[0], &word_count);
  assert(err == 0);

  bool return_mnemonic;
  err = js_get_value_bool(env, argv[1], &return_mnemonic);
  assert(err == 0);

  bool store_mnemonic;
  err = js_get_value_bool(env, argv[2], &store_mnemonic);
  assert(err == 0);


  // Validate word count
  if (word_count != 12 && word_count != 15 && word_count != 18 && word_count != 21 && word_count != 24) {
    error_code = strdup("ERROR_WORD_COUNT");
    error_msg = strdup("word count must be 12, 15, 18, 21, or 24");
    goto cleanup;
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

  if (return_mnemonic) {
    err = js_create_string_latin1(env, (const latin1_t *) mnemonic, -1, &result);
  } else {
    err = js_create_string_latin1(env, (const latin1_t *) "", -1, &result);
  }
  assert(err == 0);

  if (store_mnemonic) {
    // Here you would securely store the mnemonic, e.g., in the system keystore
    // For this example, we just print a message
#if defined(__ANDROID__)
    store_mnemonic_in_android_keystore(mnemonic);
#endif
    printf("[C] Mnemonic stored securely (simulated)\n");
  }

cleanup:
  ; // add statement after label to prevent -Wc23-extensions warning
  js_value_t *error = NULL;

  if (result == NULL) {
    error = mk_error(env, error_code, error_msg);
  }
  if (error_code) free(error_code);
  if (error_msg) free(error_msg);

  if (error != NULL) {
    err = js_throw(env, error);
    assert(err == 0);
    return NULL;
  }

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

  V("sign", bare_signer_sign)
  V("getPublicKey", bare_addon_get_public_key)
  V("createMnemonic", bare_signer_create_mnemonic)
#undef V

  return exports;
}

BARE_MODULE(bare_addon, bare_addon_exports)
