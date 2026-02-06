#include <assert.h>
#include <bare.h>
#include <js.h>
#include <utf.h>
#include <string.h>
#include <stdio.h>
#include "binding.h"

typedef struct {
  char *service; // Darwin only
  char *account; // Darwin only
  char *access_control; // valid values: UserPresence(default, Darwin), BiometryAny (Darwin), BiometryCurrentSet (Darwin)
  bool require_biometric;       // Android
  bool allow_device_credential; // Android
  char *title;                  // Android & Darwin biometric prompt title (kSecUseOperationPrompt)
  char *subtitle;               // Android
  char *description;            // Android
  char *cancel;                 // Android
} bare_signer_biometric_opts_t;

int
get_mnemonic_from_keystore(char *out_mnemonic, size_t *mnemonic_size, char *out_error, size_t *error_size, bare_signer_biometric_opts_t* opts);

static js_value_t*
mk_error(js_env_t *env, const char *code_str, const char *msg_str);

#ifdef __ANDROID__
#include <jni.h>
#include <dlfcn.h>
#include <android/log.h>

JavaVM *javaVM = NULL;

static void
ensure_javavm_initialized(void) {
  if (javaVM != NULL) {
    return;
  }

  // Dynamically load the get_global_jvm function from libbare-signer-android.so
  void *handle = dlopen("libbare-signer-android.so", RTLD_LAZY);
  if (handle == NULL) {
    fprintf(stderr, "[bare] Failed to dlopen libbare-signer-android.so: %s\n", dlerror());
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

enum { bare_signer_MNEMONIC_LEN = 256 };
enum { bare_signer_MAX_ERROR_LEN = 4096 };

void
bare_signer_biometric_opts_free(bare_signer_biometric_opts_t* opts) {
  if (opts == NULL) return;
  if (opts->service != NULL) free(opts->service);
  if (opts->account != NULL) free(opts->account);
  if (opts->access_control != NULL) free(opts->access_control);
  if (opts->title != NULL) free(opts->title);
  if (opts->subtitle != NULL) free(opts->subtitle);
  if (opts->description != NULL) free(opts->description);
  if (opts->cancel != NULL) free(opts->cancel);
  free(opts);
}

typedef struct {
  char *message;
  size_t message_len;
} bare_signer_error_t;

// unpack the null-terminated c-string from the JS string.
// The returned structure contains either the string or an error message.
int
bare_signer_js_unpack_str(js_env_t *env, js_value_t *src, char **dst, bare_signer_error_t *error) {
  bool ok;
  int e;

  if (dst == NULL) {
    if (error != NULL && error->message_len > 0) {
      snprintf(error->message, error->message_len, "dst is NULL");
    }
    return -1;
  }

  *dst = NULL;

  e = js_is_string(env, src, &ok);
  assert(e == 0);
  if (!ok) {
    if (error != NULL && error->message_len > 0) {
      snprintf(error->message, error->message_len, "JS value is not a string");
    }
    return -1;
  }

  size_t actual_ln;
  e = js_get_value_string_utf8(env, src, NULL, 0, &actual_ln);
  assert(e == 0);
  *dst = malloc(actual_ln + 1);
  assert(*dst != NULL);
  e = js_get_value_string_utf8(env, src, (utf8_t *) *dst, actual_ln + 1, NULL);
  assert(e == 0);
  (*dst)[actual_ln] = '\0';

  return 0;
}

int
bare_signer_js_unpack_bool(js_env_t *env, js_value_t *src, bool *dst, bare_signer_error_t *error) {
  int e;

  if (dst == NULL) {
    if (error != NULL && error->message_len > 0) {
      snprintf(error->message, error->message_len, "dst is NULL");
    }
    return -1;
  }

  *dst = false;

  bool ok;
  e = js_is_boolean(env, src, &ok);
  assert(e == 0);
  if (!ok) {
    if (error != NULL && error->message_len > 0) {
      snprintf(error->message, error->message_len, "JS value is not a boolean");
    }
    return -1;
  }

  e = js_get_value_bool(env, src, dst);
  assert(e == 0);

  return 0;
}

bare_signer_biometric_opts_t*
bare_signer_biometric_opts_parse(js_env_t* env, js_value_t *opts_js, bare_signer_error_t *error) {
  bare_signer_biometric_opts_t *opts = calloc(1, sizeof(bare_signer_biometric_opts_t));
  if (opts == NULL) return NULL;

  bool success = false;

  bool ok;
  int e = js_has_named_property(env, opts_js, "service", &ok);
  assert(e == 0);
  if (ok) {
    js_value_t *service_js;
    e = js_get_named_property(env, opts_js, "service", &service_js);
    assert(e == 0);
    if (bare_signer_js_unpack_str(env, service_js, &opts->service, error) != 0) {
      goto cleanup;
    }
  }

  e = js_has_named_property(env, opts_js, "account", &ok);
  assert(e == 0);
  if (ok) {
    js_value_t *account_js;
    e = js_get_named_property(env, opts_js, "account", &account_js);
    assert(e == 0);
    if (bare_signer_js_unpack_str(env, account_js, &opts->account, error) != 0) {
      goto cleanup;
    }
  }

  e = js_has_named_property(env, opts_js, "access_control", &ok);
  assert(e == 0);
  if (ok) {
    js_value_t *access_control_js;
    e = js_get_named_property(env, opts_js, "access_control", &access_control_js);
    assert(e == 0);
    if (bare_signer_js_unpack_str(env, access_control_js, &opts->access_control, error) != 0) {
      goto cleanup;
    }
  }

  e = js_has_named_property(env, opts_js, "requireBiometric", &ok);
  assert(e == 0);
  if (ok) {
    js_value_t *rb_js;
    e = js_get_named_property(env, opts_js, "requireBiometric", &rb_js);
    assert(e == 0);
    bool is_bool = false;
    e = js_is_boolean(env, rb_js, &is_bool);
    assert(e == 0);
    if (!is_bool) {
      if (error && error->message && error->message_len) {
        strlcpy(error->message, "requireBiometric must be a boolean", error->message_len);
      }
      goto cleanup;
    }
    bool rb = false;
    e = js_get_value_bool(env, rb_js, &rb);
    assert(e == 0);
    opts->require_biometric = rb;
  }

  e = js_has_named_property(env, opts_js, "allowDeviceCredential", &ok);
  assert(e == 0);
  if (ok) {
    js_value_t *adc_js;
    e = js_get_named_property(env, opts_js, "allowDeviceCredential", &adc_js);
    assert(e == 0);
    bool is_bool = false;
    e = js_is_boolean(env, adc_js, &is_bool);
    assert(e == 0);
    if (!is_bool) {
      if (error && error->message && error->message_len) {
        strlcpy(error->message, "allowDeviceCredential must be a boolean", error->message_len);
      }
      goto cleanup;
    }
    bool adc = false;
    e = js_get_value_bool(env, adc_js, &adc);
    assert(e == 0);
    opts->allow_device_credential = adc;
  }

  e = js_has_named_property(env, opts_js, "title", &ok);
  assert(e == 0);
  if (ok) {
    js_value_t *title_js;
    e = js_get_named_property(env, opts_js, "title", &title_js);
    assert(e == 0);
    if (bare_signer_js_unpack_str(env, title_js, &opts->title, error) != 0) {
      goto cleanup;
    }
  }

  e = js_has_named_property(env, opts_js, "subtitle", &ok);
  assert(e == 0);
  if (ok) {
    js_value_t *subtitle_js;
    e = js_get_named_property(env, opts_js, "subtitle", &subtitle_js);
    assert(e == 0);
    if (bare_signer_js_unpack_str(env, subtitle_js, &opts->subtitle, error) != 0) {
      goto cleanup;
    }
  }

  e = js_has_named_property(env, opts_js, "description", &ok);
  assert(e == 0);
  if (ok) {
    js_value_t *desc_js;
    e = js_get_named_property(env, opts_js, "description", &desc_js);
    assert(e == 0);
    if (bare_signer_js_unpack_str(env, desc_js, &opts->description, error) != 0) {
      goto cleanup;
    }
  }

  e = js_has_named_property(env, opts_js, "cancel", &ok);
  assert(e == 0);
  if (ok) {
    js_value_t *cancel_js;
    e = js_get_named_property(env, opts_js, "cancel", &cancel_js);
    assert(e == 0);
    if (bare_signer_js_unpack_str(env, cancel_js, &opts->cancel, error) != 0) {
      goto cleanup;
    }
  }

  success = true;

cleanup:
  if (success) {
    return opts;
  }

  bare_signer_biometric_opts_free(opts);
  return NULL;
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

#define HELPER_CLS "com.idyllicvision.bare.signer.SecureDataHelper"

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

#if defined(__ANDROID__)
static int
store_mnemonic_in_android_keystore(
  const char *mnemonic,
  jboolean require_biometric,
  jboolean allow_device_credential,
  const char *title,
  const char *subtitle,
  const char *description,
  const char *cancel,
  char *out_error,
  size_t *error_size
) {
  if (mnemonic == NULL || *mnemonic == '\0') {
    if (out_error && error_size) safe_copy_string("Mnemonic is null or empty", out_error, error_size);
    return -1;
  }

  ensure_javavm_initialized();
  if (javaVM == NULL) {
    if (out_error && error_size) safe_copy_string("JavaVM not initialized", out_error, error_size);
    return -1;
  }

  JNIEnv *env = NULL;
  jint attach_rc = (*javaVM)->AttachCurrentThread(javaVM, &env, NULL);
  if (attach_rc != JNI_OK || env == NULL) {
    if (out_error && error_size) safe_copy_string("Failed to attach thread", out_error, error_size);
    return -1;
  }

  int rc = -1;
  jclass helperClass = NULL;
  jstring jMnemonic = NULL, jTitle = NULL, jSubtitle = NULL, jDescription = NULL, jCancel = NULL;

  helperClass = find_app_class(env, HELPER_CLS);
  if (!helperClass) {
    if (out_error && error_size) safe_copy_string("Failed to find SecureDataHelper class", out_error, error_size);
    log_message("Failed to find SecureDataHelper class");
    goto done;
  }

  // Signature: (Ljava/lang/String;JZZLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V
  jmethodID saveMethod = (*env)->GetStaticMethodID(
    env, helperClass, "saveEncryptedTextNative", "(Ljava/lang/String;JZZLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"
  );
  if (!saveMethod) {
    if (out_error && error_size) safe_copy_string("Failed to find saveEncryptedTextNative method", out_error, error_size);
    if ((*env)->ExceptionCheck(env)) {
      (*env)->ExceptionDescribe(env);
      (*env)->ExceptionClear(env);
    }
    goto done;
  }

  jMnemonic = (*env)->NewStringUTF(env, mnemonic);
  if (!jMnemonic) {
    if (out_error && error_size) safe_copy_string("OOM: NewStringUTF(mnemonic) failed", out_error, error_size);
    goto done;
  }

  if (title) jTitle = (*env)->NewStringUTF(env, title);
  if (subtitle) jSubtitle = (*env)->NewStringUTF(env, subtitle);
  if (description) jDescription = (*env)->NewStringUTF(env, description);
  if (cancel) jCancel = (*env)->NewStringUTF(env, cancel);

  (*env)->CallStaticVoidMethod(env, helperClass, saveMethod, jMnemonic, 60L, (jboolean) require_biometric, (jboolean) allow_device_credential, jTitle, jSubtitle, jDescription, jCancel);

  if ((*env)->ExceptionCheck(env)) {
    jthrowable exception = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);

    jclass throwableClass = (*env)->FindClass(env, "java/lang/Throwable");
    if (throwableClass) {
      jmethodID getMessage = (*env)->GetMethodID(env, throwableClass, "getMessage", "()Ljava/lang/String;");
      if (getMessage) {
        jstring msgStr = (jstring) (*env)->CallObjectMethod(env, exception, getMessage);
        if (msgStr) {
          const char *msg = (*env)->GetStringUTFChars(env, msgStr, NULL);
          if (out_error && error_size) safe_copy_string(msg ? msg : "Unknown exception", out_error, error_size);
          log_message("Exception: %s", msg ? msg : "(null)");
          if (msg) (*env)->ReleaseStringUTFChars(env, msgStr, msg);
          (*env)->DeleteLocalRef(env, msgStr);
        } else {
          if (out_error && error_size) safe_copy_string("Unknown exception occurred", out_error, error_size);
        }
      }
      (*env)->DeleteLocalRef(env, throwableClass);
    } else {
      if (out_error && error_size) safe_copy_string("Exception thrown (no Throwable class)", out_error, error_size);
    }

    if (exception) (*env)->DeleteLocalRef(env, exception);
    goto done;
  }
  log_message("saveEncryptedTextNative completed successfully");
  rc = 0;

done:
  if (jMnemonic) (*env)->DeleteLocalRef(env, jMnemonic);
  if (jTitle) (*env)->DeleteLocalRef(env, jTitle);
  if (jSubtitle) (*env)->DeleteLocalRef(env, jSubtitle);
  if (jDescription) (*env)->DeleteLocalRef(env, jDescription);
  if (jCancel) (*env)->DeleteLocalRef(env, jCancel);
  if (helperClass) (*env)->DeleteLocalRef(env, helperClass);

  (*javaVM)->DetachCurrentThread(javaVM);
  return rc;
}

#endif

#if defined(__ANDROID__)
int
delete_mnemonic_from_android_keystore(
  jboolean require_biometric, jboolean allow_device_credential, const char *title, const char *subtitle, const char *description, const char *cancel, jboolean preserve_key, char *out_error, size_t *error_size
) {
  ensure_javavm_initialized();
  if (javaVM == NULL) {
    if (out_error && error_size) safe_copy_string("JavaVM not initialized", out_error, error_size);
    return -1;
  }

  JNIEnv *env = NULL;
  if ((*javaVM)->AttachCurrentThread(javaVM, &env, NULL) != JNI_OK || env == NULL) {
    if (out_error && error_size) safe_copy_string("Failed to attach thread", out_error, error_size);
    return -1;
  }

  int rc = -1;

  jclass helperClass = find_app_class(env, HELPER_CLS);
  if (!helperClass) {
    if (out_error && error_size) safe_copy_string("SecureDataHelper class not found", out_error, error_size);
    log_message("[delete] helperClass NULL");

    goto done;
  }

  jmethodID mid = (*env)->GetStaticMethodID(
    env, helperClass, "deleteEncryptedTextNative", "(JZZLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z)V"
  );
  if (!mid) {
    if (out_error && error_size) safe_copy_string("deleteEncryptedTextNative not found", out_error, error_size);
    (*env)->ExceptionClear(env);
    log_message("[delete] methodID NULL");

    goto done;
  }

  jstring jTitle = title ? (*env)->NewStringUTF(env, title) : NULL;
  jstring jSubtitle = subtitle ? (*env)->NewStringUTF(env, subtitle) : NULL;
  jstring jDescription = description ? (*env)->NewStringUTF(env, description) : NULL;
  jstring jCancel = cancel ? (*env)->NewStringUTF(env, cancel) : NULL;

  (*env)->CallStaticVoidMethod(
    env, helperClass, mid, (jlong) 60L, require_biometric, allow_device_credential, jTitle, jSubtitle, jDescription, jCancel, preserve_key
  );

  if ((*env)->ExceptionCheck(env)) {
    jthrowable ex = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);

    jclass thr = (*env)->FindClass(env, "java/lang/Throwable");
    jmethodID getMsg = (*env)->GetMethodID(env, thr, "getMessage", "()Ljava/lang/String;");
    jstring msgStr = (jstring) (*env)->CallObjectMethod(env, ex, getMsg);
    const char *msg = msgStr ? (*env)->GetStringUTFChars(env, msgStr, NULL) : "Unknown exception";
    if (out_error && error_size) safe_copy_string(msg, out_error, error_size);
    log_message("[delete] exception: %s", msg);

    if (msgStr) {
      (*env)->ReleaseStringUTFChars(env, msgStr, msg);
      (*env)->DeleteLocalRef(env, msgStr);
    }
    if (thr) (*env)->DeleteLocalRef(env, thr);
    if (ex) (*env)->DeleteLocalRef(env, ex);
    goto release_and_done;
  }
  log_message("[delete] success");

  rc = 0;

release_and_done:
  if (jCancel) (*env)->DeleteLocalRef(env, jCancel);
  if (jDescription) (*env)->DeleteLocalRef(env, jDescription);
  if (jSubtitle) (*env)->DeleteLocalRef(env, jSubtitle);
  if (jTitle) (*env)->DeleteLocalRef(env, jTitle);

done:
  (*javaVM)->DetachCurrentThread(javaVM);
  return rc;
}
#endif

int
get_mnemonic_from_android_keystore(
  char *out_mnemonic, size_t *mnemonic_size, jboolean require_biometric, jboolean allow_device_credential, const char *title, const char *subtitle, const char *description, const char *cancel, char *out_error, size_t *error_size
) {
  ensure_javavm_initialized();
  if (javaVM == NULL) {
    if (out_error && error_size) safe_copy_string("JavaVM not initialized", out_error, error_size);
    return -1;
  }

  JNIEnv *env = NULL;
  if ((*javaVM)->AttachCurrentThread(javaVM, &env, NULL) != JNI_OK || env == NULL) {
    if (out_error && error_size) safe_copy_string("Failed to attach thread", out_error, error_size);
    return -1;
  }

  int rc = -1;

  jclass helperClass = find_app_class(env, HELPER_CLS);
  if (!helperClass) {
    if (out_error && error_size) safe_copy_string("SecureDataHelper class not found", out_error, error_size);
    log_message("[read] helperClass NULL");

    goto done;
  }

  jmethodID mid = (*env)->GetStaticMethodID(
    env, helperClass, "getDecryptedTextNative", "(JZZLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"
  );
  if (!mid) {
    if (out_error && error_size) safe_copy_string("getDecryptedTextNative not found", out_error, error_size);
    (*env)->ExceptionClear(env);
    log_message("[read] methodID NULL");

    goto done;
  }

  jstring jTitle = title ? (*env)->NewStringUTF(env, title) : NULL;
  jstring jSubtitle = subtitle ? (*env)->NewStringUTF(env, subtitle) : NULL;
  jstring jDescription = description ? (*env)->NewStringUTF(env, description) : NULL;
  jstring jCancel = cancel ? (*env)->NewStringUTF(env, cancel) : NULL;

  jstring jResult = (jstring) (*env)->CallStaticObjectMethod(
    env, helperClass, mid, (jlong) 60L, require_biometric, allow_device_credential, jTitle, jSubtitle, jDescription, jCancel
  );

  if ((*env)->ExceptionCheck(env)) {
    jthrowable ex = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);

    jclass thr = (*env)->FindClass(env, "java/lang/Throwable");
    jmethodID getMsg = (*env)->GetMethodID(env, thr, "getMessage", "()Ljava/lang/String;");
    jstring msgStr = (jstring) (*env)->CallObjectMethod(env, ex, getMsg);
    const char *msg = msgStr ? (*env)->GetStringUTFChars(env, msgStr, NULL) : "Unknown exception";
    if (out_error && error_size) safe_copy_string(msg, out_error, error_size);
    log_message("[read] exception: %s", msg);

    if (msgStr) {
      (*env)->ReleaseStringUTFChars(env, msgStr, msg);
      (*env)->DeleteLocalRef(env, msgStr);
    }
    if (thr) (*env)->DeleteLocalRef(env, thr);
    if (ex) (*env)->DeleteLocalRef(env, ex);
    goto release_and_done;
  }

  if (!jResult) {
    if (out_error && error_size) safe_copy_string("Result is null", out_error, error_size);
    log_message("[read] result is NULL");

    goto release_and_done;
  }

  const char *res = (*env)->GetStringUTFChars(env, jResult, NULL);
  if (!res) {
    if (out_error && error_size) safe_copy_string("Failed to read result", out_error, error_size);
    goto release_and_done;
  }

  if (out_mnemonic && mnemonic_size) {
    if (safe_copy_string(res, out_mnemonic, mnemonic_size) == 0) {
      log_message("[read] success, %zu bytes", *mnemonic_size);

      rc = 0;
    } else {
      if (out_error && error_size) safe_copy_string("mnemonic buffer too small", out_error, error_size);
    }
  }

  (*env)->ReleaseStringUTFChars(env, jResult, res);
  (*env)->DeleteLocalRef(env, jResult);

release_and_done:
  if (jCancel) (*env)->DeleteLocalRef(env, jCancel);
  if (jDescription) (*env)->DeleteLocalRef(env, jDescription);
  if (jSubtitle) (*env)->DeleteLocalRef(env, jSubtitle);
  if (jTitle) (*env)->DeleteLocalRef(env, jTitle);

done:
  (*javaVM)->DetachCurrentThread(javaVM);
  return rc;
}
#endif

int
get_mnemonic_from_keystore(char *out_mnemonic, size_t *mnemonic_size, char *out_error, size_t *error_size, bare_signer_biometric_opts_t* opts) {
#ifdef __ANDROID__
  jboolean require_bio = (opts && opts->require_biometric) ? JNI_TRUE : JNI_FALSE;
  jboolean allow_cred = (opts && opts->allow_device_credential) ? JNI_TRUE : JNI_FALSE;
  const char *title = opts ? opts->title : NULL;
  const char *subtitle = opts ? opts->subtitle : NULL;
  const char *description = opts ? opts->description : NULL;
  const char *cancel = opts ? opts->cancel : NULL;

  return get_mnemonic_from_android_keystore(
    out_mnemonic, mnemonic_size, require_bio, allow_cred, title, subtitle, description, cancel, out_error, error_size
  );
#elif defined(__APPLE__)
  const char *service = (opts && opts->service) ? opts->service : NULL;
  const char *account = (opts && opts->account) ? opts->account : NULL;
  const char *title = (opts && opts->title) ? opts->title : NULL;
  return get_mnemonic_from_apple_keychain(out_mnemonic, mnemonic_size, service, account, title, out_error, error_size);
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

int
store_mnemonic_in_keystore(const char *mnemonic, char *out_error, size_t *error_size, bare_signer_biometric_opts_t* opts) {
#ifdef __ANDROID__
  jboolean require_bio = (opts && opts->require_biometric) ? JNI_TRUE : JNI_FALSE;
  jboolean allow_cred = (opts && opts->allow_device_credential) ? JNI_TRUE : JNI_FALSE;
  const char *title = opts ? opts->title : NULL;
  const char *subtitle = opts ? opts->subtitle : NULL;
  const char *description = opts ? opts->description : NULL;
  const char *cancel = opts ? opts->cancel : NULL;

  return store_mnemonic_in_android_keystore(
    mnemonic, require_bio, allow_cred, title, subtitle, description, cancel, out_error, error_size
  );
#elif defined(__APPLE__)
  const char *service = (opts && opts->service) ? opts->service : NULL;
  const char *account = (opts && opts->account) ? opts->account : NULL;
  const char *access_control = (opts && opts->access_control) ? opts->access_control : NULL;
  return store_mnemonic_in_apple_keychain(mnemonic, service, account, access_control, out_error, error_size);
#else
  if (out_error != NULL && error_size != NULL) {
    const char *msg = "storing mnemonic in the keystore is not implemented on this platform";
    safe_copy_string(msg, out_error, error_size);
  } else if (error_size != NULL) {
    *error_size = 0;
  }
  return -1;
#endif
}

int
delete_mnemonic_from_keystore(char *out_error, size_t *error_size, bare_signer_biometric_opts_t* opts) {
#ifdef __ANDROID__
  jboolean require_bio = (opts && opts->require_biometric) ? JNI_TRUE : JNI_FALSE;
  jboolean allow_cred = (opts && opts->allow_device_credential) ? JNI_TRUE : JNI_FALSE;
  const char *title = opts ? opts->title : NULL;
  const char *subtitle = opts ? opts->subtitle : NULL;
  const char *description = opts ? opts->description : NULL;
  const char *cancel = opts ? opts->cancel : NULL;

  jboolean preserve_key = JNI_TRUE;

  return delete_mnemonic_from_android_keystore(
    require_bio, allow_cred, title, subtitle, description, cancel, preserve_key, out_error, error_size
  );
#elif defined(__APPLE__)
  const char *service = (opts && opts->service) ? opts->service : NULL;
  const char *account = (opts && opts->account) ? opts->account : NULL;
  return delete_mnemonic_from_apple_keychain(service, account, out_error, error_size);
#else
  if (out_error != NULL && error_size != NULL) {
    const char *msg = "deleting mnemonic from the keystore is not implemented on this platform";
    safe_copy_string(msg, out_error, error_size);
  } else if (error_size != NULL) {
    *error_size = 0;
  }
  return -1;
#endif
}

typedef struct {
  uv_work_t work;
  js_env_t *env;
  js_deferred_t *deferred;
  bare_signer_biometric_opts_t* opts;
  char* error_msg;
} bare_signer_delete_mnemonic_work_context_t;

static void
bare_signer_delete_mnemonic_async_do(uv_work_t *req) {
  bare_signer_delete_mnemonic_work_context_t *ctx = (bare_signer_delete_mnemonic_work_context_t *) req->data;

  char error_msg[bare_signer_MAX_ERROR_LEN] = {0};
  size_t error_len = bare_signer_MAX_ERROR_LEN;
  int err = delete_mnemonic_from_keystore(error_msg, &error_len, ctx->opts);
  if (err != 0) {
    ctx->error_msg = strdup(error_msg);
    return;
  }
}

static void
bare_signer_delete_mnemonic_async_done(uv_work_t *req, int status) {
  int e;
  bare_signer_delete_mnemonic_work_context_t *ctx = (bare_signer_delete_mnemonic_work_context_t *) req->data;

  js_handle_scope_t *scope;
  e = js_open_handle_scope(ctx->env, &scope);
  assert(e == 0);

  if (status != 0) {
    js_value_t* error = mk_error(ctx->env, "DELETE_MNEMONIC_ERROR", "uv work request failed");
    e = js_reject_deferred(ctx->env, ctx->deferred, error);
    assert(e == 0);
    goto cleanup;
  }

  if (ctx->error_msg != NULL) {
    js_value_t* error = mk_error(ctx->env, "DELETE_MNEMONIC_ERROR", ctx->error_msg);
    e = js_reject_deferred(ctx->env, ctx->deferred, error);
    assert(e == 0);
    goto cleanup;
  }

  js_value_t *result;
  e = js_get_undefined(ctx->env, &result);
  assert(e == 0);
  e = js_resolve_deferred(ctx->env, ctx->deferred, result);
  assert(e == 0);

cleanup:

  e = js_close_handle_scope(ctx->env, scope);
  assert(e == 0);

  if (ctx->error_msg != NULL) {
    free(ctx->error_msg);
  }
  if (ctx->opts != NULL) {
    bare_signer_biometric_opts_free(ctx->opts);
  }
  free(ctx);
}

static js_value_t *
bare_signer_delete_mnemonic(js_env_t *env, js_callback_info_t *info) {
  char error_msg[bare_signer_MAX_ERROR_LEN] = {0};
  char error_msg2[bare_signer_MAX_ERROR_LEN] = {0};
  bare_signer_error_t error = {
    .message = error_msg,
    .message_len = sizeof(error_msg)
  };
  bare_signer_biometric_opts_t* opts = NULL;

  int e;

  js_deferred_t *deferred;
  js_value_t *promise;
  e = js_create_promise(env, &deferred, &promise);
  assert(e == 0);

  enum { args_num = 1 };
  size_t argc = args_num;
  js_value_t *argv[args_num];
  e = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(e == 0);
  if (argc != args_num) {
    js_value_t *js_err = mk_error(env, "DELETE_MNEMONIC_ERROR", "invalid number of arguments, expected 1");
    js_reject_deferred(env, deferred, js_err);
    goto cleanup;
  }

  bool ok_opts;
  e = js_is_object(env, argv[0], &ok_opts);
  assert(e == 0);
  if (!ok_opts) {
    snprintf(error_msg2, sizeof(error_msg2), "argument 1 must be an object");
    js_reject_deferred(env, deferred, mk_error(env, "DELETE_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }
  opts = bare_signer_biometric_opts_parse(env, argv[0], &error);
  if (opts == NULL) {
    snprintf(error_msg2, sizeof(error_msg2), "opts: %s", error.message);
    js_reject_deferred(env, deferred, mk_error(env, "DELETE_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }

  bare_signer_delete_mnemonic_work_context_t *ctx = calloc(1, sizeof(bare_signer_delete_mnemonic_work_context_t));
  assert(ctx != NULL);
  ctx->work.data = ctx;
  ctx->env = env;
  ctx->deferred = deferred;
  ctx->opts = opts;
  opts = NULL; // would be freed in ctx cleanup

  uv_loop_t *loop;
  e = js_get_env_loop(env, &loop);
  assert(e == 0);

  e = uv_queue_work(loop, &ctx->work, bare_signer_delete_mnemonic_async_do, bare_signer_delete_mnemonic_async_done);
  assert(e == 0);

cleanup:
  if (opts != NULL) {
    bare_signer_biometric_opts_free(opts);
  }
  return promise;
}

typedef struct {
  uv_work_t work;
  js_env_t *env;
  js_deferred_t *deferred;
  bare_signer_biometric_opts_t* opts;
  char mnemonic[bare_signer_MNEMONIC_LEN];
  char* error_msg;
} bare_signer_read_mnemonic_work_context_t;

static void
bare_signer_read_mnemonic_async_do(uv_work_t *req) {
  bare_signer_read_mnemonic_work_context_t *ctx = (bare_signer_read_mnemonic_work_context_t *) req->data;

  size_t mnemonic_len = bare_signer_MNEMONIC_LEN;
  char error_msg[bare_signer_MAX_ERROR_LEN] = {0};
  size_t error_len = bare_signer_MAX_ERROR_LEN;
  int err = get_mnemonic_from_keystore(ctx->mnemonic, &mnemonic_len, error_msg, &error_len, ctx->opts);
  if (err != 0) {
    ctx->error_msg = strdup(error_msg);
    return;
  }
}

static void
bare_signer_read_mnemonic_async_done(uv_work_t *req, int status) {
  int e;
  bare_signer_read_mnemonic_work_context_t *ctx = (bare_signer_read_mnemonic_work_context_t *) req->data;

  js_handle_scope_t *scope;
  e = js_open_handle_scope(ctx->env, &scope);
  assert(e == 0);

  if (status != 0) {
    js_value_t* error = mk_error(ctx->env, "READ_MNEMONIC_ERROR", "uv work request failed");
    e = js_reject_deferred(ctx->env, ctx->deferred, error);
    assert(e == 0);
    goto cleanup;
  }

  if (ctx->error_msg != NULL) {
    js_value_t* error = mk_error(ctx->env, "READ_MNEMONIC_ERROR", ctx->error_msg);
    e = js_reject_deferred(ctx->env, ctx->deferred, error);
    assert(e == 0);
    goto cleanup;
  }

  size_t mnemonic_len = strlen(ctx->mnemonic);
  void *buffer_data;
  js_value_t *result;
  e = js_create_arraybuffer(ctx->env, mnemonic_len, &buffer_data, &result);
  assert(e == 0);
  memcpy(buffer_data, ctx->mnemonic, mnemonic_len);
  e = js_resolve_deferred(ctx->env, ctx->deferred, result);
  assert(e == 0);

cleanup:

  e = js_close_handle_scope(ctx->env, scope);
  assert(e == 0);

  memset(ctx->mnemonic, 0, sizeof(ctx->mnemonic));

  if (ctx->error_msg != NULL) {
    free(ctx->error_msg);
  }
  if (ctx->opts != NULL) {
    bare_signer_biometric_opts_free(ctx->opts);
  }
  free(ctx);
}

static js_value_t *
bare_signer_read_mnemonic(js_env_t *env, js_callback_info_t *info) {
  char error_msg[bare_signer_MAX_ERROR_LEN] = {0};
  char error_msg2[bare_signer_MAX_ERROR_LEN] = {0};
  bare_signer_error_t error = {
    .message = error_msg,
    .message_len = sizeof(error_msg)
  };
  bare_signer_biometric_opts_t* opts = NULL;

  int e;

  js_deferred_t *deferred;
  js_value_t *promise;
  e = js_create_promise(env, &deferred, &promise);
  assert(e == 0);

  enum { args_num = 1 };
  size_t argc = args_num;
  js_value_t *argv[args_num];
  e = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(e == 0);
  if (argc != args_num) {
    js_value_t *js_err = mk_error(env, "READ_MNEMONIC_ERROR", "invalid number of arguments, expected 1");
    js_reject_deferred(env, deferred, js_err);
    goto cleanup;
  }

  bool ok_opts;
  e = js_is_object(env, argv[0], &ok_opts);
  assert(e == 0);
  if (!ok_opts) {
    snprintf(error_msg2, sizeof(error_msg2), "argument 1 must be an object");
    js_reject_deferred(env, deferred, mk_error(env, "READ_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }
  opts = bare_signer_biometric_opts_parse(env, argv[0], &error);
  if (opts == NULL) {
    snprintf(error_msg2, sizeof(error_msg2), "opts: %s", error.message);
    js_reject_deferred(env, deferred, mk_error(env, "READ_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }

  bare_signer_read_mnemonic_work_context_t *ctx = calloc(1, sizeof(bare_signer_read_mnemonic_work_context_t));
  assert(ctx != NULL);
  ctx->work.data = ctx;
  ctx->env = env;
  ctx->deferred = deferred;
  ctx->opts = opts;
  opts = NULL; // would be freed in ctx cleanup

  uv_loop_t *loop;
  e = js_get_env_loop(env, &loop);
  assert(e == 0);

  e = uv_queue_work(loop, &ctx->work, bare_signer_read_mnemonic_async_do, bare_signer_read_mnemonic_async_done);
  assert(e == 0);

cleanup:
  if (opts != NULL) {
    bare_signer_biometric_opts_free(opts);
  }
  return promise;
}

typedef struct {
  uv_work_t work;
  js_env_t *env;
  js_deferred_t *deferred;
  bare_signer_biometric_opts_t* opts;
  char mnemonic[bare_signer_MNEMONIC_LEN];
  char* error_msg;
} bare_signer_store_mnemonic_work_context_t;

static void
bare_signer_store_mnemonic_async_do(uv_work_t *req) {
  bare_signer_store_mnemonic_work_context_t *ctx = (bare_signer_store_mnemonic_work_context_t *) req->data;

  char error_msg[bare_signer_MAX_ERROR_LEN] = {0};
  size_t error_len = bare_signer_MAX_ERROR_LEN;
  int err = store_mnemonic_in_keystore(ctx->mnemonic, error_msg, &error_len, ctx->opts);
  if (err != 0) {
    ctx->error_msg = strdup(error_msg);
    return;
  }
}

static void
bare_signer_store_mnemonic_async_done(uv_work_t *req, int status) {
  int e;
  bare_signer_store_mnemonic_work_context_t *ctx = (bare_signer_store_mnemonic_work_context_t *) req->data;

  js_handle_scope_t *scope;
  e = js_open_handle_scope(ctx->env, &scope);
  assert(e == 0);

  if (status != 0) {
    js_value_t* error = mk_error(ctx->env, "STORE_MNEMONIC_ERROR", "uv work request failed");
    e = js_reject_deferred(ctx->env, ctx->deferred, error);
    assert(e == 0);
    goto cleanup;
  }

  if (ctx->error_msg != NULL) {
    js_value_t* error = mk_error(ctx->env, "STORE_MNEMONIC_ERROR", ctx->error_msg);
    e = js_reject_deferred(ctx->env, ctx->deferred, error);
    assert(e == 0);
    goto cleanup;
  }

  js_value_t *result;
  e = js_get_undefined(ctx->env, &result);
  assert(e == 0);
  e = js_resolve_deferred(ctx->env, ctx->deferred, result);
  assert(e == 0);

cleanup:

  e = js_close_handle_scope(ctx->env, scope);
  assert(e == 0);

  memset(ctx->mnemonic, 0, sizeof(ctx->mnemonic));

  if (ctx->error_msg != NULL) {
    free(ctx->error_msg);
  }
  if (ctx->opts != NULL) {
    bare_signer_biometric_opts_free(ctx->opts);
  }
  free(ctx);
}

static js_value_t *
bare_signer_store_mnemonic(js_env_t *env, js_callback_info_t *info) {
  char error_msg[bare_signer_MAX_ERROR_LEN] = {0};
  char error_msg2[bare_signer_MAX_ERROR_LEN] = {0};
  bare_signer_error_t error = {
    .message = error_msg,
    .message_len = sizeof(error_msg)
  };
  bare_signer_biometric_opts_t* opts = NULL;

  int e;

  js_deferred_t *deferred;
  js_value_t *promise;
  e = js_create_promise(env, &deferred, &promise);
  assert(e == 0);

  enum { args_num = 4 };
  size_t argc = args_num;
  js_value_t *argv[args_num];
  e = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(e == 0);
  if (argc != args_num) {
    js_value_t *js_err = mk_error(env, "STORE_MNEMONIC_ERROR", "invalid number of arguments, expected 4");
    js_reject_deferred(env, deferred, js_err);
    goto cleanup;
  }

  bool ok;
  e = js_is_arraybuffer(env, argv[0], &ok);
  assert(e == 0);
  if (!ok) {
    snprintf(error_msg2, sizeof(error_msg2), "argument 1 (mnemonic) must be an ArrayBuffer");
    js_reject_deferred(env, deferred, mk_error(env, "STORE_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }

  void *mnemonic_buffer;
  size_t buffer_size;
  e = js_get_arraybuffer_info(env, argv[0], &mnemonic_buffer, &buffer_size);
  assert(e == 0);

  e = js_is_int32(env, argv[1], &ok);
  assert(e == 0);
  if (!ok) {
    snprintf(error_msg2, sizeof(error_msg2), "argument 2 (offset) must be an int");
    js_reject_deferred(env, deferred, mk_error(env, "STORE_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }
  int64_t offset;
  e = js_get_value_int64(env, argv[1], &offset);
  assert(e == 0);

  e = js_is_int32(env, argv[2], &ok);
  assert(e == 0);
  if (!ok) {
    snprintf(error_msg2, sizeof(error_msg2), "argument 3 (length) must be an int");
    js_reject_deferred(env, deferred, mk_error(env, "STORE_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }
  int64_t mnemonic_len;
  e = js_get_value_int64(env, argv[2], &mnemonic_len);
  assert(e == 0);

  if (offset < 0 || mnemonic_len < 0) {
    snprintf(error_msg2, sizeof(error_msg2), "offset and length must be non-negative");
    js_reject_deferred(env, deferred, mk_error(env, "STORE_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }

  if ((size_t)offset + (size_t)mnemonic_len > buffer_size) {
    snprintf(error_msg2, sizeof(error_msg2), "offset + length exceeds buffer size");
    js_reject_deferred(env, deferred, mk_error(env, "STORE_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }

  if ((size_t)mnemonic_len >= bare_signer_MNEMONIC_LEN) {
    snprintf(error_msg2, sizeof(error_msg2), "mnemonic too long (max %d bytes)", bare_signer_MNEMONIC_LEN - 1);
    js_reject_deferred(env, deferred, mk_error(env, "STORE_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }

  e = js_is_object(env, argv[3], &ok);
  assert(e == 0);
  if (!ok) {
    snprintf(error_msg2, sizeof(error_msg2), "argument 4 must be an object");
    js_reject_deferred(env, deferred, mk_error(env, "STORE_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }
  opts = bare_signer_biometric_opts_parse(env, argv[3], &error);
  if (opts == NULL) {
    snprintf(error_msg2, sizeof(error_msg2), "opts: %s", error.message);
    js_reject_deferred(env, deferred, mk_error(env, "STORE_MNEMONIC_ERROR", error_msg2));
    goto cleanup;
  }

  bare_signer_store_mnemonic_work_context_t *ctx = calloc(1, sizeof(bare_signer_store_mnemonic_work_context_t));
  assert(ctx != NULL);
  ctx->work.data = ctx;
  ctx->env = env;
  ctx->deferred = deferred;
  memcpy(ctx->mnemonic, (unsigned char *)mnemonic_buffer + offset, mnemonic_len);
  ctx->mnemonic[mnemonic_len] = '\0';
  ctx->opts = opts;
  opts = NULL;

  uv_loop_t *loop;
  e = js_get_env_loop(env, &loop);
  assert(e == 0);

  e = uv_queue_work(loop, &ctx->work, bare_signer_store_mnemonic_async_do, bare_signer_store_mnemonic_async_done);
  assert(e == 0);

cleanup:
  if (opts != NULL) {
    bare_signer_biometric_opts_free(opts);
  }
  return promise;
}

static js_value_t *
bare_signer_exports(js_env_t *env, js_value_t *exports) {
  int err;

#define V(name, fn) \
  { \
    js_value_t *val; \
    err = js_create_function(env, name, -1, fn, NULL, &val); \
    assert(err == 0); \
    err = js_set_named_property(env, exports, name, val); \
    assert(err == 0); \
  }

  V("storeMnemonic", bare_signer_store_mnemonic)
  V("deleteMnemonic", bare_signer_delete_mnemonic)
  V("readMnemonic", bare_signer_read_mnemonic)
#undef V

  return exports;
}

BARE_MODULE(bare_signer, bare_signer_exports)
