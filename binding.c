#include <assert.h>
#include <bare.h>
#include <js.h>
#include <utf.h>
#include <string.h>
#include <stdio.h>
#include "signer/signer.h"
#include "binding.h"

#ifdef __ANDROID__
#include <android/log.h>
#endif

typedef struct {
  char *service; // Darwin only
  char *account; // Darwin only
  char *access_control; // valid values: UserPresence(default, Darwin), BiometryAny (Darwin), BiometryCurrentSet (Darwin)

  bool require_biometric;       // Android
  bool allow_device_credential; // Android
  char *title;                  // Android
  char *subtitle;               // Android
  char *description;            // Android
  char *cancel;                 // Android
} bare_signer_biometric_opts_t;

int
get_mnemonic_from_keystore(char *out_mnemonic, size_t *mnemonic_size, char *out_error, size_t *error_size, bare_signer_biometric_opts_t* opts);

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

#ifdef __ANDROID__
#include <jni.h>
#include <dlfcn.h>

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

enum { bare_signer_SIGNATURE_LEN = 65 };
enum { bare_signer_PUBLIC_KEY_LEN = 33 };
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
  uv_work_t work;
  js_env_t *env;
  js_deferred_t *deferred;
  char* mnemonic; // could be NULL if getting from keystore
  char* password;
  char* path;
  signer_curve_e curve;
  void* data;
  size_t data_len;
  char* error_msg;
  unsigned char signature[bare_signer_SIGNATURE_LEN];
  size_t signature_len;
  bare_signer_biometric_opts_t* opts;
} bare_signer_sign_work_context_t;

#define HELPER_CLS "com.idyllicvision.bare.signer.SecureDataHelper"

static void
bare_signer_sign_async_do(uv_work_t *req) {
  bare_signer_sign_work_context_t *ctx = (bare_signer_sign_work_context_t *) req->data;

  if (ctx->password == NULL) {
    ctx->error_msg = strdup("password is NULL");
    return;
  }

  if (ctx->path == NULL) {
    ctx->error_msg = strdup("path is NULL");
    return;
  }

  if (ctx->data == NULL) {
    ctx->error_msg = strdup("data is NULL");
    return;
  }

  if (ctx->data_len == 0) {
    ctx->error_msg = strdup("data_len is 0");
    return;
  }

  char mnemonic[bare_signer_MNEMONIC_LEN] = {0};
  int err;
  if (ctx->mnemonic == NULL) {
    size_t mnemonic_len = bare_signer_MNEMONIC_LEN;
    char error_msg[bare_signer_MAX_ERROR_LEN] = {0};
    size_t error_len = bare_signer_MAX_ERROR_LEN;
    err = get_mnemonic_from_keystore(mnemonic, &mnemonic_len, error_msg, &error_len, ctx->opts);
    if (err != 0) {
      ctx->error_msg = strdup(error_msg);
      return;
    }
  } else {
    size_t ln = strlen(ctx->mnemonic);
    if (ln >= bare_signer_MNEMONIC_LEN) {
      ctx->error_msg = strdup("mnemonic is too long");
      return;
    }
    strcpy(mnemonic, ctx->mnemonic);
    memset(ctx->mnemonic, 0, ln);
  }

  char error_message[bare_signer_MAX_ERROR_LEN] = {0};
  ctx->signature_len = sizeof(ctx->signature);
  signer_error_code_e signer_result = signer_sign_with_mnemonic(
    mnemonic,
    ctx->password,
    ctx->path,
    ctx->curve,
    (const uint8_t*)ctx->data,
    ctx->data_len,
    ctx->signature,
    &ctx->signature_len,
    error_message,
    sizeof(error_message)
  );

  memset(mnemonic, 0, sizeof(mnemonic));

  if (signer_result != SIGNER_ERROR_CODE_SUCCESS) {
    if (strlen(error_message) > 0) {
      ctx->error_msg = strdup(error_message);
    } else {
      ctx->error_msg = strdup("unknown signing error");
    }
    return;
  }
}

static void
bare_signer_sign_async_done(uv_work_t *req, int status) {
  int e;
  bare_signer_sign_work_context_t *ctx = (bare_signer_sign_work_context_t *) req->data;

  js_handle_scope_t *scope;
  e = js_open_handle_scope(ctx->env, &scope);
  assert(e == 0);

  if (status != 0) {
    js_value_t* error = mk_error(ctx->env, "SIGN_ERROR", "uv work request failed");
    e = js_reject_deferred(ctx->env, ctx->deferred, error);
    assert(e == 0);
    goto cleanup;
  }

  if (ctx->error_msg != NULL) {
    js_value_t* error = mk_error(ctx->env, "SIGN_ERROR", ctx->error_msg);
    e = js_reject_deferred(ctx->env, ctx->deferred, error);
    assert(e == 0);
    goto cleanup;
  }

  void *sig_data;

  js_value_t *result;
  e = js_create_arraybuffer(ctx->env, ctx->signature_len, &sig_data, &result);
  assert(e == 0);
  memcpy(sig_data, ctx->signature, ctx->signature_len);
  e = js_resolve_deferred(ctx->env, ctx->deferred, result);
  assert(e == 0);

cleanup:

  e = js_close_handle_scope(ctx->env, scope);
  assert(e == 0);

  if (ctx->mnemonic != NULL) {
    free(ctx->mnemonic);
  }
  if (ctx->password != NULL) {
    free(ctx->password);
  }
  if (ctx->path != NULL) {
    free(ctx->path);
  }
  if (ctx->data != NULL) {
    free(ctx->data);
  }
  if (ctx->error_msg != NULL) {
    free(ctx->error_msg);
  }
  if (ctx->opts != NULL) {
    bare_signer_biometric_opts_free(ctx->opts);
  }
  free(ctx);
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

static js_value_t *
bare_signer_sign(js_env_t *env, js_callback_info_t *info) {
  int err;
  js_value_t *error;

  char *mnemonic = NULL;

  char *password = NULL;
  char *path = NULL;
  char *curve_str = NULL;
  signer_curve_e curve;
  bare_signer_biometric_opts_t* opts = NULL;

  js_deferred_t *deferred;
  js_value_t *promise;
  err = js_create_promise(env, &deferred, &promise);
  assert(err == 0);

  enum { args_num = 9 };
  size_t argc = args_num;
  js_value_t *argv[args_num];
  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);
  assert(argc == args_num);

  if (argc != args_num) {
    error = mk_error(env, "SIGN_ERROR", "invalid number of arguments, expected 9");
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }

  bool ok;
  err = js_is_boolean(env, argv[7], &ok);
  assert(err == 0);
  if (!ok) {
    error = mk_error(env, "SIGN_ERROR", "argument 8 must be a boolean");
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }

  bool _get_mnemonic_from_keystore;
  err = js_get_value_bool(env, argv[7], &_get_mnemonic_from_keystore);
  assert(err == 0);

  err = js_is_object(env, argv[8], &ok);
  assert(err == 0);
  if (!ok) {
    error = mk_error(env, "SIGN_ERROR", "argument 9 must be an object");
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }
  bare_signer_error_t opts_error;
  char opts_error_buf[bare_signer_MAX_ERROR_LEN] = {0};
  opts_error.message = opts_error_buf;
  opts_error.message_len = sizeof(opts_error_buf);
  opts = bare_signer_biometric_opts_parse(env, argv[8], &opts_error);
  if (opts == NULL) {
    char error_msg[bare_signer_MAX_ERROR_LEN];
    snprintf(error_msg, sizeof(error_msg), "opts: %s", opts_error.message);
    error = mk_error(env, "SIGN_ERROR", error_msg);
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }

  size_t actual_ln;

  if (!_get_mnemonic_from_keystore) {
    err = js_is_string(env, argv[0], &ok);
    assert(err == 0);
    if (!ok) {
      error = mk_error(env, "SIGN_ERROR", "argument 1 must be a string");
      js_reject_deferred(env, deferred, error);
      goto cleanup;
    }

    mnemonic = malloc(bare_signer_MNEMONIC_LEN);
    assert(mnemonic != NULL);
    err = js_get_value_string_utf8(env, argv[0], (utf8_t *) mnemonic, bare_signer_MNEMONIC_LEN-1, &actual_ln);
    assert(err == 0);
    mnemonic[actual_ln] = '\0';
  }

  err = js_is_string(env, argv[1], &ok);
  assert(err == 0);
  if (!ok) {
    error = mk_error(env, "SIGN_ERROR", "argument 2 must be a string");
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }
  err = js_get_value_string_utf8(env, argv[1], NULL, 0, &actual_ln);
  assert(err == 0);
  password = malloc(actual_ln+1);
  assert(password != NULL);
  err = js_get_value_string_utf8(env, argv[1], (utf8_t *) password, actual_ln+1, NULL);
  assert(err == 0);
  password[actual_ln] = '\0';

  err = js_is_string(env, argv[2], &ok);
  assert(err == 0);
  if (!ok) {
    error = mk_error(env, "SIGN_ERROR", "argument 3 must be a string");
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }
  err = js_get_value_string_utf8(env, argv[2], NULL, 0, &actual_ln);
  assert(err == 0);
  path = malloc(actual_ln+1);
  assert(path != NULL);
  err = js_get_value_string_utf8(env, argv[2], (utf8_t *) path, actual_ln+1, NULL);
  assert(err == 0);
  path[actual_ln] = '\0';

  err = js_is_string(env, argv[3], &ok);
  assert(err == 0);
  if (!ok) {
    error = mk_error(env, "SIGN_ERROR", "argument 4 must be a string");
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }
  err = js_get_value_string_utf8(env, argv[3], NULL, 0, &actual_ln);
  assert(err == 0);
  curve_str = malloc(actual_ln+1);
  assert(curve_str != NULL);
  err = js_get_value_string_utf8(env, argv[3], (utf8_t *) curve_str, actual_ln+1, NULL);
  assert(err == 0);
  curve_str[actual_ln] = '\0';
  if (strcmp((const char*)curve_str, "secp256k1") == 0) {
    curve = SIGNER_CURVE_SECP256K1;
  } else if (strcmp((const char*)curve_str, "ed25519") == 0) {
    curve = SIGNER_CURVE_ED25519;
  } else {
    char error_msg[256];
    snprintf(error_msg, sizeof(error_msg), "unknown curve: %s\n", curve_str);
    error = mk_error(env, "SIGN_ERROR", error_msg);
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }

  err = js_is_arraybuffer(env, argv[4], &ok);
  assert(err == 0);
  if (!ok) {
    error = mk_error(env, "SIGN_ERROR", "argument 5 (data) must be an ArrayBuffer");
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }
  void *data;
  size_t buffer_size;
  err = js_get_arraybuffer_info(env, argv[4], &data, &buffer_size);
  assert(err == 0);

  err = js_is_int32(env, argv[5], &ok);
  assert(err == 0);
  if (!ok) {
    error = mk_error(env, "SIGN_ERROR", "argument 6 (offset) must be an int");
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }
  int64_t offset;
  err = js_get_value_int64(env, argv[5], &offset);
  assert(err == 0);

  err = js_is_int32(env, argv[6], &ok);
  assert(err == 0);
  if (!ok) {
    error = mk_error(env, "SIGN_ERROR", "argument 7 (data_len) must be an int");
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }
  int64_t data_len;
  err = js_get_value_int64(env, argv[6], &data_len);
  assert(err == 0);

  if (offset < 0 || data_len < 0) {
    error = mk_error(env, "SIGN_ERROR", "offset and data_len must be non-negative");
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }

  if ((size_t)offset + (size_t)data_len > buffer_size) {
    char error_msg[256];
    snprintf(error_msg, sizeof(error_msg),
      "offset (%lld) + data_len (%lld) exceeds buffer size (%zu)",
      (long long)offset, (long long)data_len, buffer_size);
    error = mk_error(env, "SIGN_ERROR", error_msg);
    js_reject_deferred(env, deferred, error);
    goto cleanup;
  }

  log_message("sign with mnemonic: %s, %s, %s, %s, %d, %d",
     (mnemonic != NULL) ? mnemonic : "<from keystore>",
     (password != NULL) ? password : "<null password>",
     (path != NULL) ? path : "<null path>",
     curve_str,
     (int) offset,
     (int) data_len);

  bare_signer_sign_work_context_t *ctx = calloc(1, sizeof(bare_signer_sign_work_context_t));
  assert(ctx != NULL);
  ctx->work.data = ctx;
  ctx->env = env;
  ctx->deferred = deferred;
  ctx->mnemonic = mnemonic;
  mnemonic = NULL; // would be freed in ctx cleanup
  ctx->password = password;
  password = NULL; // would be freed in ctx cleanup
  ctx->path = path;
  path = NULL; // would be freed in ctx cleanup
  ctx->curve = curve;
  ctx->data = malloc(data_len);
  assert(ctx->data != NULL);
  memcpy(ctx->data, (unsigned char *)data + offset, data_len);
  ctx->data_len = data_len;
  ctx->opts = opts;
  opts = NULL; // would be freed in ctx cleanup

  uv_loop_t *loop;
  err = js_get_env_loop(env, &loop);
  assert(err == 0);

  err = uv_queue_work(loop, &ctx->work, bare_signer_sign_async_do, bare_signer_sign_async_done);
  assert(err == 0);

cleanup:

  if (mnemonic != NULL) {
    free(mnemonic);
  }
  if (password != NULL) {
    free(password);
  }
  if (path != NULL) {
    free(path);
  }
  if (curve_str != NULL) {
    free(curve_str);
  }
  if (opts != NULL) {
    bare_signer_biometric_opts_free(opts);
  }

  return promise;
}

typedef struct {
  uv_work_t work;
  js_env_t *env;
  js_deferred_t *deferred;
  char* password;
  char* path;
  signer_curve_e curve;
  char* error_msg;
  unsigned char public_key[bare_signer_PUBLIC_KEY_LEN];
  size_t public_key_len;
  bare_signer_biometric_opts_t* opts;
} bare_signer_get_public_key_work_context_t;

static void
bare_signer_get_public_key_async_do(uv_work_t *req) {
  bare_signer_get_public_key_work_context_t *ctx = (bare_signer_get_public_key_work_context_t *) req->data;

  if (ctx->password == NULL) {
    ctx->error_msg = strdup("password is NULL");
    return;
  }

  if (ctx->path == NULL) {
    ctx->error_msg = strdup("path is NULL");
    return;
  }

  int e;
  size_t mnemonic_len = bare_signer_MNEMONIC_LEN;
  char mnemonic[bare_signer_MNEMONIC_LEN] = {0};
  char error_msg[bare_signer_MAX_ERROR_LEN] = {0};
  size_t error_len = bare_signer_MAX_ERROR_LEN;

  e = get_mnemonic_from_keystore(mnemonic, &mnemonic_len, error_msg, &error_len, ctx->opts);
  if (e != 0) {
    ctx->error_msg = strdup(error_msg);
    return;
  }

  char error_message[bare_signer_MAX_ERROR_LEN] = {0};
  ctx->public_key_len = sizeof(ctx->public_key);
  signer_error_code_e signer_result = signer_get_public_key(
      mnemonic,
      ctx->password,
      ctx->path,
      ctx->curve,
      ctx->public_key,
      &ctx->public_key_len,
      error_message,
      sizeof(error_message)
  );

  memset(mnemonic, 0, sizeof(mnemonic));

  if (signer_result != SIGNER_ERROR_CODE_SUCCESS) {
    if (strlen(error_message) > 0) {
      ctx->error_msg = strdup(error_message);
    } else {
      ctx->error_msg = strdup("unknown get_public_key error");
    }
    return;
  }
}

static void
bare_signer_get_public_key_async_done(uv_work_t *req, int status) {
  int e;
  bare_signer_get_public_key_work_context_t *ctx = (bare_signer_get_public_key_work_context_t *) req->data;

  js_handle_scope_t *scope;
  e = js_open_handle_scope(ctx->env, &scope);
  assert(e == 0);

  if (status != 0) {
    js_value_t* error = mk_error(ctx->env, "GET_PUBLIC_KEY_ERROR", "uv work request failed");
    e = js_reject_deferred(ctx->env, ctx->deferred, error);
    assert(e == 0);
    goto cleanup;
  }

  if (ctx->error_msg != NULL) {
    js_value_t* error = mk_error(ctx->env, "GET_PUBLIC_KEY_ERROR", ctx->error_msg);
    e = js_reject_deferred(ctx->env, ctx->deferred, error);
    assert(e == 0);
    goto cleanup;
  }

  void *sig_data;

  js_value_t *result;
  e = js_create_arraybuffer(ctx->env, ctx->public_key_len, &sig_data, &result);
  assert(e == 0);
  memcpy(sig_data, ctx->public_key, ctx->public_key_len);
  e = js_resolve_deferred(ctx->env, ctx->deferred, result);
  assert(e == 0);

cleanup:

  e = js_close_handle_scope(ctx->env, scope);
  assert(e == 0);

  if (ctx->password != NULL) {
    free(ctx->password);
  }
  if (ctx->path != NULL) {
    free(ctx->path);
  }
  if (ctx->error_msg != NULL) {
    free(ctx->error_msg);
  }
  if (ctx->opts != NULL) {
    bare_signer_biometric_opts_free(ctx->opts);
  }
  free(ctx);
}

static js_value_t *
bare_signer_get_public_key(js_env_t *env, js_callback_info_t *info) {
  char error_msg[bare_signer_MAX_ERROR_LEN] = {0};
  char error_msg2[bare_signer_MAX_ERROR_LEN] = {0};
  bare_signer_error_t error = {
    .message = error_msg,
    .message_len = sizeof(error_msg)
  };
  char *mnemonic = NULL;
  char *password = NULL;
  char *path = NULL;
  signer_curve_e curve;
  char *curve_str = NULL;
  bare_signer_biometric_opts_t* opts = NULL;

  int e;

  js_deferred_t *deferred;
  js_value_t *promise;
  e = js_create_promise(env, &deferred, &promise);
  assert(e == 0);

  int err;

  enum { args_num = 6 };
  size_t argc = args_num;
  js_value_t *argv[args_num];
  e = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(e == 0);
  if (argc != 6) {
    js_value_t *js_err = mk_error(env, "GET_PUBLIC_KEY_ERROR", "invalid number of arguments, expected 6");
    js_reject_deferred(env, deferred, js_err);
    goto cleanup;
  }

  if (bare_signer_js_unpack_str(env, argv[1], &password, &error) != 0) {
    snprintf(error_msg2, sizeof(error_msg2), "password: %s", error.message);
    js_reject_deferred(env, deferred, mk_error(env, "GET_PUBLIC_KEY_ERROR", error_msg2));
    goto cleanup;
  }

  if (bare_signer_js_unpack_str(env, argv[2], &path, &error) != 0) {
    snprintf(error_msg2, sizeof(error_msg2), "path: %s", error.message);
    js_reject_deferred(env, deferred, mk_error(env, "GET_PUBLIC_KEY_ERROR", error_msg2));
    goto cleanup;
  }

  if (bare_signer_js_unpack_str(env, argv[3], &curve_str, &error) != 0) {
    snprintf(error_msg2, sizeof(error_msg2), "curve: %s", error.message);
    js_reject_deferred(env, deferred, mk_error(env, "GET_PUBLIC_KEY_ERROR", error_msg2));
    goto cleanup;
  }
  if (strcmp((const char*)curve_str, "secp256k1") == 0) {
    curve = SIGNER_CURVE_SECP256K1;
  } else if (strcmp((const char*)curve_str, "ed25519") == 0) {
    curve = SIGNER_CURVE_ED25519;
  } else {
    snprintf(error_msg2, sizeof(error_msg2), "unknown curve: %s\n", curve_str);
    js_reject_deferred(env, deferred, mk_error(env, "GET_PUBLIC_KEY_ERROR", error_msg2));
    goto cleanup;
  }

  bool mnemonic_from_keystore;
  if (bare_signer_js_unpack_bool(env, argv[4], &mnemonic_from_keystore, &error) != 0) {
    snprintf(error_msg2, sizeof(error_msg2), "mnemonic_from_keystore: %s", error.message);
    js_reject_deferred(env, deferred, mk_error(env, "GET_PUBLIC_KEY_ERROR", error_msg2));
    goto cleanup;
  }

  bool ok_opts;
  e = js_is_object(env, argv[5], &ok_opts);
  assert(e == 0);
  if (!ok_opts) {
    snprintf(error_msg2, sizeof(error_msg2), "argument 6 must be an object");
    js_reject_deferred(env, deferred, mk_error(env, "GET_PUBLIC_KEY_ERROR", error_msg2));
    goto cleanup;
  }
  opts = bare_signer_biometric_opts_parse(env, argv[5], &error);
  if (opts == NULL) {
    snprintf(error_msg2, sizeof(error_msg2), "opts: %s", error.message);
    js_reject_deferred(env, deferred, mk_error(env, "GET_PUBLIC_KEY_ERROR", error_msg2));
    goto cleanup;
  }

  if (!mnemonic_from_keystore) {
    if (bare_signer_js_unpack_str(env, argv[0], &mnemonic, &error) != 0) {
      snprintf(error_msg2, sizeof(error_msg2), "mnemonic: %s", error.message);
      js_reject_deferred(env, deferred, mk_error(env, "GET_PUBLIC_KEY_ERROR", error_msg2));
      goto cleanup;
    }

    uint8_t public_key[33];
    size_t pubkey_len = sizeof(public_key);
    char error_message[bare_signer_MAX_ERROR_LEN] = {0};
    signer_error_code_e signer_result = signer_get_public_key(
      (const char*) mnemonic,
      (const char*) password,
      (const char*) path,
      curve,
      public_key,
      &pubkey_len,
      error_message,
      sizeof(error_message)
    );

    if (signer_result != SIGNER_ERROR_CODE_SUCCESS) {
      snprintf(error_msg2, sizeof(error_msg2), "get_public_key: %s", error_message);
      js_reject_deferred(env, deferred, mk_error(env, "GET_PUBLIC_KEY_ERROR", error_msg2));
      goto cleanup;
    }

    void *pubkey_data;
    js_value_t *result;
    e = js_create_arraybuffer(env, pubkey_len, &pubkey_data, &result);
    assert(e == 0);

    memcpy(pubkey_data, public_key, pubkey_len);

    e = js_resolve_deferred(env, deferred, result);
  } else {
    bare_signer_get_public_key_work_context_t *ctx = calloc(1, sizeof(bare_signer_get_public_key_work_context_t));
    assert(ctx != NULL);
    ctx->work.data = ctx;
    ctx->env = env;
    ctx->deferred = deferred;
    ctx->password = password;
    password = NULL; // would be freed in ctx cleanup
    ctx->path = path;
    path = NULL; // would be freed in ctx cleanup
    ctx->curve = curve;
    ctx->opts = opts;
    opts = NULL; // would be freed in ctx cleanup

    uv_loop_t *loop;
    e = js_get_env_loop(env, &loop);
    assert(e == 0);

    e = uv_queue_work(loop, &ctx->work, bare_signer_get_public_key_async_do, bare_signer_get_public_key_async_done);
    assert(e == 0);
  }

cleanup:
  if (mnemonic != NULL) {
    free(mnemonic);
  }
  if (password != NULL) {
    free(password);
  }
  if (path != NULL) {
    free(path);
  }
  if (curve_str != NULL) {
    free(curve_str);
  }
  if (opts != NULL) {
    bare_signer_biometric_opts_free(opts);
  }
  return promise;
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
    __android_log_print(ANDROID_LOG_ERROR, "bare", "Failed to find SecureDataHelper class");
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
          __android_log_print(ANDROID_LOG_ERROR, "bare", "Exception: %s", msg ? msg : "(null)");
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

  __android_log_print(ANDROID_LOG_INFO, "bare", "saveEncryptedTextNative completed successfully");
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
    __android_log_print(ANDROID_LOG_ERROR, "bare", "[delete] helperClass NULL");
    goto done;
  }

  jmethodID mid = (*env)->GetStaticMethodID(
    env, helperClass, "deleteEncryptedTextNative", "(JZZLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z)V"
  );
  if (!mid) {
    if (out_error && error_size) safe_copy_string("deleteEncryptedTextNative not found", out_error, error_size);
    (*env)->ExceptionClear(env);
    __android_log_print(ANDROID_LOG_ERROR, "bare", "[delete] methodID NULL");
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
    __android_log_print(ANDROID_LOG_ERROR, "bare", "[delete] exception: %s", msg);
    if (msgStr) {
      (*env)->ReleaseStringUTFChars(env, msgStr, msg);
      (*env)->DeleteLocalRef(env, msgStr);
    }
    if (thr) (*env)->DeleteLocalRef(env, thr);
    if (ex) (*env)->DeleteLocalRef(env, ex);
    goto release_and_done;
  }

  __android_log_print(ANDROID_LOG_INFO, "bare", "[delete] success");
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
    __android_log_print(ANDROID_LOG_ERROR, "bare", "[read] helperClass NULL");
    goto done;
  }

  jmethodID mid = (*env)->GetStaticMethodID(
    env, helperClass, "getDecryptedTextNative", "(JZZLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"
  );
  if (!mid) {
    if (out_error && error_size) safe_copy_string("getDecryptedTextNative not found", out_error, error_size);
    (*env)->ExceptionClear(env);
    __android_log_print(ANDROID_LOG_ERROR, "bare", "[read] methodID NULL");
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
    __android_log_print(ANDROID_LOG_ERROR, "bare", "[read] exception: %s", msg);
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
    __android_log_print(ANDROID_LOG_ERROR, "bare", "[read] result is NULL");
    goto release_and_done;
  }

  const char *res = (*env)->GetStringUTFChars(env, jResult, NULL);
  if (!res) {
    if (out_error && error_size) safe_copy_string("Failed to read result", out_error, error_size);
    goto release_and_done;
  }

  if (out_mnemonic && mnemonic_size) {
    if (safe_copy_string(res, out_mnemonic, mnemonic_size) == 0) {
      __android_log_print(ANDROID_LOG_INFO, "bare", "[read] success, %zu bytes", *mnemonic_size);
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
  return get_mnemonic_from_apple_keychain(out_mnemonic, mnemonic_size, service, account, out_error, error_size);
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

static js_value_t *
bare_signer_create_mnemonic(js_env_t *env, js_callback_info_t *info) {
  int err;
  js_value_t *result = NULL;
  js_value_t *error_js = NULL;
  bare_signer_biometric_opts_t* opts = NULL;

  char error_buf[bare_signer_MAX_ERROR_LEN] = {0};
  char error_code[50] = {0};
  bare_signer_error_t error = {
    .message = error_buf,
    .message_len = sizeof(error_buf)
  };

  enum { args_num = 4 };
  size_t argc = args_num;
  js_value_t *argv[args_num];
  err = js_get_callback_info(env, info, &argc, argv, NULL, NULL);
  assert(err == 0);
  if (argc != args_num) {
    strlcpy(error_code, "ERROR_INVALID_ARGS", sizeof(error_code));
    strlcpy(error_buf, "invalid number of arguments, expected 4", sizeof(error_buf));
    goto cleanup;
  }

  int32_t word_count;
  err = js_get_value_int32(env, argv[0], &word_count);
  assert(err == 0);

  bool return_mnemonic;
  err = js_get_value_bool(env, argv[1], &return_mnemonic);
  assert(err == 0);

  bool store_mnemonic;
  err = js_get_value_bool(env, argv[2], &store_mnemonic);
  assert(err == 0);

  bool ok;
  err = js_is_object(env, argv[3], &ok);
  assert(err == 0);
  if (!ok) {
    strlcpy(error_code, "ERROR_INVALID_OPTS", sizeof(error_code));
    strlcpy(error_buf, "options argument must be an object", sizeof(error_buf));
    goto cleanup;
  }
  opts = bare_signer_biometric_opts_parse(env, argv[3], &error);
  if (opts == NULL) {
    strlcpy(error_code, "ERROR_INVALID_OPTS", sizeof(error_code));
    goto cleanup;
  }

  // Validate word count
  if (word_count != 12 && word_count != 15 && word_count != 18 && word_count != 21 && word_count != 24) {
    strlcpy(error_code, "ERROR_WORD_COUNT", sizeof(error_code));
    strlcpy(error_buf, "word count must be 12, 15, 18, 21, or 24", sizeof(error_buf));
    goto cleanup;
  }

  // Allocate buffer for mnemonic (24 words * 8 avg chars + 23 spaces + null = ~216)
  enum { MNEMONIC_LEN = 256 }; // simulate constexpr
  char mnemonic[MNEMONIC_LEN] = {0};

  signer_error_code_e signer_result = signer_create_mnemonic(
    word_count,
    mnemonic,
    MNEMONIC_LEN,
    error_buf,
    sizeof(error_buf)
  );

  if (signer_result != SIGNER_ERROR_CODE_SUCCESS) {
    strlcpy(error_code, "ERROR_MNEMONIC", sizeof(error_code));
    goto cleanup;
  }

  if (store_mnemonic) {
#if defined(__ANDROID__)
    jboolean require_bio = JNI_FALSE;
    jboolean allow_cred = JNI_FALSE;
    const char *title = NULL, *subtitle = NULL, *description = NULL, *cancel = NULL;

    if (opts) {
      require_bio = opts->require_biometric ? JNI_TRUE : JNI_FALSE;
      allow_cred = opts->allow_device_credential ? JNI_TRUE : JNI_FALSE;
      title = opts->title;
      subtitle = opts->subtitle;
      description = opts->description;
      cancel = opts->cancel;
    }

    char ke_err[256] = {0};
    size_t ke_err_sz = sizeof(ke_err);
    int rc = store_mnemonic_in_android_keystore(
      mnemonic, require_bio, allow_cred, title, subtitle, description, cancel, ke_err, &ke_err_sz
    );
    if (rc != 0) {
      strlcpy(error_code, "ERROR_KEYCHAIN", sizeof(error_code));
      if (ke_err[0] != '\0') strlcpy(error_buf, ke_err, sizeof(error_buf));
      goto cleanup;
    }
#elif defined(__APPLE__)
    size_t error_size = sizeof(error_buf);
    err = store_mnemonic_in_apple_keychain(
      mnemonic, opts->service, opts->account, opts->access_control,
      error_buf, &error_size);
    if (err != 0) {
      strlcpy(error_code, "ERROR_KEYCHAIN", sizeof(error_code));
      goto cleanup;
    }
#else
    strlcpy(error_code, "ERROR_KEYCHAIN", sizeof(error_code));
    strlcpy(error_buf, "storing mnemonic in keychain is not implemented on this platform", sizeof(error_buf));
    goto cleanup;
#endif
  }

  if (return_mnemonic) {
    size_t mnemonic_len = strlen(mnemonic);
    void *buffer_data;
    err = js_create_arraybuffer(env, mnemonic_len, &buffer_data, &result);
    assert(err == 0);
    memcpy(buffer_data, mnemonic, mnemonic_len);
  } else {
    err = js_create_arraybuffer(env, 0, NULL, &result);
    assert(err == 0);
  }

cleanup:

  memset(mnemonic, 0, sizeof(mnemonic));

  if (result == NULL) {
    error_js = mk_error(env, error_code, error_buf);
  }

  if (opts != NULL) {
    bare_signer_biometric_opts_free(opts);
  }

  if (error_js != NULL) {
    err = js_throw(env, error_js);
    assert(err == 0);
    return NULL;
  }

  return result;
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

  V("sign", bare_signer_sign)
  V("getPublicKey", bare_signer_get_public_key)
  V("createMnemonic", bare_signer_create_mnemonic)
  V("deleteMnemonic", bare_signer_delete_mnemonic)
  V("readMnemonic", bare_signer_read_mnemonic)
#undef V

  return exports;
}

BARE_MODULE(bare_signer, bare_signer_exports)
