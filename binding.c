#include <assert.h>
#include <bare.h>
#include <js.h>
#include <utf.h>
#include "signer/signer.hpp"

static js_value_t *
bare_addon_hello(js_env_t *env, js_callback_info_t *info) {
  int err;

  const char* mnemonic = "sphere inflict carpet lamp clock tail talk project curtain grid pole soap cherry fiber flat";
  const char* password = "xxxg";
  const char* path = "m/44'/60'/0'/0/0";
  uint8_t data[] = {'H', 'e', 'l', 'l', 'o', ' ', 'W', 'o', 'r', 'l', 'd'};
  size_t data_len = sizeof(data) / sizeof(uint8_t);
  uint8_t signature[64];
  int res = sign_mnemonic_c(mnemonic, password, path, data, data_len, signature);

  char *msg;
  if (res == 1) {
    msg = "OK from signer";
  } else {
    msg = "NOT OK from signer";
  }

  js_value_t *result;
  err = js_create_string_utf8(env, (utf8_t *) msg, -1, &result);
  if (err < 0) return NULL;

  return result;
}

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

    // Exaple of JS exception returning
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
  unsigned char curve[LN];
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

  err = js_get_value_string_latin1(env, argv[3], (latin1_t *) &curve, LN, &actual_ln);
  assert(err == 0);
  if (actual_ln >= LN) {
    fprintf(stderr, "curve is too long: %zu\n", actual_ln);
    return NULL;
  }
  curve[actual_ln] = '\0';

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
  err = sign_mnemonic_c((const char*) mnemonic, (const char*) password, (const char*) path, &data[offset], data_len, signature);
  assert(err == 1);

  void *sig_data;

  js_value_t *result;
  err = js_create_arraybuffer(env, sig_len, &sig_data, &result);
  assert(err == 0);

  memcpy(sig_data, signature, sig_len);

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

  V("hello", bare_addon_hello)
  V("sign", bare_addon_sign)
#undef V

  return exports;
}

BARE_MODULE(bare_addon, bare_addon_exports)
