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
