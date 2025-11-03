#ifndef BINDING_H
#define BINDING_H

// Helper to safely copy string to buffer and update size
int
safe_copy_string(const char *src, char *dest, size_t *dest_size);

void
log_message(const char *format, ...);

#ifdef __APPLE__

int
store_mnemonic_in_apple_keychain(
  const char *mnemonic,
  const char *service,      // NULL for default (bundle ID)
  const char *account,      // NULL for default ("mnemonic")
  const char *access_control, // "UserPresence", "BiometryAny", "BiometryCurrentSet", NULL for default
  char *error_msg,
  size_t *error_size
);

int
get_mnemonic_from_apple_keychain(
  char *out_mnemonic,
  size_t *mnemonic_size,
  const char *service,      // NULL for default
  const char *account,      // NULL for default
  const char *title,        // biometric prompt title (kSecUseOperationPrompt); NULL for default
  char *error_msg,
  size_t *error_size
);

int
delete_mnemonic_from_apple_keychain(
  const char *service,      // NULL for default
  const char *account,      // NULL for default
  char *error_msg,
  size_t *error_size
);

#endif

#endif // BINDING_H
