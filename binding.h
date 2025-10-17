#ifndef BINDING_H
#define BINDING_H

// Helper to safely copy string to buffer and update size
int
safe_copy_string(const char *src, char *dest, size_t *dest_size);

#ifdef __APPLE__

int
store_mnemonic_in_apple_keychain(const char *mnemonic, char *error_msg, size_t *error_size);

int
get_mnemonic_from_apple_keychain(char *out_mnemonic, size_t *mnemonic_size, char *error_msg, size_t *error_size);

#endif

#endif // BINDING_H
