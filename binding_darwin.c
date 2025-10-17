#if defined(__APPLE__)

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include "binding.h"

const char *BARE_SIGNER_SERVICE = "bare-signer-service";
const char *BARE_SIGNER_ACCOUNT = "bare-signer-account";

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

static int
copy_osstatus_message(OSStatus status, char *dest, size_t *dest_size) {
  if (dest == NULL || dest_size == NULL || *dest_size == 0) {
    return -1;
  }

  CFStringRef message = SecCopyErrorMessageString(status, NULL);
  if (message != NULL) {
    if (CFStringGetCString(message, dest, *dest_size, kCFStringEncodingUTF8)) {
      *dest_size = strlen(dest) + 1;
      CFRelease(message);
      return 0;
    }
    CFRelease(message);
  }

  char fallback[64];
  snprintf(fallback, sizeof(fallback), "keychain error (%d)", (int) status);
  return safe_copy_string(fallback, dest, dest_size);
}

int
store_mnemonic_in_apple_keychain(const char *mnemonic, char *error_msg, size_t *error_size) {
  int rc = -1;

  if (mnemonic == NULL || strlen(mnemonic) == 0) {
    safe_copy_string("mnemonic is NULL or empty", error_msg, error_size);
    return -1;
  }

  CFStringRef service = NULL;
  CFStringRef account = NULL;
  CFDataRef value = NULL;
  CFErrorRef access_error = NULL;
  SecAccessControlRef access_control = NULL;
  CFMutableDictionaryRef add_query = NULL;
  OSStatus status;

  service = CFStringCreateWithCString(kCFAllocatorDefault, BARE_SIGNER_SERVICE, kCFStringEncodingUTF8);
  if (service == NULL) {
    safe_copy_string("CFStringCreateWithCString failed for service", error_msg, error_size);
    goto cleanup;
  }

  account = CFStringCreateWithCString(kCFAllocatorDefault, BARE_SIGNER_ACCOUNT, kCFStringEncodingUTF8);
  if (account == NULL) {
    safe_copy_string("CFStringCreateWithCString failed for account", error_msg, error_size);
    goto cleanup;
  }

  value = CFDataCreate(kCFAllocatorDefault, (const UInt8 *)mnemonic, strlen(mnemonic));
  if (value == NULL) {
    safe_copy_string("CFDataCreate failed", error_msg, error_size);
    goto cleanup;
  }

  access_control = SecAccessControlCreateWithFlags(
    kCFAllocatorDefault,
    kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
    kSecAccessControlBiometryAny,
    // kSecAccessControlUserPresence,
    &access_error
  );
  if (access_control == NULL) {
    if (access_error == NULL) {
      safe_copy_string("SecAccessControlCreateWithFlags failed", error_msg, error_size);
      goto cleanup;
    }

    if (error_msg != NULL && error_size != NULL) {
      CFStringRef desc = CFErrorCopyDescription(access_error);
      if (desc != NULL) {
        if (!CFStringGetCString(desc, error_msg, *error_size, kCFStringEncodingUTF8)) {
          safe_copy_string("SecAccessControlCreateWithFlags failed", error_msg, error_size);
        } else {
          *error_size = strlen(error_msg) + 1;
        }
        CFRelease(desc);
      } else {
        safe_copy_string("SecAccessControlCreateWithFlags failed", error_msg, error_size);
      }
    }
    goto cleanup;
  }

  add_query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  if (add_query == NULL) {
    safe_copy_string("CFDictionaryCreateMutable failed", error_msg, error_size);
    goto cleanup;
  }

  CFDictionarySetValue(add_query, kSecClass, kSecClassGenericPassword);
  CFDictionarySetValue(add_query, kSecAttrService, service);
  CFDictionarySetValue(add_query, kSecAttrAccount, account);
  CFDictionarySetValue(add_query, kSecValueData, value);
  CFDictionarySetValue(add_query, kSecAttrAccessControl, access_control);

  SecItemDelete(add_query);
  status = SecItemAdd(add_query, NULL);
  if (status != errSecSuccess) {
    copy_osstatus_message(status, error_msg, error_size);
    goto cleanup;
  }

  rc = 0;

cleanup:

  if (add_query != NULL) CFRelease(add_query);
  if (access_control != NULL) CFRelease(access_control);
  if (access_error != NULL) CFRelease(access_error);
  if (value != NULL) CFRelease(value);
  if (account != NULL) CFRelease(account);
  if (service != NULL) CFRelease(service);

  return rc;
}

// Returns 0 on success, -1 on error
// On input: *mnemonic_size and *error_size contain buffer sizes
// On output: *mnemonic_size and *error_size contain actual bytes written (including null terminator)
int
get_mnemonic_from_apple_keychain(char *out_mnemonic, size_t *mnemonic_size, char *error_msg, size_t *error_size) {
  int rc = -1;

  OSStatus status;
  CFTypeRef result = NULL;
  CFMutableDictionaryRef read_query = NULL;
  CFStringRef service = NULL;
  CFStringRef account = NULL;

   if (out_mnemonic == NULL || mnemonic_size == NULL) {
    safe_copy_string("Invalid arguments", error_msg, error_size);
    goto cleanup;
  }
  
  service = CFStringCreateWithCString(kCFAllocatorDefault, BARE_SIGNER_SERVICE, kCFStringEncodingUTF8);
  if (service == NULL) {
    safe_copy_string("CFStringCreateWithCString failed for service", error_msg, error_size);
    goto cleanup;
  }

  account = CFStringCreateWithCString(kCFAllocatorDefault, BARE_SIGNER_ACCOUNT, kCFStringEncodingUTF8);
  if (account == NULL) {
    safe_copy_string("CFStringCreateWithCString failed for account", error_msg, error_size);
    goto cleanup;
  }

  read_query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  if (read_query == NULL) {
    safe_copy_string("CFDictionaryCreateMutable failed (read)", error_msg, error_size);
    goto cleanup;
  }

  CFDictionarySetValue(read_query, kSecClass, kSecClassGenericPassword);
  CFDictionarySetValue(read_query, kSecAttrService, service);
  CFDictionarySetValue(read_query, kSecAttrAccount, account);
  CFDictionarySetValue(read_query, kSecReturnData, kCFBooleanTrue);
  CFDictionarySetValue(read_query, kSecMatchLimit, kSecMatchLimitOne);

  status = SecItemCopyMatching(read_query, &result);
  if (status != errSecSuccess) {
    copy_osstatus_message(status, error_msg, error_size);
    goto cleanup;
  }

  if (result == NULL || CFGetTypeID(result) != CFDataGetTypeID()) {
    safe_copy_string("SecItemCopyMatching returned unexpected result", error_msg, error_size);
    goto cleanup;
  }

  CFDataRef data = (CFDataRef) result;
  CFIndex len = CFDataGetLength(data);
  const UInt8 *bytes = CFDataGetBytePtr(data);

  if (len > *mnemonic_size - 1) {
    safe_copy_string("Mnemonic output buffer too small", error_msg, error_size);
    goto cleanup;
  }

  memcpy(out_mnemonic, bytes, len);
  out_mnemonic[len] = '\0';
  *mnemonic_size = len + 1;
  // printf("[C] keychain item read (%ld bytes): %.*s\n", (long) len, (int) len, (const char *) bytes);

  rc = 0;

cleanup:
  if (result != NULL) CFRelease(result);
  if (read_query != NULL) CFRelease(read_query);
  if (account != NULL) CFRelease(account);
  if (service != NULL) CFRelease(service);
  return rc;
}

// return 0 on success
int
save_and_read_keychain_item(char **error_msg) {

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
}

#endif
