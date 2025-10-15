
#include <stddef.h>
#include <string.h>
#include "binding.h"

// Helper to safely copy string to buffer and update size
int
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
