#include "path_rewrite.h"

#include <string.h>

_Atomic int shdw_path_rewrite_active = 0;

void shdw_path_rewrite_configure(int enabled) {
  atomic_store_explicit(&shdw_path_rewrite_active, enabled ? 1 : 0,
                        memory_order_release);
}

int shdw_path_is_absolute(const char *path) {
  return path != NULL && path[0] == '/';
}

size_t shdw_path_munge_offset(const char *path) {
  size_t len = strlen(path);

  if (len == 0) {
    return (size_t)-1;
  }

  const char *last = strrchr(path, '/');
  size_t comp = last ? (size_t)(last - path) + 1 : 0;

  if (len - comp == 0) {
    return (size_t)-1; // trailing slash — empty final component
  }

  // Middle of the final component: same-length rewrite, never the first
  // byte of the string (keeps the absolute/relative shape) and never the
  // last (keeps the NUL terminator at the same offset).
  return comp + (len - comp) / 2;
}

const char *shdw_path_rewrite_copy(const char *path, char *scratch,
                                   size_t scratch_size) {
  if (path == NULL || scratch == NULL) {
    return NULL;
  }

  size_t len = strlen(path);
  if (len == 0 || len >= scratch_size) {
    return NULL;
  }

  // Already-marked inputs are not eligible for rewriting.
  size_t off = shdw_path_munge_offset(path);
  if (off == (size_t)-1 || (unsigned char)path[off] == 0x01) {
    return NULL;
  }

  memcpy(scratch, path, len + 1);
  if (!shdw_path_munge_path(scratch)) {
    return NULL;
  }

  return scratch;
}

int shdw_path_munge_path(char *path) {
  size_t off = shdw_path_munge_offset(path);

  if (off == (size_t)-1) {
    return 0;
  }

  // In-place primitive: marks the middle byte of the final component.
  // Callers decide whether a spelling is eligible; this function only
  // performs the rewrite.
  path[off] = 0x01;
  return 1;
}

int shdw_realpath_buffer_commit(char *destination, const char *source,
                                size_t capacity, int approved) {
  if (!destination || capacity == 0)
    return 0;
  if (!approved || !source) {
    destination[0] = '\0';
    return 0;
  }

  size_t len = 0;
  while (len < capacity && source[len] != '\0')
    len++;
  if (len == capacity) {
    destination[0] = '\0';
    return 0;
  }

  memmove(destination, source, len + 1);
  return 1;
}

#if defined(__APPLE__)

#include <mach/mach.h>

int shdw_path_buf_writable(const char *ptr) {
  vm_region_basic_info_data_64_t info;
  mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
  vm_address_t region = (vm_address_t)ptr;
  vm_size_t region_size = 0;
  mach_port_t object_name = MACH_PORT_NULL;

  if (vm_region_64(mach_task_self(), &region, &region_size,
                   VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
                   &info_count, &object_name) != KERN_SUCCESS) {
    return 0;
  }

  return (info.protection & VM_PROT_WRITE) != 0;
}

#endif // __APPLE__
