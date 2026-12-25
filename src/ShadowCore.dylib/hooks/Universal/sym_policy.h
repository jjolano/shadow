#ifndef SHDW_SYM_POLICY_H
#define SHDW_SYM_POLICY_H

#include <stddef.h>
#include <string.h>

typedef struct {
  const char *name;
  void *replacement;
  void *const *original;
} shdw_sym_policy_entry_t;

static inline const shdw_sym_policy_entry_t *
shdw_sym_policy_find(const shdw_sym_policy_entry_t *table, size_t count,
                     const char *name) {
  if (!name) {
    return NULL;
  }

  for (size_t i = 0; i < count; i++) {
    if (strcmp(name, table[i].name) == 0) {
      return &table[i];
    }
  }

  return NULL;
}

static inline void *shdw_sym_policy_lookup(const shdw_sym_policy_entry_t *table,
                                           size_t count, const char *name) {
  const shdw_sym_policy_entry_t *entry =
      shdw_sym_policy_find(table, count, name);

  if (!entry || (entry->original && *entry->original == NULL)) {
    return NULL;
  }

  return entry->replacement;
}

#endif
