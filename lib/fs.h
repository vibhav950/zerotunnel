/**
 * zerotunnel - Secure P2P file tunneling project
 * Copyright (C) 2025 zerotunnel contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * ==============================================
 *
 * fs.h - Filesystem iteration utilities
 */

#ifndef __FS_H__
#define __FS_H__

#include "common/defines.h"

#include <linux/limits.h>

/** Maximum number of entries filesytem entries in an iterator */
#define FS_ENTRIES_MAX 4096

/** Maximum directory depth in an iterator */
#define FS_MAX_DEPTH 256

// clang-format off

/** Sender-side tree node */
typedef struct fs_node_st fs_node_t;

/** Receiver-side flat node */
typedef struct fs_fnode_st fs_fnode_t;

/** Opaque object representing a filesystem iterator */
typedef struct fs_iter_st fs_iter_t;

typedef enum fs_flags {
  FS_FL_NONE = 0,
  FS_FL_DIR = (1 << 0), /* directory */
  FS_FL_REG = (1 << 1)  /* regular file */
} fs_flags_t;

/**
 * Object containing all information regarding a filesystem entry.
 *
 * If flags has FS_FL_REG set, the information must be interpreted as entry.file
 * If flags has FS_FL_DIR set, the information must be interpreted as entry.dir
 * Exactly one of the two flags can be set
 */
typedef struct fs_entry_st {
  fs_flags_t flags;
  /* regular file entry */
  union {
    struct {
      char path[PATH_MAX];
      off_t size;
      uint32_t mode;
      uint64_t sid;
    } file;

    /* directory entry */
    struct {
      char path[PATH_MAX];
      uint32_t mode;
    } dir;
  };
} fs_entry_t;

// clang-format on

/** Comparison function for sorting entries */
typedef int fs_entry_compar_func_t(const void *e1, const void *e2);

/**
 * Initialize a filesystem iterator for the given root path.
 *
 * If \p path is a directory, this function recursively iterates over all deeply
 * nested files, limited by a max depth of FS_MAX_DEPTH and a FS_MAX_ENTRIES max
 * entries, which includes both directories and files.
 *
 * \param[in] iter   Pointer to an uninitialized `fs_iter_t` object.
 * \param[in] path   Full target path.
 * \param[in] f_rand Pointer to a CSPRNG function for generating stream Ids.
 *
 * \return An `err_t` error code.
 *
 * \note Use `fs_iter_destroy()` to release resources after use.
 *
 * \note This function may block since it synchronously stats every entry.
 *
 * \note Symlinks are not followed (uses lstat).
 *
 * \note This function is NOT thread-safe.
 */
err_t fs_iter_new(fs_iter_t *iter, const char *path,
                  secure_random_func_t *f_rand);

/**
 * Get the next node from the iterator.
 *
 * \param[in]  iter Pointer to an initialized `fs_iter_t` object.
 * \param[out] node Pointer to the next node. On the sender, this is a pointer
 *                  to the tree node. On the receiver, this is a pointer into
 *                  the flat array. Do NOT free this pointer. Can be null.
 * \param[out] flags Module-specific flags of type `fs_flags_t`. Can be null.
 * \param[out] entry The filesystem entry information of type `fs_entry_t`.
 *                   Can be null.
 *
 * \return `ERR_SUCCESS` on success, `ERR_EOF` when iteration is complete.
 *
 * \note This function is thread-safe.
 */
err_t fs_iter_next(fs_iter_t *iter, void **node, fs_flags_t *flags,
                   fs_entry_t *entry);

/**
 * Destroy \p iter and release all resources.
 *
 * \note This function is NOT thread-safe.
 */
void fs_iter_destroy(fs_iter_t *iter);

/**
 * Export (serialize) the iterator tree into a buffer.
 *
 * The buffer is allocated internally and must be freed with `zt_free()`.
 *
 * Contains a checksum at the tail that the receiver will verify.
 *
 * \param[in]  iter Pointer to an initialized (sender-side) `fs_iter_t`.
 * \param[out] buf  Receives the allocated buffer.
 * \param[out] len  Receives the buffer length.
 *
 * \return An `err_t` error code.
 *
 * \note This function is NOT thread-safe.
 */
err_t fs_iter_export(fs_iter_t *iter, uint8_t **buf, size_t *len);

/**
 * Import (deserialize) a buffer into a receiver-side iterator.
 *
 * Reconstructs the tree as a flat array of `fs_fnode_t`s
 * and builds a (streamId => node) index for O(1) lookups.
 *
 * \param[in] iter Pointer to an uninitialized `fs_iter_t`.
 * \param[in] buf  Input buffer (from `fs_iter_export`).
 * \param[in] len  Buffer length.
 *
 * \return An `err_t` error code.
 *
 * \note This function is NOT thread-safe.
 */
err_t fs_iter_import(fs_iter_t *iter, const uint8_t *buf, size_t len);

/**
 * Look up a receiver-side flat node by streamId.
 *
 * Uses the index built during `fs_iter_import` for O(1) lookup.
 *
 * \param[in]  iter Pointer to a receiver-side `fs_iter_t`.
 * \param[in]  id   The 64-bit streamId to search for.
 * \param[out] node Receives a pointer to the matching `fs_fnode_t`, or NULL.
 *
 * \return An `err_t` error code (`ERR_SUCCESS` if found, `ERR_NOENT` if not).
 */
err_t fs_iter_find_by_id(fs_iter_t *iter, uint64_t id, fs_fnode_t **node);

/**
 * Get the root node of a sender-side iterator.
 *
 * \param[in] iter Pointer to a sender-side `fs_iter_t`.
 *
 * \return Pointer to the root `fs_node_t`, or NULL if receiver-side.
 */
fs_node_t *fs_iter_root(const fs_iter_t *iter);

/**
 * Get the flat node array and count from a receiver-side iterator.
 *
 * \param[in]  iter   Pointer to a receiver-side `fs_iter_t`.
 * \param[out] nodes  Receives pointer to the flat node array.
 * \param[out] nnodes Receives the number of nodes.
 *
 * \return `ERR_SUCCESS` on success, `ERR_INVALID` if sender-side.
 */
err_t fs_iter_get_nodes(const fs_iter_t *iter, fs_fnode_t **nodes,
                        uint32_t *nnodes);

#endif /* __FS_H__ */
