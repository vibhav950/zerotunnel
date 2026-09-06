/**
 * zerotunnel - Secure P2P file tunneling project
 * Copyright (C) 2025 zerotunnel contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * ==============================================
 *
 * fs.c - Filesystem iteration utilities
 *
 */

#include "fs.h"
#include "common/arena.h"
#include "common/defines.h"
#include "common/log.h"
#include "common/map.h"
#include "common/sha256.h"
#include "common/stack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

#include <sys/stat.h>
#include <wchar.h>

#define FLAG_ISSET(flags, mask) ((flags) & (mask))

#define FLAG_SET(flags, mask) (void)((flags) |= (mask))

#define FLAG_CLR(flags, mask) (void)((flags) &= ~(mask))

// clang-format off

/**
 * Sender-side tree node (pointer-based n-ary tree).
 *
 * Each node stores only its name relative to its parent directory.
 * Full paths are reconstructed by walking parent pointers toward the root.
 * All `name` strings are arena-allocated.
 */
struct fs_node_st {
  fs_node_t  *parent;        /* back-pointer to parent (NULL for root) */
  fs_node_t  *first_child;   /* first child (NULL for files / empty dirs) */
  fs_node_t  *next_sibling;  /* next sibling in parent's child list */
  const char *name;          /* name segment relative to parent (arena-allocated) */
  uint64_t    size;          /* file size in bytes (0 for directories) */
  uint32_t    mode;          /* permission/type flags from stat */
  uint64_t    id;            /* 64-bit streamId (only meaningful for files) */
  uint16_t    name_len;      /* length of name (excluding nul) */
  uint16_t    nchildren;     /* number of direct children */
  fs_flags_t  flags;
};

/**
 * Receiver-side flat node (index-based representation).
 *
 * The receiver deserializes the manifest into a flat array of these nodes,
 * using array indices instead of pointers to represent the tree structure.
 * 
 * A (streamId => node) index provides O(1) lookup for file fnodes.
 *
 * Full paths are reconstructed by walking `parent_idx` toward root (index 0).
 */
struct fs_fnode_st {
  char       *name;             /* name segment (heap-allocated, relative to parent) */
  uint64_t    size;             /* file size in bytes (0 for directories) */
  uint32_t    mode;             /* permission/type flags */
  uint64_t    id;               /* 64-bit streamId (only meaningful for files) */
  int32_t     parent_idx;       /* index of parent node (-1 for root) */
  int32_t     first_child_idx;  /* index of first child (-1 if none) */
  int32_t     next_sibling_idx; /* index of next sibling (-1 if none) */
  uint16_t    name_len;         /* length of name (excluding nul) */
  uint16_t    nchildren;        /* number of direct children */
  fs_flags_t  flags;
};

struct fs_iter_st {
  uint32_t    nnodes;        /* number of nodes */
  uint32_t    nfiles;        /* number of regular file nodes */
  uv_mutex_t  mtx;           /* protects the iteration state */
  bool        mtx_init  : 1; /* whether `mtx` is initialized */
  bool        is_sender : 1;

  union {
    /* pointer-based n-ary tree (sender side) */
    struct {
      fs_node_t          *root;        /* root of the tree */
      void               *nodes_mem;   /* backing store for node structs */
      void               *strings_mem; /* backing store for name strings */
      free_func_t        *free_func;   /* release/free function for {nodes,strings}_mem */

      /* iteration state */
      fs_node_t   *cursor;  /* current node */
    } tree;

    /* flat indexed array (receiver side) */
    struct {
      fs_fnode_t  *nodes;      /* flat array of nnodes entries */
      zt_map_t    *index;      /* index for streamId node lookups */
      mem_arena_t *str_arena;  /* backing store for node name strings */
      uint32_t     cursor;     /* current iteration index */
    } flat;
  };
};

/**
 * Stack frame for iterative directory traversal using depth-first approach.
 *
 * Each frame represents an open directory being scanned. The `scandir_req`
 * holds the libuv scandir state and `last_child` allows O(1) child appends.
 *
 * Frames are pushed only after uv_fs_scandir succeeds and popped exactly once
 * (on UV_EOF), so every live frame on the stack has a valid, open scandir_req.
 */
typedef struct {
  fs_node_t *parent;       /* tree node for this directory */
  fs_node_t *last_child;   /* last child of `parent` */
  char      *dirpath;      /* full path of this directory */
  uv_fs_t    scandir_req;  /* libuv scandir state (always open while on stack) */
} __fs_dfs_frame_t;

// clang-format on

#define PATH_SEP '/'

static inline ATTRIBUTE_ALWAYS_INLINE
ATTRIBUTE_NONNULL(1, 3, 4) void join_path(char *dst, size_t dstsz,
                                          const char *dir, const char *name) {
  ASSERT(dst != NULL);
  ASSERT(dir != NULL);
  ASSERT(name != NULL);

  size_t dl = strlen(dir);
  int need_sep = dl > 0 && dir[dl - 1] != PATH_SEP;
  snprintf(dst, dstsz, need_sep ? "%s/%s" : "%s%s", dir, name);
}

/**
 * Find basename in \p path
 *
 * Returns a pointer into \p path
 */
static inline ATTRIBUTE_NONNULL(1) const char *path_basename(const char *path) {
  ASSERT(path != NULL);

  const char *last = path;
  for (const char *p = path; *p; p++) {
    if (p[0] == PATH_SEP && p[1] != '\0')
      last = p + 1;
  }
  return last;
}

static int ATTRIBUTE_NONNULL(1, 2)
    fs_node_fullpath(const fs_node_t *node, char *buf, size_t bufsz) {
  const fs_node_t *chain[FS_MAX_DEPTH];
  int depth = 0;

  ASSERT(node != NULL);
  ASSERT(buf != NULL);

  /* Collect ancestors from node to root */
  for (const fs_node_t *p = node; p != NULL; p = p->parent) {
    if (depth >= FS_MAX_DEPTH)
      return -1;
    chain[depth++] = p;
  }

  /* Write segments root-to-leaf with separators */
  size_t off = 0;
  for (int i = depth - 1; i >= 0; i--) {
    size_t len = chain[i]->name_len;
    /* Add separator before each segment except the root */
    if (i < depth - 1) {
      if (off >= bufsz)
        return -1;
      buf[off++] = PATH_SEP;
    }
    if (off + len >= bufsz)
      return -1;
    memcpy(buf + off, chain[i]->name, len);
    off += len;
  }

  buf[off] = '\0';
  return (int)off;
}

static ATTRIBUTE_NONNULL(1, 3) int fs_fnode_fullpath(const fs_fnode_t *fnodes,
                                                     int32_t idx, char *buf,
                                                     size_t bufsz) {
  int32_t chain[FS_MAX_DEPTH];
  int depth = 0;

  ASSERT(fnodes != NULL);
  ASSERT(buf != NULL);

  /* Collect ancestor indices from node to root */
  for (int32_t i = idx; i >= 0; i = fnodes[i].parent_idx) {
    if (depth >= FS_MAX_DEPTH)
      return -1;
    chain[depth++] = i;
  }

  /* Write segments root-to-leaf with separators */
  size_t off = 0;
  for (int i = depth - 1; i >= 0; i--) {
    const fs_fnode_t *n = &fnodes[chain[i]];
    size_t len = n->name_len;
    if (i < depth - 1) {
      if (off >= bufsz)
        return -1;
      buf[off++] = PATH_SEP;
    }
    if (off + len >= bufsz)
      return -1;
    memcpy(buf + off, n->name, len);
    off += len;
  }

  buf[off] = '\0';
  return (int)off;
}

/**
 * Append a child node to a parent's child list using the DFS frame's
 * last_child pointer
 */
static inline ATTRIBUTE_NONNULL(1, 2) void append_child(__fs_dfs_frame_t *frame,
                                                        fs_node_t *child) {
  ASSERT(frame != NULL);
  ASSERT(child != NULL);

  fs_node_t *parent = frame->parent;

  child->parent = parent;
  child->next_sibling = NULL;

  if (frame->last_child)
    frame->last_child->next_sibling = child;
  else
    parent->first_child = child;

  frame->last_child = child;
  parent->nchildren++;
}

/**
 * Allocate and initialize a new tree node.
 * The node struct is allocated from `nodes_arena`
 * and the name string from `strings_arena`.
 */
static ATTRIBUTE_NONNULL(1, 2,
                         3) fs_node_t *alloc_node(mem_arena_t *nodes_arena,
                                                  mem_arena_t *strings_arena,
                                                  const char *name,
                                                  fs_flags_t flags) {

  fs_node_t *node;

  ASSERT(nodes_arena != NULL);
  ASSERT(strings_arena != NULL);
  ASSERT(name != NULL);

  node = arena_alloc_bytes(nodes_arena, sizeof(fs_node_t));
  if (!node)
    return NULL;

  memset(node, 0, sizeof(fs_node_t));
  size_t nlen = strlen(name);
  node->name = arena_alloc_cstr(strings_arena, name);
  if (!node->name)
    return NULL;
  node->name_len = (uint16_t)nlen;
  node->flags = flags;
  return node;
}

#define FS_STACK_INIT_SIZE 32
#define FS_STACK_GROW_FACTOR 1.4f

/**
 * Recursively iterate over the directory `rootdir` using iterative DFS,
 * building an n-ary tree of fs_node_t nodes.
 *
 * @note Uses lstat to get file information (does NOT follow symlinks).
 *
 * @note Limits the total number of nodes to FS_MAX_ENTRIES
 * and the directory depth to FS_MAX_DEPTH.
 */
static ATTRIBUTE_NONNULL(1, 2, 3) err_t
    dir_iter(fs_iter_t *iter, const char *rootdir,
             secure_random_func_t *f_rand) {
  err_t ret = ERR_SUCCESS;
  mem_arena_t *nodes_arena = NULL;   /*node structs (lifetime of iter)*/
  mem_arena_t *strings_arena = NULL; /*node name strings (lifetime of iter)*/
  mem_arena_t *dirpath_stk_arena = NULL; /*frame dirpath strings*/
  char path[4096]; /* single scratch buffer for stat paths */
  dyn_stack_t *stack = NULL;
  uint32_t total_nodes = 0, total_files = 0;

  ASSERT(iter != NULL);
  ASSERT(rootdir != NULL);
  ASSERT(f_rand != NULL);

  nodes_arena = arena_new(sizeof(fs_node_t) * 16, 0);
  if (!nodes_arena)
    return ERR_MEM_FAIL;

  strings_arena = arena_new(0, 0);
  if (!strings_arena) {
    ret = ERR_MEM_FAIL;
    goto out1;
  }

  dirpath_stk_arena = arena_new(0, 0);
  if (!dirpath_stk_arena) {
    ret = ERR_MEM_FAIL;
    goto out2;
  }

  fs_flags_t fl = FS_FL_DIR;
  fs_node_t *root =
      alloc_node(nodes_arena, strings_arena, path_basename(rootdir), fl);
  if (!root) {
    ret = ERR_MEM_FAIL;
    goto out3;
  }
  total_nodes++;

  {
    uv_fs_t st_req;
    int sr = uv_fs_lstat(NULL, &st_req, rootdir, NULL);
    if (sr != 0) {
      uv_fs_req_cleanup(&st_req);
      ret = ERR_INTERNAL;
      goto out1;
    }
    root->mode = st_req.statbuf.st_mode;
    uv_fs_req_cleanup(&st_req);
  }

  stack = stack_new(FS_STACK_INIT_SIZE, sizeof(__fs_dfs_frame_t),
                    FS_STACK_GROW_FACTOR);
  if (!stack) {
    ret = ERR_MEM_FAIL;
    goto out3;
  }

  /* Push the root directory and open scandir before committing the frame */
  {
    __fs_dfs_frame_t root_frame;

    char *root_dirpath = arena_alloc_cstr(dirpath_stk_arena, rootdir);
    if (!root_dirpath) {
      ret = ERR_MEM_FAIL;
      goto out4;
    }

    int r = uv_fs_scandir(NULL, &root_frame.scandir_req, rootdir, 0, NULL);
    if (r < 0) {
      ret = ERR_INTERNAL;
      goto out4;
    }

    root_frame.parent = root;
    root_frame.last_child = NULL;
    root_frame.dirpath = root_dirpath;

    if (stack_push(stack, &root_frame, true) != 0) {
      uv_fs_req_cleanup(&root_frame.scandir_req);
      ret = ERR_MEM_FAIL;
      goto out4;
    }
  }

  /* process file entries via iterative depth-first search */
  while (!stack_empty(stack)) {
    __fs_dfs_frame_t *cur_frame = stack_peek_ptr(stack);
    uv_dirent_t dent;

    int r = uv_fs_scandir_next(&cur_frame->scandir_req, &dent);
    if (r == UV_EOF) {
      /* pop directory entry from frame */
      uv_fs_req_cleanup(&cur_frame->scandir_req);
      stack_pop(stack, NULL);
      continue;
    }
    if (r != 0) {
      ret = ERR_INTERNAL;
      goto out4;
    }

    /* construct full file path for lstat */
    join_path(path, sizeof(path), cur_frame->dirpath, dent.name);

    uv_fs_t st_req;
    int sr = uv_fs_lstat(NULL, &st_req, path, NULL);
    if (sr != 0) {
      uv_fs_req_cleanup(&st_req);
      log_error(NULL, "lstat failed: %s (%s)", path, uv_strerror(sr));
      /* skip entries we can't stat (permission errors, etc.) */
      continue;
    }

    uv_stat_t st = st_req.statbuf;
    uv_fs_req_cleanup(&st_req);

    /* skip symlinks and special files */
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))
      continue;

    if (total_nodes >= FS_ENTRIES_MAX) {
      ret = ERR_OPERATION_LIMIT_REACHED;
      goto out4;
    }

    if (S_ISREG(st.st_mode)) {

      fs_flags_t fl = FS_FL_REG;
      fs_node_t *child = alloc_node(nodes_arena, strings_arena, dent.name, fl);
      if (!child) {
        ret = ERR_MEM_FAIL;
        goto out4;
      }
      child->size = st.st_size;
      child->mode = st.st_mode;
      f_rand(PTR8(&child->id), sizeof(uint64_t));

      append_child(cur_frame, child);
      total_nodes++;
      total_files++;

    } else if (S_ISDIR(st.st_mode)) {

      __fs_dfs_frame_t new_frame;

      if (stack_nitems(stack) >= FS_MAX_DEPTH) {
        ret = ERR_OPERATION_LIMIT_REACHED;
        goto out4;
      }

      fs_flags_t fl = FS_FL_DIR;
      fs_node_t *child = alloc_node(nodes_arena, strings_arena, dent.name, fl);
      if (!child) {
        ret = ERR_MEM_FAIL;
        goto out4;
      }
      child->mode = st.st_mode;

      append_child(cur_frame, child);
      total_nodes++;

      int rd = uv_fs_scandir(NULL, &new_frame.scandir_req, path, 0, NULL);
      if (rd < 0) {
        log_error(NULL, "scandir failed: %s (%s)", path, uv_strerror(rd));
        /* skip directories we can't open (permission error, etc.) */
        continue;
      }

      char *child_dirpath = arena_alloc_cstr(dirpath_stk_arena, path);
      if (!child_dirpath) {
        ret = ERR_MEM_FAIL;
        goto out4;
      }

      new_frame.parent = child;
      new_frame.last_child = NULL;
      new_frame.dirpath = child_dirpath;

      if (stack_push(stack, &new_frame, true) != 0) {
        uv_fs_req_cleanup(&new_frame.scandir_req);
        ret = ERR_MEM_FAIL;
        goto out4;
      }
    }
  }

  arena_destroy(dirpath_stk_arena);
  stack_destroy(stack);

  iter->tree.root = root;
  iter->tree.nodes_mem = nodes_arena;
  iter->tree.strings_mem = strings_arena;
  iter->tree.free_func = (free_func_t *)arena_destroy;
  iter->tree.cursor = NULL;
  iter->nnodes = total_nodes;
  iter->nfiles = total_files;
  iter->is_sender = true;

  return ERR_SUCCESS;

out4:
  /* cleanup all open scandir requests on live frames */
  {
    __fs_dfs_frame_t f;
    while (stack_pop(stack, &f) != -1)
      uv_fs_req_cleanup(&f.scandir_req);
    stack_destroy(stack);
  }

out3:
  arena_destroy(dirpath_stk_arena);
out2:
  arena_destroy(strings_arena);
out1:
  arena_destroy(nodes_arena);

  return ret;
}

static ATTRIBUTE_NONNULL(1, 2, 3) err_t
    single_file_iter(fs_iter_t *iter, const char *path,
                     secure_random_func_t *f_rand) {
  fs_node_t *node = zt_calloc(1, sizeof(fs_node_t));

  ASSERT(iter != NULL);
  ASSERT(path != NULL);
  ASSERT(f_rand != NULL);

  if (!node)
    return ERR_MEM_FAIL;

  const char *bname = path_basename(path);
  size_t nlen = strlen(bname);
  node->name = zt_strdup(bname);
  if (!node->name) {
    zt_free(node);
    return ERR_MEM_FAIL;
  }
  node->name_len = (uint16_t)nlen;
  FLAG_SET(node->flags, FS_FL_REG);

  uv_fs_t st_req;
  int sr = uv_fs_lstat(NULL, &st_req, path, NULL);
  if (sr != 0) {
    uv_fs_req_cleanup(&st_req);
    zt_free((void *)node->name);
    zt_free(node);
    return ERR_INTERNAL;
  }

  node->size = st_req.statbuf.st_size;
  node->mode = st_req.statbuf.st_mode;
  f_rand(PTR8(&node->id), sizeof(uint64_t));
  uv_fs_req_cleanup(&st_req);

  iter->tree.root = node;
  iter->tree.nodes_mem = node;
  iter->tree.strings_mem = (void *)node->name;
  iter->tree.free_func = zt_free;
  iter->tree.cursor = NULL;
  iter->nnodes = 1;
  iter->nfiles = 1;
  iter->is_sender = true;

  return ERR_SUCCESS;
}

err_t fs_iter_new(fs_iter_t *iter, const char *path,
                  secure_random_func_t *f_rand) {
  err_t ret = ERR_SUCCESS;

  if (!iter || !path || !f_rand)
    return ERR_NULL_PTR;

  memset(iter, 0, sizeof(fs_iter_t));

  if (uv_mutex_init(&iter->mtx) != 0)
    return ERR_INTERNAL;
  iter->mtx_init = true;

  uv_fs_t st_req;
  int r = uv_fs_lstat(NULL, &st_req, path, NULL);
  if (r != 0) {
    ret = ERR_INTERNAL;
    goto out;
  }

  if (S_ISDIR(st_req.statbuf.st_mode))
    ret = dir_iter(iter, path, f_rand);
  else if (S_ISREG(st_req.statbuf.st_mode))
    ret = single_file_iter(iter, path, f_rand);
  else
    ret = ERR_BAD_ARGS;

out:
  uv_fs_req_cleanup(&st_req);

  if (ret) {
    uv_mutex_destroy(&iter->mtx);
    iter->mtx_init = false;
  }

  return ret;
}

/**
 * Advance the DFS pre-order cursor on the (sender-side) iterator tree.
 * Returns the next node by preorder traversal, or NULL when iteration is
 * complete.
 */
static fs_node_t *tree_next_preorder(fs_node_t *cur) {
  if (!cur)
    return NULL;

  /* if cur has a first child, go down a level */
  if (cur->first_child)
    return cur->first_child;

  /* otherwise, go to next sibling, or walk up until we find one */
  while (cur) {
    if (cur->next_sibling)
      return cur->next_sibling;
    cur = cur->parent;
  }
  return NULL; /* exhausted */
}

static ATTRIBUTE_NONNULL(1, 2) int populate_node_entry(const fs_node_t *node,
                                                       fs_entry_t *entry) {
  int rv;

  ASSERT(node != NULL);
  ASSERT(entry != NULL);

  if (FLAG_ISSET(node->flags, FS_FL_REG)) {
    rv = fs_node_fullpath(node, entry->file.path, sizeof(entry->file.path));
    if (rv < 0)
      return -1;

    entry->file.size = node->size;
    entry->file.mode = node->mode;
    entry->file.sid = node->id;
  } else if (FLAG_ISSET(node->flags, FS_FL_DIR)) {
    rv = fs_node_fullpath(node, entry->dir.path, sizeof(entry->dir.path));
    if (rv < 0)
      return -1;

    entry->dir.mode = node->mode;
  } else {
    return -1;
  }

  entry->flags = node->flags;

  return 0;
}

static ATTRIBUTE_NONNULL(1,
                         3) int populate_fnode_entry(const fs_fnode_t *fnodes,
                                                     int32_t idx,
                                                     fs_entry_t *entry) {
  int rv;

  ASSERT(fnodes != NULL);
  ASSERT(entry != NULL);

  if (FLAG_ISSET(fnodes[idx].flags, FS_FL_REG)) {
    rv = fs_fnode_fullpath(fnodes, idx, entry->file.path,
                           sizeof(entry->file.path));
    if (rv < 0)
      return -1;

    entry->file.size = fnodes[idx].size;
    entry->file.mode = fnodes[idx].mode;
    entry->file.sid = fnodes[idx].id;
  } else if (FLAG_ISSET(fnodes[idx].flags, FS_FL_DIR)) {
    rv = fs_fnode_fullpath(fnodes, idx, entry->dir.path,
                           sizeof(entry->dir.path));
    if (rv < 0)
      return -1;

    entry->dir.mode = fnodes[idx].mode;
  } else {
    return -1;
  }

  entry->flags = fnodes[idx].flags;

  return 0;
}

err_t fs_iter_next(fs_iter_t *iter, void **nodeptr, fs_flags_t *flags,
                   fs_entry_t *entry) {
  int rv;

  if (!iter)
    return ERR_NULL_PTR;

  if (unlikely(!iter->mtx_init))
    return ERR_BAD_ARGS;

  uv_mutex_lock(&iter->mtx);

  if (iter->is_sender) { /* sender iterator object */
    fs_node_t *next;
    if (iter->tree.cursor == NULL)
      next = iter->tree.root;
    else
      next = tree_next_preorder(iter->tree.cursor);

    if (!next) {
      uv_mutex_unlock(&iter->mtx);
      return ERR_EOF;
    }

    if (nodeptr)
      *((fs_node_t **)nodeptr) = next;
    if (flags)
      *flags = next->flags;
    if (entry) {
      rv = populate_node_entry(next, entry);
      if (rv == -1)
        return ERR_BAD_ARGS;
    }

    iter->tree.cursor = next;
  } else { /* receiver iterator object */

    if (iter->flat.cursor >= iter->nnodes) {
      uv_mutex_unlock(&iter->mtx);
      return ERR_EOF;
    }

    fs_fnode_t *n = &iter->flat.nodes[iter->flat.cursor];
    if (nodeptr)
      *((fs_fnode_t **)nodeptr) = n;
    if (flags)
      *flags = n->flags;
    if (entry) {
      rv = populate_fnode_entry(iter->flat.nodes, iter->flat.cursor, entry);
      if (rv == -1)
        return ERR_BAD_ARGS;
    }

    iter->flat.cursor++;
  }

  uv_mutex_unlock(&iter->mtx);
  return ERR_SUCCESS;
}

static int ATTRIBUTE_NONNULL(1)
    map_key_free_cb(const void *key, size_t ksize ATTRIBUTE_UNUSED,
                    void *value ATTRIBUTE_UNUSED, void *usr ATTRIBUTE_UNUSED) {
  ASSERT(key != NULL);

  (void)ksize;
  (void)value;
  (void)usr;
  zt_free((void *)key);
  return 0;
}

void fs_iter_destroy(fs_iter_t *iter) {
  if (iter) {
    if (iter->is_sender) {
      if (iter->tree.strings_mem)
        iter->tree.free_func(iter->tree.strings_mem);
      if (iter->tree.nodes_mem)
        iter->tree.free_func(iter->tree.nodes_mem);
    } else {
      if (iter->flat.str_arena)
        arena_destroy(iter->flat.str_arena);
      zt_free(iter->flat.nodes);
      if (iter->flat.index) {
        zt_map_iterate(iter->flat.index, map_key_free_cb, NULL);
        zt_map_free(iter->flat.index);
      }
    }

    if (iter->mtx_init) {
      uv_mutex_destroy(&iter->mtx);
      iter->mtx_init = false;
    }

    memset(iter, 0, sizeof(fs_iter_t));
  }
}

err_t fs_iter_find_by_id(fs_iter_t *iter, uint64_t id, fs_fnode_t **node) {
  void *val;

  if (!iter || !node)
    return ERR_NULL_PTR;

  if (iter->is_sender || !iter->flat.index)
    return ERR_BAD_ARGS;

  uint64_t key = id;
  if (zt_map_get(iter->flat.index, &key, sizeof(key), &val) == 0)
    return ERR_NOENT; /* not found */

  uint32_t idx = (uint32_t)(uintptr_t)val;
  if (idx >= iter->nnodes)
    return ERR_BAD_ARGS; /* invalid object */

  *node = &iter->flat.nodes[idx];
  return ERR_SUCCESS;
}

fs_node_t *fs_iter_root(const fs_iter_t *iter) {
  if (!iter || !iter->is_sender)
    return NULL;
  return iter->tree.root;
}

err_t fs_iter_get_nodes(const fs_iter_t *iter, fs_fnode_t **nodes,
                        uint32_t *nnodes) {
  if (!iter || !nodes || !nnodes)
    return ERR_NULL_PTR;

  if (iter->is_sender)
    return ERR_BAD_ARGS;

  *nodes = iter->flat.nodes;
  *nnodes = iter->nnodes;
  return ERR_SUCCESS;
}

/*
  Manifest serialization format (v3)
  ==================================

  HEADER:
  field       |  [ version ][ nnodes  ][ nfiles  ]
  size (bytes)|   < --1-- >  < --4-- >  < --4-- >

  NODE ENTRY  (x nnodes):
  field       |  [ flags ][ mode ][ name_len ][ name + nul ][ nchildren ]
  size (bytes)|  < --1-- >< --4-->< ---2--- > < --var+nul->  < ---2--- >
              |  if FILE: [ size ][ streamId ]
              |           < --8-->< ---8---- >

  TAIL:
  field       |  [ checksum ]
  size (bytes)|  < ---16--- >

  Notes:
  - Node entries are arranged for depth-first pre-order traversal
  - Multi-byte integers are in network byte order
  - Strings are nul-terminated
  - Checksum is last 16 bytes of SHA256 over everything before it
*/

#define FS_MANIFEST_VERSION 0x03

/**
 * Count the number of bytes needed to encode a single tree node.
 */
static size_t ATTRIBUTE_NONNULL(1) node_encoded_len(const fs_node_t *n) {
  size_t len = 0;

  ASSERT(n != NULL);

  len += 1;               /* flags */
  len += 4;               /* mode */
  len += 2;               /* name_len */
  len += n->name_len + 1; /* name + nul */
  len += 2;               /* nchildren */
  if (FLAG_ISSET(n->flags, FS_FL_REG)) {
    len += 8; /* size */
    len += 8; /* streamId */
  }
  return len;
}

/**
 * Compute the total encoded length of the tree by pre-order traversal.
 */
static size_t ATTRIBUTE_NONNULL(1) encoded_len(const fs_iter_t *iter) {
  size_t total = 0;

  ASSERT(iter != NULL);

  total += 1 /*version*/ + 4 /*nnodes*/ + 4 /*nfiles*/; /*header*/

  /* walk the tree using an iterative pre-order traversal */
  fs_node_t *cur = iter->tree.root;
  while (cur) {
    total += node_encoded_len(cur);

    /* Pre-order next */
    if (cur->first_child) {
      cur = cur->first_child;
    } else {
      while (cur) {
        if (cur->next_sibling) {
          cur = cur->next_sibling;
          break;
        }
        cur = cur->parent;
      }
    }
  }

  /* Tail checksum */
  total += 16;

  return total;
}

#define W(sp, dp, t, bits)                                                     \
  do {                                                                         \
    t = hton##bits(dp);                                                        \
    memcpy(sp, PTRV(&t), sizeof(uint##bits##_t));                              \
    sp += sizeof(uint##bits##_t);                                              \
  } while (0)

#define COPY_STR(dst, src, len)                                                \
  do {                                                                         \
    memcpy(dst, src, len);                                                     \
    (dst)[len] = '\0';                                                         \
    dst += (len) + 1;                                                          \
  } while (0)

/**
 * Encode a single tree node into the buffer at *pp, advancing *pp.
 */
static void ATTRIBUTE_NONNULL(1, 2)
    encode_node(uint8_t **pp, const fs_node_t *n) {
  uint8_t *p = *pp;
  uint16_t t16;
  uint32_t t32;
  uint64_t t64;

  ASSERT(pp != NULL);
  ASSERT(n != NULL);

  /* flags */
  *p++ = n->flags;

  /* mode */
  W(p, n->mode, t32, 32);

  /* name_len */
  W(p, n->name_len, t16, 16);

  /* name + nul */
  COPY_STR(p, n->name, n->name_len);

  /* nchildren */
  W(p, n->nchildren, t16, 16);

  /* file-specific fields */
  if (FLAG_ISSET(n->flags, FS_FL_REG)) {
    W(p, n->size, t64, 64);
    W(p, n->id, t64, 64);
  }

  *pp = p;
}

/**
 * Serialize the tree into buffer `buf`.
 * Buffer must be at least `encoded_len(iter)` bytes.
 * Checksum is placed at the tail.
 */
static err_t ATTRIBUTE_NONNULL(1, 2)
    encode_iter(const fs_iter_t *iter, uint8_t *buf) {
  uint8_t *p = buf;
  uint32_t t32;
  uint8_t hash[32];
  sha256_ctx_t sha_ctx;

  ASSERT(iter != NULL);
  ASSERT(buf != NULL);

  /**
   * HEADER
   */

  /* version */
  *p++ = FS_MANIFEST_VERSION;

  /* nnodes */
  W(p, iter->nnodes, t32, 32);

  /* nfiles */
  W(p, iter->nfiles, t32, 32);

  /* All nodes in pre-order (root is the first entry) */
  fs_node_t *cur = iter->tree.root;
  while (cur) {
    encode_node(&p, cur);

    /* pre-order next */
    if (cur->first_child) {
      cur = cur->first_child;
    } else {
      while (cur) {
        if (cur->next_sibling) {
          cur = cur->next_sibling;
          break;
        }
        cur = cur->parent;
      }
    }
  }

  /* tail checksum */
  size_t data_len = (size_t)(p - buf);
  sha256_init(&sha_ctx);
  sha256_update(&sha_ctx, buf, data_len);
  sha256_finalize(&sha_ctx, hash);
  memcpy(p, hash + 16, 16); /* last 16 bytes of SHA256 */

  return ERR_SUCCESS;
}

err_t fs_iter_export(fs_iter_t *iter, uint8_t **buf, size_t *len) {
  uint8_t *p;
  err_t ret;

  if (!iter || !buf || !len)
    return ERR_NULL_PTR;

  if (!iter->is_sender || !iter->tree.root)
    return ERR_INVALID;

  *len = encoded_len(iter);

  if ((p = zt_malloc(*len)) == NULL)
    return ERR_MEM_FAIL;

  ret = encode_iter(iter, p);
  if (ret != ERR_SUCCESS) {
    zt_free(p);
    return ret;
  }

  *buf = p;
  return ERR_SUCCESS;
}

#define R(sp, dp, rem, bits)                                                   \
  do {                                                                         \
    if (rem < sizeof(uint##bits##_t)) {                                        \
      ret = ERR_INVALID_DATUM;                                                 \
      goto err;                                                                \
    }                                                                          \
    dp = ntoh##bits(*(uint##bits##_t *)sp);                                    \
    sp += sizeof(uint##bits##_t);                                              \
    rem -= sizeof(uint##bits##_t);                                             \
  } while (0)

/**
 * Read a nul-terminated string from the buffer into the arena.
 * Advances *pp and decrements *rem. Returns NULL on error.
 */
static ATTRIBUTE_NONNULL(1, 2, 4) char *read_str(uint8_t **pp, size_t *rem,
                                                 uint16_t expected_len,
                                                 mem_arena_t *arena) {
  uint8_t *p = *pp;

  ASSERT(pp != NULL);
  ASSERT(rem != NULL);
  ASSERT(arena != NULL);

  /* verify we have at least expected_len + 1 bytes and the nul is there */
  if (*rem < (size_t)expected_len + 1)
    return NULL;
  if (p[expected_len] != '\0')
    return NULL;

  char *s = arena_alloc_bytes(arena, expected_len + 1);
  if (!s)
    return NULL;
  memcpy(s, p, expected_len + 1); /* includes nul */
  *pp = p + expected_len + 1;
  *rem -= expected_len + 1;
  return s;
}

/**
 * Minimum safe encoding size (v3)
 */
static inline int check_safe_encoding(size_t len) {
  /** version(1) + nnodes(4) + nfiles(4) + node(10) + checksum(16) */
  if (len < 1 + 4 + 4 + 10 + 16)
    return -1;
  return 0;
}

typedef struct {
  uint32_t node_idx;
  uint16_t remaining;
} __decode_frame_t;

#define DSTACK_INIT_SIZE 64
#define DSTACK_GROW_FACTOR 1.4f

static err_t ATTRIBUTE_NONNULL(1, 2)
    decode_iter(fs_iter_t *iter, const uint8_t *buf, size_t len) {
  err_t ret;
  uint8_t *p = (uint8_t *)buf;
  uint8_t hash[32];
  sha256_ctx_t sha_ctx;
  size_t rem;
  uint32_t nnodes, nfiles;

  ASSERT(iter != NULL);
  ASSERT(buf != NULL);

  if (check_safe_encoding(len) != 0)
    return ERR_BAD_ARGS;

  memset(iter, 0, sizeof(fs_iter_t));

  if (uv_mutex_init(&iter->mtx) != 0)
    return ERR_INTERNAL;
  iter->mtx_init = true;
  iter->is_sender = false;

  /* verify tail checksum */
  {
    size_t data_len = len - 16;
    sha256_init(&sha_ctx);
    sha256_update(&sha_ctx, buf, data_len);
    sha256_finalize(&sha_ctx, hash);
    if (memcmp(buf + data_len, hash + 16, 16) != 0) {
      ret = ERR_INVALID_DATUM;
      goto err;
    }
  }

  rem = len - 16; /* exclude tail checksum from parsing */

  /**
   * HEADER
   */

  /* version */
  if (rem < 1) {
    ret = ERR_INVALID_DATUM;
    goto err;
  }
  {
    uint8_t version = *p++;
    rem--;
    // TODO: we can add backward compatibility for versions
    // by having separate handler for each version
    if (version != FS_MANIFEST_VERSION) {
      ret = ERR_INVALID_DATUM;
      goto err;
    }
  }

  /* nnodes */
  R(p, nnodes, rem, 32);
  if (nnodes == 0 || nnodes > FS_ENTRIES_MAX) {
    ret = ERR_INVALID_DATUM;
    goto err;
  }
  iter->nnodes = nnodes;

  /* nfiles */
  R(p, nfiles, rem, 32);
  if (nfiles > nnodes) {
    ret = ERR_INVALID_DATUM;
    goto err;
  }
  iter->nfiles = nfiles;

  /* create arena for receiver-side name strings */
  iter->flat.str_arena = arena_new(0, 0);
  if (!iter->flat.str_arena) {
    ret = ERR_MEM_FAIL;
    goto err;
  }

  iter->flat.nodes = zt_calloc(nnodes, sizeof(fs_fnode_t));
  if (!iter->flat.nodes) {
    ret = ERR_MEM_FAIL;
    goto err;
  }

  iter->flat.index = zt_map_create();
  if (!iter->flat.index) {
    ret = ERR_MEM_FAIL;
    goto err;
  }

  dyn_stack_t *dstack = NULL;
  int depth = 0;

  dstack =
      stack_new(DSTACK_INIT_SIZE, sizeof(__decode_frame_t), DSTACK_GROW_FACTOR);
  if (!dstack) {
    ret = ERR_MEM_FAIL;
    goto err;
  }

  uint32_t prev_child_of[FS_MAX_DEPTH]; /* last child index per stack level */
  memset(prev_child_of, 0xFF, sizeof(prev_child_of)); /* -1 sentinel */

  for (uint32_t ni = 0; ni < nnodes; ni++) {
    fs_fnode_t *node = &iter->flat.nodes[ni];

    /* flags */
    if (rem < 1) {
      ret = ERR_INVALID_DATUM;
      goto err;
    }
    node->flags = *p++;
    rem--;

    /* mode */
    R(p, node->mode, rem, 32);

    /* name_len */
    R(p, node->name_len, rem, 16);

    /* name + nul */
    node->name = read_str(&p, &rem, node->name_len, iter->flat.str_arena);
    if (!node->name) {
      ret = ERR_INVALID_DATUM;
      goto err;
    }

    /* nchildren */
    R(p, node->nchildren, rem, 16);

    /* file-specific */
    if (FLAG_ISSET(node->flags, FS_FL_REG)) {
      R(p, node->size, rem, 64);
      R(p, node->id, rem, 64);

      /* add to streamId index */
      uint64_t *key = zt_malloc(sizeof(uint64_t));
      if (!key) {
        ret = ERR_MEM_FAIL;
        goto err;
      }
      *key = node->id;
      if (zt_map_set(iter->flat.index, key, sizeof(uint64_t),
                     (void *)(uintptr_t)ni) != 0) {
        zt_free(key);
        ret = ERR_MEM_FAIL;
        goto err;
      }
    }

    if (ni == 0) {
      /* root node */
      node->parent_idx = -1;
      node->first_child_idx = -1;  /* no parent */
      node->next_sibling_idx = -1; /* no sibling */

      /* push root onto dstack if it has children */
      if (FLAG_ISSET(node->flags, FS_FL_DIR) && node->nchildren > 0) {
        __decode_frame_t root_frame;
        root_frame.node_idx = 0;
        root_frame.remaining = node->nchildren;
        if (stack_push(dstack, &root_frame, true) != 0) {
          ret = ERR_MEM_FAIL;
          goto err;
        }
        depth = 1;
        prev_child_of[depth - 1] = 0xFFFFFFFF; /* reset for root's children */
      }
    } else {
      /* link into parent's child list for non-root node */
      __decode_frame_t *top_frame = stack_peek_ptr(dstack);
      if (!top_frame) {
        ret = ERR_INVALID_DATUM;
        goto err;
      }

      uint32_t parent_idx = top_frame->node_idx;
      node->parent_idx = (int32_t)parent_idx;
      node->first_child_idx = -1;
      node->next_sibling_idx = -1;

      /* link as child */
      if (iter->flat.nodes[parent_idx].first_child_idx < 0)
        iter->flat.nodes[parent_idx].first_child_idx = (int32_t)ni;

      /* link as sibling of previous child at this level */
      if (prev_child_of[depth - 1] != 0xFFFFFFFF)
        iter->flat.nodes[prev_child_of[depth - 1]].next_sibling_idx =
            (int32_t)ni;
      prev_child_of[depth - 1] = ni;

      top_frame->remaining--;

      /* If this node is a directory with children, push it onto the dstack */
      if (FLAG_ISSET(node->flags, FS_FL_DIR) && node->nchildren > 0) {
        /* reject manifests exceeding the depth limit */
        if (depth >= FS_MAX_DEPTH) {
          ret = ERR_INVALID_DATUM;
          goto err;
        }

        __decode_frame_t new_frame;
        new_frame.node_idx = ni;
        new_frame.remaining = node->nchildren;

        if (stack_push(dstack, &new_frame, true) != 0) {
          ret = ERR_MEM_FAIL;
          goto err;
        }
        depth++;
        prev_child_of[depth - 1] = 0xFFFFFFFF; /* reset for new level */
      }

      /* pop completed parents */
      while (!stack_empty(dstack)) {
        __decode_frame_t cur_frame;

        stack_peek(dstack, &cur_frame);

        if (cur_frame.remaining != 0)
          break;
        prev_child_of[depth - 1] = 0xFFFFFFFF; /* reset */
        stack_pop(dstack, NULL);
        depth--;
      }
    }
  }

  stack_destroy(dstack);

  iter->flat.cursor = 0;
  return ERR_SUCCESS;

err:
  if (dstack)
    stack_destroy(dstack);

  zt_free(iter->flat.nodes);
  iter->flat.nodes = NULL;

  if (iter->flat.str_arena) {
    arena_destroy(iter->flat.str_arena);
    iter->flat.str_arena = NULL;
  }

  if (iter->flat.index) {
    zt_map_iterate(iter->flat.index, map_key_free_cb, NULL);
    zt_map_free(iter->flat.index);
    iter->flat.index = NULL;
  }

  if (iter->mtx_init) {
    uv_mutex_destroy(&iter->mtx);
    iter->mtx_init = false;
  }

  return ret;
}

err_t fs_iter_import(fs_iter_t *iter, const uint8_t *buf, size_t len) {
  if (!iter || !buf)
    return ERR_NULL_PTR;

  return decode_iter(iter, buf, len);
}
