/**
 * zerotunnel - Secure P2P file tunneling project
 * Copyright (C) 2026 zerotunnel contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * ==============================================
 *
 * arena.c - Memory arena implementation
 */

#include "common/arena.h"
#include "common/defines.h"

// clang-format off

struct mem_block {
  size_t remaining;       // free memory in this block
  char *mem;              // backing store for this block
  struct mem_block *next; // linked list of arena blocks
};

struct mem_arena_st {
  size_t
    block_size,
    block_align;

  struct mem_block
    *blocks,
    *last;
};

// clang-format on

mem_arena_t *arena_new(size_t block_size, size_t block_align) {
  mem_arena_t *arena;

  if (!block_size)
    block_size = MEM_ARENA_DEFAULT_BLOCK_SIZE;

  if (!block_align)
    block_align = MEM_ARENA_DEFAULT_BLOCK_ALIGNMENT;
  else if (block_align & (block_align - 1)) // power of 2
    return NULL;

  arena = zt_calloc(1, sizeof(mem_arena_t));
  if (!arena)
    return NULL;

  arena->block_size = block_size;
  arena->block_align = block_align;

  struct mem_block *first = zt_calloc(1, sizeof(struct mem_block));
  if (!first) {
    zt_free(arena);
    return NULL;
  }

  first->mem = zt_aligned_alloc(block_align, block_size);
  if (!first->mem) {
    zt_free(first);
    zt_free(arena);
    return NULL;
  }

  memset(first->mem, 0, block_size);

  first->remaining = block_size;
  first->next = NULL;

  arena->blocks = first;
  arena->last = first;

  return arena;
}

void arena_destroy(void *arena) {
  struct mem_block *b, *next;

  if (!arena)
    return;

  for (b = ((mem_arena_t *)arena)->blocks; b; b = next) {
    next = b->next;
    zt_free(b->mem);
    zt_free(b);
  }

  zt_free(arena);
}

void *arena_alloc_bytes(mem_arena_t *arena, size_t bytes) {
  struct mem_block *b;
  void *ret;

  if (!arena || !bytes)
    return NULL;

  if (bytes > arena->block_size)
    return NULL;

  b = arena->blocks;
  while (b && b->remaining < bytes)
    b = b->next;

  if (!b) {
    b = zt_calloc(1, sizeof(struct mem_block));
    if (!b)
      return NULL;

    b->mem = zt_aligned_alloc(arena->block_align, arena->block_size);
    if (!b->mem) {
      zt_free(b);
      return NULL;
    }

    memset(b->mem, 0, arena->block_size);

    b->remaining = arena->block_size;
    b->next = NULL;

    ((struct mem_block *)arena->last)->next = b;
    arena->last = b;
  }

  ret = b->mem + (arena->block_size - b->remaining);
  b->remaining -= bytes;

  return ret;
}

void *arena_alloc_cstr(mem_arena_t *arena, const char *str) {
  size_t len = strlen(str) + 1;

  char *mem = arena_alloc_bytes(arena, len);
  if (!mem)
    return NULL;

  memcpy(mem, str, len);

  return mem;
}
