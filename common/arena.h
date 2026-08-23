/**
 * zerotunnel - Secure P2P file tunneling project
 * Copyright (C) 2026 zerotunnel contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * ==============================================
 *
 * arena.h - Memory arena
 */

#ifndef __ARENA_H__
#define __ARENA_H__

#include <stddef.h>

#define MEM_ARENA_DEFAULT_BLOCK_SIZE (16 * 1024)

#define MEM_ARENA_DEFAULT_BLOCK_ALIGNMENT 16

typedef struct mem_arena_st mem_arena_t;

/**
 * Initialize a new memory arena.
 *
 * \param block_size Size of a block, and max size of allocation from this
 * arena.
 * \param block_align Alignment of each block. Must be a power of 2.
 *
 * If either \p block_size or \p block_align is 0, the default values are used:
 *  - MEM_ARENA_DEFAULT_BLOCK_SIZE (16 KB)
 *  - MEM_ARENA_DEFAULT_BLOCK_ALIGNMENT (16 bytes)
 *
 * \return A pointer to a new `mem_arena_t` object, or NULL on failure.
 */
mem_arena_t *arena_new(size_t block_size, size_t block_align);

/**
 * Free all memory associated with the memory arena \p arena.
 */
void arena_destroy(void *arena);

/**
 * Allocate a memory block of size \p size from the memory arena \p arena.
 */
void *arena_alloc_bytes(mem_arena_t *arena, size_t size);

/**
 * Allocate string \p str on the memory arena \p arena.
 */
void *arena_alloc_cstr(mem_arena_t *arena, const char *str);

#endif /* __ARENA_H__ */
