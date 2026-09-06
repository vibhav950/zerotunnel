#ifndef __STACK_H__
#define __STACK_H__

#include <stdbool.h>
#include <stddef.h>

typedef struct dyn_stack_st {
  void *data;
  size_t top;

  size_t nitems;
  size_t item_size;
  float growth_factor;
} dyn_stack_t;

/** Check if \p stack is empty */
#define stack_empty(stack) ((bool)(!(stack) || (stack)->top == 0))

/** Number of items in \p stack */
#define stack_nitems(stack) (stack ? (stack)->top : 0)

/**
 * Create a new dynamic stack object.
 *
 * Stack is resized as `nitems_new = (size_t)(nitems * growth_factor) + 1`
 *
 * \returns A pointer to a new `dyn_stack_t` object, or NULL on failure.
 */
dyn_stack_t *stack_new(size_t nitems, size_t item_size, float growth_factor);

/**
 * Push \p item onto \p stack
 *
 * If \p allow_resize is true, the stack will be resized if it is full.
 *
 * \returns 0 on success, -1 on failure.
 */
int stack_push(dyn_stack_t *stack, void *item, bool allow_resize);

/**
 * Pop the top item from \p stack
 *
 * If not NULL, \p out will receive a copy of the popped item.
 *
 * \p out must either be NULL point to memory at least of the stack's item size.
 *
 * \returns 0 on success, -1 on failure.
 */
int stack_pop(dyn_stack_t *stack, void *out);

/**
 * Copy (peek) the top item from \p stack into memory pointed by \p out
 *
 * \p out must point to memory at least of the stack's item size.
 *
 * \returns 0 on success, -1 on failure.
 */
int stack_peek(dyn_stack_t *stack, void *out);

/**
 * Get a pointer to the top item on \p stack
 *
 * \note unsafe behaviour:
 * Unlike stack_peek(), this does not copy the item, so the returned
 * pointer is invalidated by any subsequent push()/pop(), which the
 * calling module is responsible for.
 *
 * \returns Pointer to the top item, or NULL if the stack is empty.
 */
void *stack_peek_ptr(dyn_stack_t *stack);

/**
 * Destroy \p stack and free all its associated memory
 */
void stack_destroy(dyn_stack_t *stack);

#endif // __STACK_H__
