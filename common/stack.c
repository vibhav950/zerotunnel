#include "common/stack.h"
#include "common/defines.h"

dyn_stack_t *stack_new(size_t nitems, size_t item_size, float growth_factor) {
  dyn_stack_t *stack = zt_calloc(1, sizeof(dyn_stack_t));
  if (!stack)
    return NULL;

  stack->data = zt_calloc(nitems, item_size);
  if (!stack->data) {
    zt_free(stack);
    return NULL;
  }

  stack->nitems = nitems;
  stack->item_size = item_size;
  stack->growth_factor = growth_factor;

  return stack;
}

static int ATTRIBUTE_NONNULL(1) stack_grow(dyn_stack_t *stack) {
  size_t nitems = (size_t)(stack->nitems * stack->growth_factor) + 1;

  size_t new_size = nitems * stack->item_size;
  if (unlikely(new_size <= stack->nitems * stack->item_size))
    return -1; /* overflow */

  void *data = zt_realloc(stack->data, new_size);
  if (unlikely(!data))
    return -1;

  stack->data = data;
  stack->nitems = nitems;

  return 0;
}

int stack_push(dyn_stack_t *stack, void *item, bool allow_resize) {
  if (unlikely(!stack || !item))
    return -1;

  if (stack->top >= stack->nitems) {
    if (!allow_resize)
      return -1;

    if (unlikely(stack_grow(stack) != 0))
      return -1;
  }

  memcpy((char *)stack->data + (stack->top * stack->item_size), item,
         stack->item_size);

  stack->top++;

  return 0;
}

int stack_pop(dyn_stack_t *stack, void *out) {
  if (unlikely(!stack || stack->top == 0))
    return -1;

  if (likely(out))
    memcpy(out, (char *)stack->data + ((stack->top - 1) * stack->item_size),
           stack->item_size);

  stack->top--;

  return 0;
}

int stack_peek(dyn_stack_t *stack, void *out) {
  if (unlikely(!stack || !out || stack->top == 0))
    return -1;

  memcpy(out, (char *)stack->data + ((stack->top - 1) * stack->item_size),
         stack->item_size);

  return 0;
}

void *stack_peek_ptr(dyn_stack_t *stack) {
  if (unlikely(!stack || stack->top == 0))
    return NULL;

  return (char *)stack->data + ((stack->top - 1) * stack->item_size);
}

void stack_destroy(dyn_stack_t *stack) {
  if (unlikely(!stack))
    return;

  zt_free(stack->data);
  zt_free(stack);
}
