/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DEEPLOY_OT_ASYNC_PROTOCOL_H
#define DEEPLOY_OT_ASYNC_PROTOCOL_H
#include <stdint.h>

/* Fixed RV32 wire ABI. Shared memory must be uncached and globally addressed.
 * One cluster producer, one OT consumer; requests execute strictly in order.
 * Do not change the capacity independently in the two binaries. */
#define OT_ASYNC_DOORBELL UINT32_C(0x80000000)
#define OT_ASYNC_MAGIC UINT32_C(0x4f540001)
#define OT_ASYNC_CAPACITY 16u
typedef struct {
  uint32_t transfer_id, size, src, dst;
  uint32_t external_base;
  uint32_t src_stride, dst_stride, repetitions, size_1d, flags;
} ot_async_request_t;
typedef struct {
  uint32_t magic;
  volatile uint32_t submitted;
  volatile uint32_t completed;
  volatile uint32_t error;
  ot_async_request_t slots[OT_ASYNC_CAPACITY];
} ot_async_queue_t;

#ifndef OT_ASYNC_MEMORY_FENCE
#define OT_ASYNC_MEMORY_FENCE() __asm__ volatile("fence iorw, iorw" ::: "memory")
#endif
static inline void ot_async_fence(void) { OT_ASYNC_MEMORY_FENCE(); }

/* Returns one after executing a request, zero when idle or failed. Callback
 * return values are sticky errors: a failed request is never marked complete. */
static inline int ot_async_process_one(
    ot_async_queue_t *q, uint32_t (*execute)(const ot_async_request_t *)) {
  if (q->error) return 0;
  uint32_t sequence = q->completed;
  uint32_t submitted = q->submitted;
  ot_async_fence();
  if (q->magic != OT_ASYNC_MAGIC ||
      (uint32_t)(submitted - sequence) > OT_ASYNC_CAPACITY) {
    q->error = 1u;
    return 0;
  }
  if (sequence == submitted) return 0;
  ot_async_request_t request = q->slots[sequence % OT_ASYNC_CAPACITY];
  uint32_t error = execute(&request);
  if (error) q->error = error;
  if (q->error) return 0;
  ot_async_fence();
  q->completed = sequence + 1u;
  return 1;
}
#endif
