#ifndef OT_JOB_PROTOCOL_H
#define OT_JOB_PROTOCOL_H
#include <stdint.h>

/* letter1: commands [9:0], completion event [12:10], valid [13],
 * reserved [23:14], host routing [31:24]. Keep both copies identical. */
#define OT_JOB_EVENT_SHIFT 10u
#define OT_JOB_EVENT_MASK (7u << OT_JOB_EVENT_SHIFT)
#define OT_JOB_EVENT_VALID (1u << 13)
#define OT_JOB_METADATA_MASK (OT_JOB_EVENT_MASK | OT_JOB_EVENT_VALID)
/* EU v3 software events only. 0=legacy DMA, 1=EOC, 5=debug ACK. */
#define OT_JOB_EVENTS_MASK 0xdcu
#define OT_JOB_MAX_PENDING 5u

static inline uint32_t ot_job_letter(uint32_t command, uint32_t event) {
    return (command & ~OT_JOB_METADATA_MASK) | OT_JOB_EVENT_VALID |
           ((event << OT_JOB_EVENT_SHIFT) & OT_JOB_EVENT_MASK);
}
static inline uint32_t ot_job_event(uint32_t letter) {
    return (letter & OT_JOB_EVENT_VALID) ?
           ((letter & OT_JOB_EVENT_MASK) >> OT_JOB_EVENT_SHIFT) : 0u;
}
#endif
