//Cluster EU management
#ifndef CLUSTER_H
#define CLUSTER_H


#define CLUSTER_SPM_BASE_ADDR 0x50000000
#define CLUSTER_SPM_END_ADDR (CLUSTER_SPM_BASE_ADDR + 0x20000)

#define ARCHI_CLUSTER_PERIPHERALS_GLOBAL_ADDR 0x50200000
#define ARCHI_EU_OFFSET                       0x00000800
#define EU_SW_EVENTS_AREA_BASE                0x0600
#define EU_CORE_TRIGG_SW_EVENT                0x00

#define CLUSTER_TARGET_EVENT(event)           (event << 2)
#define CLUSTER_TARGET_CORE                   0x0
#define CLUSTER_TARGET_CORE_MASK              (1 << CLUSTER_TARGET_CORE)


#define IDMA_EVENT                           0x0
#define EOC_EVENT                            0x1
#define MESSAGE_RECEIVED_EVENT               0x5

//Cluster EU utility functions
static inline uint32_t eu_evt_trig_cluster_addr(int event){
  return ARCHI_CLUSTER_PERIPHERALS_GLOBAL_ADDR + ARCHI_EU_OFFSET + EU_SW_EVENTS_AREA_BASE + EU_CORE_TRIGG_SW_EVENT + (event << 2);
}


#endif //CLUSTER_H