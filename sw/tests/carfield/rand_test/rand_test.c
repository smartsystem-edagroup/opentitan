#include <stdint.h>
#include <stddef.h>

#include "csrng_regs.h"
#include "entropy_src_regs.h"

#include "hw/top_earlgrey/sw/autogen/top_earlgrey.h"

#include "sw/device/silicon_creator/rom/uart.h"
#include "sw/device/silicon_creator/rom/string_lib.h"

#include "sw/device/lib/dif/dif_base.h"
#include "sw/device/lib/dif/dif_csrng.h"
#include "sw/device/lib/dif/dif_entropy_src.h"
#include "sw/device/lib/runtime/log.h"
#include "sw/device/lib/testing/test_framework/check.h"
#include "sw/device/lib/testing/test_framework/ottf_main.h"

#include "sw/device/lib/testing/entropy_testutils.h"
#include "sw/device/lib/testing/rv_core_ibex_testutils.h"
#include "sw/device/lib/dif/dif_rv_core_ibex.h"

#include "sw/device/lib/dif/autogen/dif_rv_core_ibex_autogen.h"

OTTF_DEFINE_TEST_CONFIG();

static dif_entropy_src_t entropy_src;
static dif_csrng_t csrng;

static dif_rv_core_ibex_t ibex;

static void init_entropy_complex(void) {
  printf("Init entropy auto mode...\r\n");
  entropy_testutils_auto_mode_init();

  printf("Init ibex rnd...\r\n");
  CHECK_DIF_OK(dif_rv_core_ibex_init(
      mmio_region_from_addr(TOP_EARLGREY_RV_CORE_IBEX_CFG_BASE_ADDR),
      &ibex));
}

static void wait_for_csrng_cmd_ready(void) {
  printf("Waiting for csrng...\r\n");
  dif_csrng_cmd_status_t status;
  do {
    CHECK_DIF_OK(dif_csrng_get_cmd_interface_status(&csrng, &status));
  } while (status.kind == kDifCsrngCmdStatusBusy);

  CHECK(status.kind == kDifCsrngCmdStatusReady,
        "CSRNG command interface error, cmd_sts=%u", status.errors);
}

static void wait_for_csrng_output_valid(void) {
  dif_csrng_output_status_t out;
  do {
    CHECK_DIF_OK(dif_csrng_get_output_status(&csrng, &out));
  } while (!out.valid_data);

  CHECK(out.fips_mode, "CSRNG output is not flagged as FIPS/CC compliant");
}

static void csrng_generate_words(uint32_t *buf, size_t words) {
  for (size_t i = 0; i < words; ++i) {
    printf("Reading rnd[%u]...\r\n", (unsigned)i);
    buf[i] = rv_core_ibex_testutils_get_rnd_data(
        &ibex, 2000000);
  }
}

int main(void) {

  astral_uart_init(50000000, 115200);

  uint32_t rnd[8];  // 8 * 4 = 32 byte

  init_entropy_complex();
  csrng_generate_words(rnd, 8);

  printf("32 bytes casuali:\r\n");
  for (size_t i = 0; i < 8; ++i) {
    printf("rnd[%u] = 0x%08x\t", (unsigned)i, rnd[i]);
  }

  asm volatile("wfi");
  return 0;
}

void external_irq_handler(void){


}