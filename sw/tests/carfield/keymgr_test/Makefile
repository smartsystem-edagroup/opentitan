# Copyright lowRISC contributors.
# Licensed under the Apache License, Version 2.0, see LICENSE for details.
# SPDX-License-Identifier: Apache-2.0
#
# Generate a baremetal application

# Name of the program $(PROGRAM).c will be added as a source file
PROGRAM = keymgr_test
PROGRAM_DIR := $(shell dirname $(realpath $(lastword $(MAKEFILE_LIST))))
# Any extra source files to include in the build. Use the upper case .S
# extension for assembly files

OPENTITAN_ROOT := $(abspath $(PROGRAM_DIR)/../../../..)

utils_dir = $(PROGRAM_DIR)/inc/
directories = drivers/inc drivers/src string_lib/inc string_lib/src 
#EXTRA_SRCS = $(foreach d, $(directories), -I$(utils_dir)$d)

INCS += -I$(OPENTITAN_ROOT)

EXTRA_SRCS += \
  $(OPENTITAN_ROOT)/hw/top_earlgrey/sw/autogen/top_earlgrey.c \
  $(OPENTITAN_ROOT)/sw/device/lib/arch/device_sim_verilator.c \
  $(OPENTITAN_ROOT)/sw/device/lib/runtime/otbn.c \
  $(OPENTITAN_ROOT)/sw/device/lib/base/mmio.c \
  $(OPENTITAN_ROOT)/sw/device/lib/base/math.c \
  $(OPENTITAN_ROOT)/sw/device/lib/base/bitfield.c \
  $(OPENTITAN_ROOT)/sw/device/lib/base/memory.c \
  $(OPENTITAN_ROOT)/sw/device/lib/base/math_builtins.c \
  $(OPENTITAN_ROOT)/sw/device/lib/base/status.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/dif_base.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/autogen/dif_otbn_autogen.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/dif_otbn.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/dif_csrng.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/dif_uart.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/dif_keymgr.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/dif_kmac.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/dif_otp_ctrl.c \ 
  $(OPENTITAN_ROOT)/sw/device/lib/dif/autogen/dif_uart_autogen.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/autogen/dif_csrng_autogen.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/autogen/dif_edn_autogen.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/autogen/dif_entropy_src_autogen.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/dif_csrng_shared.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/dif_edn.c \
  $(OPENTITAN_ROOT)/sw/device/lib/dif/dif_entropy_src.c \
  $(OPENTITAN_ROOT)/sw/device/lib/runtime/ibex.c \
  $(OPENTITAN_ROOT)/sw/device/lib/runtime/print.c \
  $(OPENTITAN_ROOT)/sw/device/lib/runtime/hart.c \
  $(OPENTITAN_ROOT)/sw/device/silicon_creator/rom/uart.c \
  $(OPENTITAN_ROOT)/sw/device/silicon_creator/rom/string_lib.c \
  $(OPENTITAN_ROOT)/sw/device/lib/testing/test_framework/status.c \
  $(OPENTITAN_ROOT)/sw/device/lib/testing/test_framework/ottf_main.c \
  $(OPENTITAN_ROOT)/sw/device/lib/testing/keymgr_testutils.c \
  $(OPENTITAN_ROOT)/sw/device/lib/testing/kmac_testutils.c \ 
  $(OPENTITAN_ROOT)/sw/device/lib/testing/rstmgr_testutils.c \ 
  $(OPENTITAN_ROOT)/sw/device/lib/runtime/log.c \
  $(OPENTITAN_ROOT)/sw/device/lib/runtime/print.c \
  $(OPENTITAN_ROOT)/sw/device/lib/testing/entropy_testutils.c 
  #$(OPENTITAN_ROOT)/sw/device/lib/runtime/log.c 
  #$(OPENTITAN_ROOT)/sw/device/lib/testing/status.c 
  #$(OPENTITAN_ROOT)/sw/device/lib/base/math_bm.c 
  #$(OPENTITAN_ROOT)/sw/device/lib/runtime/log.c 



# ------ OTBN accelerator BEGIN ------
OTBN_BUILD := $(OPENTITAN_ROOT)/hw/ip/otbn/util/otbn_build.py
OTBN_BUILD_DIR := otbn_bin
APP := rsa

OTBN_SRCS := $(OPENTITAN_ROOT)/sw/otbn/crypto/rsa.s $(OPENTITAN_ROOT)/sw/otbn/crypto/modexp.s
OTBN_EMBED := $(OTBN_BUILD_DIR)/$(APP).rv32embed.a
OTBN_EMBED_O := $(OTBN_BUILD_DIR)/$(APP).rv32embed.o


$(OTBN_EMBED): $(OTBN_SRCS)
	$(OTBN_BUILD) -o $(OTBN_BUILD_DIR) --archive -n $(APP) $(OTBN_SRCS) 


#LIBS += $(OTBN_EMBED)
# ------ OTBN accelerator END ------


include ${PROGRAM_DIR}/../common/common.mk

