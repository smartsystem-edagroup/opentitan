# Copyright (c) 2022 ETH Zurich and University of Bologna
# Licensed under the Solderpad Hardware License, Version 0.51.

load("//rules:opentitan.bzl", "OPENTITAN_CPU", "opentitan_ram_binary")
load("//rules:exclude_files.bzl", "exclude_files")
load("//rules:linker.bzl", "ld_library")
load(
    "//rules:opentitan_test.bzl",
    "manual_test",
    "opentitan_functest",
)
load("//rules:cross_platform.bzl", "dual_cc_library", "dual_inputs")
load("@rules_pkg//pkg:mappings.bzl", "pkg_files")

package(default_visibility = ["//visibility:public"])

cc_library(
    name = "pulp-runtime",

    srcs = [],

    hdrs = glob(["include/**/*.h"]),


    includes = [
        ".",       
        "include"
    ],

    testonly = True,

    copts = [
        "-DPULP_CHIP_STR=\"pulpissimo\"",
    ],



)
