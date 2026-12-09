#!/usr/bin/env sh
set -e

REGTOOL=./regtool.py
#OUTDIR=../sw/tests/opentitan/common
OUTDIR=../sw/tests/carfield/common

mkdir -p "$OUTDIR"

while read -r hjson outfile; do
  echo "Generating $outfile from $hjson"
  "$REGTOOL" -D "$hjson" > "$OUTDIR/$outfile"
done <<EOF
../hw/ip/otbn/data/otbn.hjson otbn_regs.h
../hw/ip/csrng/data/csrng.hjson csrng_regs.h
../hw/ip/edn/data/edn.hjson edn_regs.h
../hw/ip/adc_ctrl/data/adc_ctrl.hjson adc_ctrl_regs.h
../hw/ip/entropy_src/data/entropy_src.hjson entropy_src_regs.h
../hw/ip/uart/data/uart.hjson uart_regs.h
EOF

#add new lines EOF... (here) ...EOF to generate more header files

echo "Done."
