#!/usr/bin/env sh
set -e

REGTOOL=./regtool.py
OUTDIR=../sw/tests/carfield/common

mkdir -p "$OUTDIR"

while read -r hjson outfile; do
  echo "Generating $outfile from $hjson"
  "$REGTOOL" -D "$hjson" > "$OUTDIR/$outfile"
done <<EOF
../hw/ip/rv_core_ibex/data/rv_core_ibex.hjson rv_core_ibex_regs.h
EOF

#add new lines EOF... (here) ...EOF to generate more header files

echo "Done."
