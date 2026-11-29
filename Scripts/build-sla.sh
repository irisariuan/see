#!/bin/zsh
# Compile SLEIGH processor specs to .sla with the native C++ compiler (no Java) and stage
# them, with their .ldefs/.pspec/.cspec, as SeeSleigh resources.
set -euo pipefail
ROOT=${0:A:h:h}
cd "$ROOT"
swift build -c release --product sleighc
SLEIGHC="$(swift build -c release --show-bin-path)/sleighc"
OUT="$ROOT/Sources/SeeSleigh/Processors"
# processor -> slaspec basenames to compile
typeset -A SPECS=(
  AARCH64 "AARCH64 AARCH64_AppleSilicon"
  x86     "x86-64 x86"
  ARM     "ARM8_le"
)
for proc in ${(k)SPECS}; do
  src="$ROOT/Processors/$proc/languages"
  dst="$OUT/$proc/languages"
  mkdir -p "$dst"
  cp "$src"/*.ldefs "$src"/*.pspec "$src"/*.cspec "$dst"/ 2>/dev/null || true
  for spec in ${=SPECS[$proc]}; do
    if [[ ! -f "$dst/$spec.sla" || "$src/$spec.slaspec" -nt "$dst/$spec.sla" ]]; then
      echo "sleighc $proc/$spec"
      (cd "$src" && "$SLEIGHC" "$spec.slaspec" "$dst/$spec.sla")
    fi
  done
done
echo "SLEIGH specs staged in $OUT"
