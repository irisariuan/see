#!/bin/zsh
# Compile SLEIGH processor specs to .sla with the native C++ compiler (no Java) and stage
# them, with their .ldefs/.opinion/.pspec/.cspec, as SeeSleigh resources.
#
# Every processor directory under Processors/ is staged, and every .sla its .ldefs names is
# compiled from the matching .slaspec. Pass processor names to limit the run (e.g. `MIPS ARM`).
# Sources are Ghidra 12.2 (Ghidra/Processors/*/data/languages, Apache-2.0); see docs/processors.md.
set -euo pipefail
ROOT=${0:A:h:h}
cd "$ROOT"
swift build -c release --product sleighc
SLEIGHC="$(swift build -c release --show-bin-path)/sleighc"
OUT="$ROOT/Sources/SeeSleigh/Processors"
procs=("$@")
if (( ${#procs} == 0 )); then procs=(${(f)"$(ls "$ROOT/Processors")"}); fi
for proc in $procs; do
  src="$ROOT/Processors/$proc/languages"
  [[ -d $src ]] || { echo "no such processor: $proc" >&2; exit 1 }
  dst="$OUT/$proc/languages"
  mkdir -p "$dst"
  for f in "$src"/*.ldefs(N) "$src"/*.opinion(N) "$src"/*.pspec(N) "$src"/*.cspec(N); do cp "$f" "$dst"/; done
  for sla in ${(u)${(f)"$(grep -ho 'slafile="[^"]*"' "$src"/*.ldefs | sed 's/slafile="\(.*\)\.sla"/\1/')"}}; do
    if [[ ! -f "$dst/$sla.sla" || "$src/$sla.slaspec" -nt "$dst/$sla.sla" ]]; then
      echo "sleighc $proc/$sla"
      (cd "$src" && "$SLEIGHC" "$sla.slaspec" "$dst/$sla.sla")
    fi
  done
done
echo "SLEIGH specs staged in $OUT ($(du -sh "$OUT" | cut -f1))"
