#!/bin/zsh
# Generate See's built-in type libraries (.seetil) now instead of on first use.
#
#   Scripts/build-type-libraries.sh            # fill the cache (~/Library/Caches/See/TypeLibraries)
#   Scripts/build-type-libraries.sh out/       # also write one .seetil per library into out/
#   Scripts/build-type-libraries.sh out/ libc kernel32
#
# The macOS libraries are generated from the SDK installed on this Mac (xcrun --show-sdk-path);
# Apple's headers are not redistributed, so do not commit the generated macOS .seetil files.
# Linux glibc and Windows API libraries come from declarations written for See
# (Sources/SeeTypes/TypeLibrarySources+*.swift).
set -euo pipefail
ROOT=${0:A:h:h}
cd "$ROOT"
swift build -c release --product see
SEE="$(swift build -c release --show-bin-path)/see"
args=(til prebuild)
if (( $# > 0 )); then
  mkdir -p "$1"
  args+=(--out "$1")
  shift
fi
for lib in "$@"; do args+=(--library "$lib"); done
"$SEE" "${args[@]}"
