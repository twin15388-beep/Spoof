#!/bin/sh
# Build hwid_filter.sys WITHOUT the WDK.
#
# The WDK supplies two things: ntoskrnl.h-style declarations and ntoskrnl.lib.
# Neither is strictly needed. driver/ntddk_min.h declares exactly what the driver
# calls, and driver/ntoskrnl.def lists the same names so dlltool can generate the
# import library. The linker only ever needs names and the DLL they live in.
#
# Verified output: PE32+, Subsystem = native (1), EntryPoint = DriverEntry,
# single import DLL ntoskrnl.exe, no CRT references at all.
#
# Flags that are not optional for kernel code:
#   -mno-red-zone            the kernel does not honour the 128-byte red zone
#   -fno-stack-protector     no __security_cookie, the kernel provides none
#   -fno-asynchronous-unwind-tables   no .pdata/.xdata, no SEH in this driver
#   -nostdlib -nostartfiles  entry point is DriverEntry, not main
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../bin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

x86_64-w64-mingw32-dlltool -d "$here/ntoskrnl.def" -l "$work/libntoskrnl.a"

x86_64-w64-mingw32-gcc -c -O2 -mno-red-zone -fno-stack-protector \
    -fno-asynchronous-unwind-tables -fno-ident \
    -DHWID_BUILD_MINGW -D_KERNEL_MODE \
    -I"$here" -I"$here/../include" \
    -o "$work/hwid_filter.o" "$here/hwid_filter.c"

x86_64-w64-mingw32-gcc -nostdlib -nostartfiles \
    -Wl,--subsystem,native -Wl,--entry,DriverEntry \
    -o "$out/hwid_filter.sys" "$work/hwid_filter.o" "$work/libntoskrnl.a"

echo "built: $out/hwid_filter.sys"
x86_64-w64-mingw32-objdump -p "$out/hwid_filter.sys" | grep -E "Subsystem|DLL Name"
