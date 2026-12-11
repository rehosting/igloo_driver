# Auto-generated trampoline generator for portal
#
# Emits the trampoline count and one PORTAL_TRAMP_FN(<hex id>) per
# trampoline. portal_tramp_stubs.S defines PORTAL_TRAMP_FN as an asm stub
# before including the output; portal_tramp.c includes it for the count only.
# This script knows nothing about how a trampoline reaches the host.
import sys

COUNT = int(sys.argv[1]) if len(sys.argv) > 1 else 8192

print("// Auto-generated trampoline functions\n")
print("#define PORTAL_TRAMPOLINE_COUNT {0}\n".format(COUNT))

print("#ifdef PORTAL_TRAMP_FN")
for i in range(COUNT):
    print(f"PORTAL_TRAMP_FN({i:x})")
print("#endif")

