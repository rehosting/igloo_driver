# Auto-generated trampoline generator for portal
#
# Emits the trampoline count, one PORTAL_TRAMP_FN(<hex id>) per trampoline,
# and (for the probe-based fallback only) the table of their addresses.
# The includer defines PORTAL_TRAMP_FN before including the output:
# portal_tramp_stubs.S as an asm stub (direct trampolines), portal_tramp.c as
# an empty C function (probe-based fallback). This script knows nothing about
# how a trampoline reaches the host.
import sys

COUNT = int(sys.argv[1]) if len(sys.argv) > 1 else 8192

print("// Auto-generated trampoline functions\n")
print("#define PORTAL_TRAMPOLINE_COUNT {0}\n".format(COUNT))

print("#ifdef PORTAL_TRAMP_FN")
for i in range(COUNT):
    print(f"PORTAL_TRAMP_FN({i:x})")
print("#endif")

print("\n#if !defined(PORTAL_TRAMP_DIRECT) && !defined(__ASSEMBLY__)")
print("static void *const portal_tramp_table[{0}] = {{".format(COUNT))
for i in range(COUNT):
    print(f"    (void *)portal_tramp_fn_{i:x},")
print("};")
print("#endif")
