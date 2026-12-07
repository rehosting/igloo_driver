# Auto-generated trampoline generator for portal
#
# Emits one PORTAL_TRAMP_FN(<hex id>) per trampoline and the table of their
# addresses. portal_tramp.c defines PORTAL_TRAMP_FN (what a trampoline's body
# is) before including the output, so this script knows nothing about how a
# trampoline reaches the host.
import sys

COUNT = int(sys.argv[1]) if len(sys.argv) > 1 else 8192

print("// Auto-generated trampoline functions\n")
print("#define PORTAL_TRAMPOLINE_COUNT {0}\n".format(COUNT))

for i in range(COUNT):
    print(f"PORTAL_TRAMP_FN({i:x})")

print("\nstatic void *const portal_tramp_table[{0}] = {{".format(COUNT))
for i in range(COUNT):
    print(f"    (void *)portal_tramp_fn_{i:x},")
print("};")
