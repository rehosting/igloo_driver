/*
 * Host-ABI enums that no compiled code uses any more, kept in igloo.ko's DWARF.
 *
 * Penguin reads its hypercall constants out of this module's ISF
 * (pyplugins/hyper/consts.py) and asserts that each enum it lists is present.
 * hyperfs_ops and hyperfs_file_ops used to arrive with the hyperfs filesystem,
 * which is gone; this unit carries them so the ISF still satisfies that
 * contract. -fno-eliminate-unused-debug-types (Makefile) makes the compiler
 * emit enums that nothing references.
 *
 * portal/portal_abi.h holds the portal contract values Penguin reads by name
 * (errnos, the pseudofile ABI version, event bits). Some of
 * those types are used only through their constants, so they are pulled in
 * here as well.
 */
#include "hyperfs/hyperfs_consts.h"
#include "portal/portal_abi.h"
#include "portal/igloo_ring.h"
