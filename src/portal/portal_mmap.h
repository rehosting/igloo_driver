#ifndef IGLOO_PORTAL_MMAP_H
#define IGLOO_PORTAL_MMAP_H

#include <linux/fs.h>
#include <linux/mm.h>

static inline pgprot_t igloo_mmap_phys_pgprot(pgprot_t prot)
{
#if defined(CONFIG_ARM64)
    /*
     * arm64 maps pgprot_noncached() as device memory. User-space string and
     * runtime helpers may issue unaligned accesses into mmap()ed pseudo-files,
     * and device mappings fault on those accesses before QEMU sees the MMIO.
     */
    return pgprot_writecombine(prot);
#else
    return pgprot_noncached(prot);
#endif
}

/*
 * Staging buffer for copying between a pseudofile's modeled read/write and its
 * shmem backing. Each buffer is one modeled call on the host.
 *
 * The mmap length is guest-controlled, so it can't be one buffer of any length:
 * that fails on 32-bit kernels (vmalloc space can be as little as ~128 MB). But
 * a model that ignores the offset only works with a single call, so mappings up
 * to MAX (a framebuffer, say) get one buffer of the whole length when the
 * memory is there. Longer ones, or a failed allocation, use MIN at a time.
 */
#define IGLOO_SHM_STAGE_MIN (1024 * 1024)
#define IGLOO_SHM_STAGE_MAX (16 * 1024 * 1024)

/* Shmem backing of a pseudofile's mmap(); the owner's shm_lock protects it. */
struct igloo_shm {
    struct file *file;  /* NULL until the first mmap() */
    loff_t len;         /* filled from the model, and written back, up to here */
    bool eof;           /* the model's data ended before len */
};

/*
 * @mmap_size below is the device's size as the host sent it, 0 if the host does
 * not know it (or is too old to say). Without a size nothing is checked, and
 * mappings behave as they did before the field existed.
 */
int igloo_mmap_check(struct vm_area_struct *vma, uint64_t mmap_size);
int igloo_mmap_phys(struct vm_area_struct *vma, uint64_t phys_addr, uint64_t mmap_size);
int igloo_shm_prepare(struct file *file, struct vm_area_struct *vma, const char *name,
                      uint64_t mmap_size, struct igloo_shm *shm);
int igloo_shm_mmap(struct vm_area_struct *vma, struct file *shm_file, uint64_t mmap_size);
void igloo_shm_flush(struct file *file, struct igloo_shm *shm);

#endif
