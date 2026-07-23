/* Exact iPad11,6 23F84 sepless patches. */

#include "kpf.h"

#include <pongo.h>
#include <xnu/xnu.h>

// The two SEP functions are located by a unique instruction signature within
// their own kext's __TEXT_EXEC.__text, NOT by raw kernelcache file offsets.
// Adding a file offset to gBootArgs->virtBase is not a valid VA and lands on an
// unmapped, slide-dependent address on a real device (the flat kpf-test mmap
// hides this). Signatures below were verified to match exactly once inside each
// kext's __text and exactly once across the whole 23F84 kernelcache.

#define PACIBSP     UINT32_C(0xd503237f)
#define MOV_W0_0    UINT32_C(0x52800000)

// AppleSEPCredentialManager: acm_sep_unavailable prologue.
//   pacibsp / sub sp,sp,#0x40 / stp x20,x19,[sp,#0x20] / stp x29,x30,[sp,#0x30]
//   add x29,sp,#0x30 / adrp x19,#... / ldrb w8,[x19,#0x2fe]
#define ACM_SUB_SP  UINT32_C(0xd10103ff)

// AppleSEPManager: sep_manager_start prologue.
//   pacibsp / sub sp,sp,#0x60 / stp x26,x25 / x24,x23 / x22,x21 / x20,x19 /
//   x29,x30 / add x29,sp,#0x50 / mov x20,x1 / mov x19,x0 / movi v0.2d,#0 /
//   stp q0,q0,[x0,#0x1d0]
#define SEP_SUB_SP  UINT32_C(0xd10183ff)

static bool found_acm_sep_unavailable;
static bool found_sep_manager_start;

static void kpf_sepless_init(struct mach_header_64 *hdr, xnu_pf_range_t *cstring)
{
    (void)hdr;
    (void)cstring;
    // Fail closed on anything but the exact 23F84 T8020 kernel this build targets.
    if (gKernelVersion.darwinMajor != 25 || gKernelVersion.darwinMinor != 5 ||
        gKernelVersion.darwinRevision != 0 || gKernelVersion.xnuMajor != 12377 ||
        gKernelVersion.xnuMinor != 122 || gKernelVersion.xnuPatch != 8 ||
        gKernelVersion.xnuRun != 1 || gKernelVersion.machineConfig != 0x8020)
        panic("Sepless KPF used on unexpected kernel");
}

static bool patch_return_false(uint32_t *stream, uint32_t expected_sub,
                               bool *found, const char *name)
{
    if (stream[0] != PACIBSP || stream[1] != expected_sub)
        return false;
    if (*found)
        panic("Sepless patch matched twice: %s", name);
    *found = true;
    stream[0] = MOV_W0_0;   // mov w0, #0
    stream[1] = RET;        // ret
    puts(name);
    return true;
}

static bool kpf_acm_sep_unavailable_callback(struct xnu_pf_patch *patch,
                                             uint32_t *stream)
{
    (void)patch;
    return patch_return_false(stream, ACM_SUB_SP, &found_acm_sep_unavailable,
                              "KPF: disabled SEP credential manager");
}

static bool kpf_sep_manager_start_callback(struct xnu_pf_patch *patch,
                                           uint32_t *stream)
{
    (void)patch;
    return patch_return_false(stream, SEP_SUB_SP, &found_sep_manager_start,
                              "KPF: disabled SEP manager startup");
}

static void kpf_acm_sep_unavailable_patch(xnu_pf_patchset_t *patchset)
{
    uint64_t matches[] = {
        0xd503237f, // pacibsp
        0xd10103ff, // sub sp, sp, #0x40
        0xa9024ff4, // stp x20, x19, [sp, #0x20]
        0xa9037bfd, // stp x29, x30, [sp, #0x30]
        0x9100c3fd, // add x29, sp, #0x30
        0x90000013, // adrp x19, #... (PC-relative immediate masked out)
        0x394bfa68, // ldrb w8, [x19, #0x2fe]
    };
    uint64_t masks[] = {
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0x9f00001f, // adrp: opcode + Rd only
        0xffffffff,
    };
    xnu_pf_maskmatch(patchset, "acm_sep_unavailable", matches, masks,
                     sizeof(matches)/sizeof(matches[0]), true,
                     (void *)kpf_acm_sep_unavailable_callback);
}

static void kpf_sep_manager_start_patch(xnu_pf_patchset_t *patchset)
{
    uint64_t matches[] = {
        0xd503237f, // pacibsp
        0xd10183ff, // sub sp, sp, #0x60
        0xa90167fa, // stp x26, x25, [sp, #0x10]
        0xa9025ff8, // stp x24, x23, [sp, #0x20]
        0xa90357f6, // stp x22, x21, [sp, #0x30]
        0xa9044ff4, // stp x20, x19, [sp, #0x40]
        0xa9057bfd, // stp x29, x30, [sp, #0x50]
        0x910143fd, // add x29, sp, #0x50
        0xaa0103f4, // mov x20, x1
        0xaa0003f3, // mov x19, x0
        0x6f00e400, // movi v0.2d, #0
        0xad0e8000, // stp q0, q0, [x0, #0x1d0]
    };
    uint64_t masks[] = {
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    };
    xnu_pf_maskmatch(patchset, "sep_manager_start", matches, masks,
                     sizeof(matches)/sizeof(matches[0]), true,
                     (void *)kpf_sep_manager_start_callback);
}

static void kpf_sepless_finish(struct mach_header_64 *hdr)
{
    (void)hdr;
    if (!found_acm_sep_unavailable || !found_sep_manager_start)
        panic("Missing exact sepless patches");
}

kpf_component_t kpf_sepless =
{
    .init = kpf_sepless_init,
    .finish = kpf_sepless_finish,
    .patches =
    {
        { "com.apple.driver.AppleSEPCredentialManager", "__TEXT_EXEC", "__text",
          XNU_PF_ACCESS_32BIT, kpf_acm_sep_unavailable_patch },
        { "com.apple.driver.AppleSEPManager", "__TEXT_EXEC", "__text",
          XNU_PF_ACCESS_32BIT, kpf_sep_manager_start_patch },
        {},
    },
};

