/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RURI_LSPOSED_EL2_S2_OVERLAY_H
#define RURI_LSPOSED_EL2_S2_OVERLAY_H

#include "el2_arch.h"

#define S2_PAGE_SIZE            4096ULL
#define S2_PAGE_MASK            (~0xFFFULL)
#define S2_ENTRIES_PER_PAGE     512U
#define S2_DESC_VALID           1ULL
#define S2_DESC_BLOCK           1ULL
#define S2_DESC_TABLE_OR_PAGE   3ULL
#define S2_XN_MASK              (3ULL << 53)
#define S2_XN_ALL               (2ULL << 53)
#define S2_OVERLAY_VMID         1ULL
#define S2_MAX_PRIVATE_TABLES   64U

struct el2_s2_leaf {
    bool   active;
    bool   temp_relax_xn;
    __u16  xn_refcount;
    __u64  ipa_page;
    __u64 *pte_ptr;
    __u64  orig_pte;
};

struct el2_s2_overlay {
    bool   initialized;
    __u32  ia_bits;
    __u32  start_level;
    __u32  root_pages;
    __u64  vmid0_root_pa;
    __u64  host_vttbr_el2;
    __u64 *vmid1_root_va;
    __u64  vmid1_root_pa;
    __u32  private_count;
    __u32  active_xn_pages;
    __u64  private_tables[S2_MAX_PRIVATE_TABLES];
    struct el2_s2_leaf leaves[RURI_LSP_MAX_S2_LEAVES];
};

static inline __u64 el2_s2_vmid1_vttbr(const struct el2_s2_overlay *s2)
{
    return (S2_OVERLAY_VMID << 48) | (s2->vmid1_root_pa & EL2_TTBR_BADDR_MASK);
}

static inline __u64 el2_s2_leaf_effective_pte(const struct el2_s2_leaf *lf)
{
    __u64 pte = lf->orig_pte;
    if (!lf->temp_relax_xn && lf->xn_refcount > 0U)
        pte = (pte & ~S2_XN_MASK) | S2_XN_ALL;
    return pte;
}

static bool el2_s2_is_private_table(const struct el2_s2_overlay *s2, __u64 table_pa)
{
    for (__u32 i = 0; i < s2->private_count; ++i) {
        if (s2->private_tables[i] == table_pa)
            return true;
    }
    return false;
}

static void el2_s2_record_private(struct el2_s2_overlay *s2, __u64 table_pa)
{
    if (s2->private_count < S2_MAX_PRIVATE_TABLES)
        s2->private_tables[s2->private_count++] = table_pa;
}

static __u32 el2_s2_compute_root_pages(__u32 ia_bits, __u32 start_level)
{
    __u32 shift = (start_level == 0U) ? 39U : ((start_level == 1U) ? 30U : 21U);
    __u32 idx_bits;
    if (start_level > 2U || ia_bits <= shift)
        return 0U;
    idx_bits = ia_bits - shift;
    if (idx_bits <= 9U)
        return 1U;
    if (idx_bits - 9U > 4U)
        return 0U;
    return 1U << (idx_bits - 9U);
}

static __u32 el2_s2_level_index(const struct el2_s2_overlay *s2, __u64 ipa, __u32 level)
{
    __u32 shift = (level == 0U) ? 39U : ((level == 1U) ? 30U : ((level == 2U) ? 21U : 12U));
    __u64 mask = (level == s2->start_level)
        ? ((__u64)(s2->root_pages * S2_ENTRIES_PER_PAGE) - 1ULL)
        : 0x1FFULL;
    return (__u32)((ipa >> shift) & mask);
}

static bool el2_s2_init(struct el2_s2_overlay *s2,
                        const struct rurihv_el2_mod_api *api,
                        __u64 vmid0_vttbr,
                        __u32 start_level,
                        __u32 ia_bits)
{
    __u32 root_pages = el2_s2_compute_root_pages(ia_bits, start_level);
    __u64 cnp_bit = vmid0_vttbr & 1ULL;
    __u64 vmid0_pa = vmid0_vttbr & EL2_PTE_OA_MASK;
    __u64 align_mask;
    __u64 *vmid0_va;
    __u64 *root_va = NULL;
    __u64 root_pa = 0ULL;

    el2_memzero(s2, sizeof(*s2));
    if (!api || root_pages == 0U || vmid0_pa == 0ULL)
        return false;

    align_mask = ((__u64)root_pages * S2_PAGE_SIZE) - 1ULL;
    if ((vmid0_pa & align_mask) != 0ULL)
        return false;

    vmid0_va = (__u64 *)api->pa_to_hyp_va(vmid0_pa);
    if (!vmid0_va)
        return false;

    if (!api->alloc_s2_pages(root_pages, &root_va, &root_pa) || !root_va)
        return false;
    if ((root_pa & align_mask) != 0ULL)
        return false;

    for (__u32 i = 0; i < root_pages * S2_ENTRIES_PER_PAGE; ++i)
        root_va[i] = vmid0_va[i];

    s2->initialized = true;
    s2->ia_bits = ia_bits;
    s2->start_level = start_level;
    s2->root_pages = root_pages;
    s2->vmid0_root_pa = vmid0_pa;
    s2->host_vttbr_el2 = (vmid0_vttbr & 0xFFFF000000000000ULL) | vmid0_pa | cnp_bit;
    s2->vmid1_root_va = root_va;
    s2->vmid1_root_pa = root_pa;

    for (__u32 p = 0; p < root_pages; ++p)
        el2_s2_record_private(s2, root_pa + (__u64)p * S2_PAGE_SIZE);
    return true;
}

static void el2_s2_sync_roots_from_vmid0(struct el2_s2_overlay *s2,
                                         const struct rurihv_el2_mod_api *api)
{
    __u64 *v0_va;
    __u32 total;
    if (!s2->initialized || !s2->vmid1_root_va || !api)
        return;
    v0_va = (__u64 *)api->pa_to_hyp_va(s2->vmid0_root_pa);
    if (!v0_va)
        return;
    total = s2->root_pages * S2_ENTRIES_PER_PAGE;
    for (__u32 idx = 0; idx < total; ++idx) {
        __u64 cur_v1 = *(volatile __u64 *)&s2->vmid1_root_va[idx];
        bool is_priv = ((cur_v1 & S2_DESC_VALID) != 0ULL) &&
                       ((cur_v1 & 3ULL) == S2_DESC_TABLE_OR_PAGE) &&
                       el2_s2_is_private_table(s2, cur_v1 & EL2_PTE_OA_MASK);
        if (!is_priv) {
            __u64 cur_v0 = *(volatile __u64 *)&v0_va[idx];
            if (cur_v1 != cur_v0)
                *(volatile __u64 *)&s2->vmid1_root_va[idx] = cur_v0;
        }
    }
}

static bool el2_s2_sync_ipa_from_vmid0(struct el2_s2_overlay *s2,
                                       const struct rurihv_el2_mod_api *api,
                                       __u64 ipa)
{
    __u64 *v0_va, *v1_va;
    __u32 level;

    if (!s2->initialized || !s2->vmid1_root_va || !api)
        return false;
    if (s2->ia_bits < 64U && (ipa >> s2->ia_bits) != 0ULL)
        return false;

    v0_va = (__u64 *)api->pa_to_hyp_va(s2->vmid0_root_pa);
    v1_va = s2->vmid1_root_va;
    if (!v0_va)
        return false;

    level = s2->start_level;
    while (level <= 3U) {
        __u32 idx = el2_s2_level_index(s2, ipa, level);
        __u64 v0_desc = *(volatile __u64 *)&v0_va[idx];
        __u64 v1_desc;

        if ((v0_desc & S2_DESC_VALID) == 0ULL)
            return false;
        v1_desc = *(volatile __u64 *)&v1_va[idx];

        if (level == 3U) {
            __u64 ipa_page = ipa & S2_PAGE_MASK;
            bool guarded = false, changed = false;
            for (__u32 m = 0; m < RURI_LSP_MAX_S2_LEAVES; ++m) {
                if (s2->leaves[m].active && s2->leaves[m].ipa_page == ipa_page) {
                    __u64 eff;
                    s2->leaves[m].orig_pte = v0_desc;
                    eff = el2_s2_leaf_effective_pte(&s2->leaves[m]);
                    if (v1_desc != eff) {
                        *(volatile __u64 *)&v1_va[idx] = eff;
                        changed = true;
                    }
                    guarded = true;
                    break;
                }
            }
            if (!guarded && v1_desc != v0_desc) {
                *(volatile __u64 *)&v1_va[idx] = v0_desc;
                changed = true;
            }
#if defined(__aarch64__)
            if (changed)
                el2_flush_s2_tlb_ipa_vmid1(el2_s2_vmid1_vttbr(s2), ipa_page);
#endif
            return true;
        }

        if ((v1_desc & S2_DESC_VALID) == 0ULL) {
            *(volatile __u64 *)&v1_va[idx] = v0_desc;
#if defined(__aarch64__)
            el2_flush_s2_tlb_ipa_vmid1(el2_s2_vmid1_vttbr(s2), ipa & S2_PAGE_MASK);
#endif
            return true;
        }

        if ((v1_desc & 3ULL) == S2_DESC_TABLE_OR_PAGE) {
            __u64 v1_child_pa = v1_desc & EL2_PTE_OA_MASK;
            __u64 *next_v1_va;
            if (!el2_s2_is_private_table(s2, v1_child_pa)) {
                if (v1_desc != v0_desc) {
                    *(volatile __u64 *)&v1_va[idx] = v0_desc;
#if defined(__aarch64__)
                    el2_flush_s2_tlb_ipa_vmid1(el2_s2_vmid1_vttbr(s2), ipa & S2_PAGE_MASK);
#endif
                }
                return true;
            }
            next_v1_va = (__u64 *)api->pa_to_hyp_va(v1_child_pa);
            if (!next_v1_va)
                return false;
            if ((v0_desc & 3ULL) == S2_DESC_TABLE_OR_PAGE) {
                __u64 *next_v0_va = (__u64 *)api->pa_to_hyp_va(v0_desc & EL2_PTE_OA_MASK);
                if (!next_v0_va)
                    return false;
                v0_va = next_v0_va;
                v1_va = next_v1_va;
                level++;
                continue;
            }
            if ((v0_desc & 3ULL) == S2_DESC_BLOCK && (level == 1U || level == 2U)) {
                __u32 next_level = level + 1U;
                __u32 next_idx = el2_s2_level_index(s2, ipa, next_level);
                __u64 cur_child = *(volatile __u64 *)&next_v1_va[next_idx];
                if ((cur_child & S2_DESC_VALID) == 0ULL) {
                    __u64 attrs = v0_desc & ~EL2_PTE_OA_MASK & ~3ULL;
                    __u64 synth = (next_level == 2U)
                        ? ((ipa & 0x0000FFFFFE00000ULL) | attrs | S2_DESC_BLOCK)
                        : ((ipa & S2_PAGE_MASK) | attrs | S2_DESC_TABLE_OR_PAGE);
                    *(volatile __u64 *)&next_v1_va[next_idx] = synth;
#if defined(__aarch64__)
                    el2_flush_s2_tlb_ipa_vmid1(el2_s2_vmid1_vttbr(s2), ipa & S2_PAGE_MASK);
#endif
                }
                return true;
            }
        }
        return false;
    }
    return false;
}

static __u64 *el2_s2_ensure_private_l3(struct el2_s2_overlay *s2,
                                       const struct rurihv_el2_mod_api *api,
                                       __u64 ipa)
{
    __u64 *table_va;
    __u32 level;

    if (!s2->initialized || !s2->vmid1_root_va || !api)
        return NULL;
    if (s2->ia_bits < 64U && (ipa >> s2->ia_bits) != 0ULL)
        return NULL;

    el2_s2_sync_roots_from_vmid0(s2, api);
    (void)el2_s2_sync_ipa_from_vmid0(s2, api, ipa);

    table_va = s2->vmid1_root_va;
    level = s2->start_level;

    while (level < 3U) {
        __u32 idx = el2_s2_level_index(s2, ipa, level);
        __u64 desc = *(volatile __u64 *)&table_va[idx];
        __u64 dtype;

        if ((desc & S2_DESC_VALID) == 0ULL)
            return NULL;
        dtype = desc & 3ULL;

        if (dtype == S2_DESC_TABLE_OR_PAGE) {
            __u64 child_pa = desc & EL2_PTE_OA_MASK;
            if (el2_s2_is_private_table(s2, child_pa)) {
                table_va = (__u64 *)api->pa_to_hyp_va(child_pa);
                if (!table_va)
                    return NULL;
            } else {
                __u64 *shared_va = (__u64 *)api->pa_to_hyp_va(child_pa);
                __u64 *cloned_va = NULL;
                __u64 cloned_pa = 0ULL;
                if (!shared_va || !api->alloc_s2_pages(1U, &cloned_va, &cloned_pa) || !cloned_va)
                    return NULL;
                for (__u32 i = 0; i < S2_ENTRIES_PER_PAGE; ++i)
                    cloned_va[i] = shared_va[i];
                el2_s2_record_private(s2, cloned_pa);
                *(volatile __u64 *)&table_va[idx] = (desc & ~EL2_PTE_OA_MASK) | (cloned_pa & EL2_PTE_OA_MASK);
                table_va = cloned_va;
            }
            level++;
        } else if (dtype == S2_DESC_BLOCK && level == 2U) {
            __u64 *l3_va = NULL;
            __u64 l3_pa = 0ULL;
            __u64 base_pa = desc & 0x0000FFFFFFE00000ULL;
            __u64 attrs = desc & ~EL2_PTE_OA_MASK & ~3ULL;
            if (!api->alloc_s2_pages(1U, &l3_va, &l3_pa) || !l3_va)
                return NULL;
            for (__u32 p = 0; p < S2_ENTRIES_PER_PAGE; ++p) {
                __u64 page_pa = base_pa + (__u64)p * S2_PAGE_SIZE;
                l3_va[p] = attrs | (page_pa & EL2_PTE_OA_MASK) | S2_DESC_TABLE_OR_PAGE;
            }
            el2_s2_record_private(s2, l3_pa);
            *(volatile __u64 *)&table_va[idx] = (l3_pa & EL2_PTE_OA_MASK) | S2_DESC_TABLE_OR_PAGE;
#if defined(__aarch64__)
            el2_flush_s2_tlb_ipa_vmid1(el2_s2_vmid1_vttbr(s2), base_pa);
#endif
            table_va = l3_va;
            level++;
        } else if (dtype == S2_DESC_BLOCK && level == 1U) {
            __u64 *l2_va = NULL;
            __u64 l2_pa = 0ULL;
            __u64 base_pa = desc & 0x0000FFFFC0000000ULL;
            __u64 attrs = desc & ~EL2_PTE_OA_MASK & ~3ULL;
            if (!api->alloc_s2_pages(1U, &l2_va, &l2_pa) || !l2_va)
                return NULL;
            for (__u32 m = 0; m < S2_ENTRIES_PER_PAGE; ++m) {
                __u64 b2m_pa = base_pa + (__u64)m * (512ULL * S2_PAGE_SIZE);
                l2_va[m] = attrs | (b2m_pa & EL2_PTE_OA_MASK) | S2_DESC_BLOCK;
            }
            el2_s2_record_private(s2, l2_pa);
            *(volatile __u64 *)&table_va[idx] = (l2_pa & EL2_PTE_OA_MASK) | S2_DESC_TABLE_OR_PAGE;
#if defined(__aarch64__)
            el2_flush_s2_tlb_ipa_vmid1(el2_s2_vmid1_vttbr(s2), base_pa);
#endif
            table_va = l2_va;
            level++;
        } else {
            return NULL;
        }
    }

    return &table_va[el2_s2_level_index(s2, ipa, 3U)];
}

static bool el2_s2_add_page_xn(struct el2_s2_overlay *s2,
                               const struct rurihv_el2_mod_api *api,
                               __u64 ipa)
{
    __u64 ipa_page = ipa & S2_PAGE_MASK;
    int free_idx = -1;
    __u64 *pte_ptr;
    __u64 cur_pte;

    if (!s2->initialized)
        return false;

    for (__u32 i = 0; i < RURI_LSP_MAX_S2_LEAVES; ++i) {
        if (s2->leaves[i].active && s2->leaves[i].ipa_page == ipa_page) {
            s2->leaves[i].xn_refcount++;
            if (s2->leaves[i].xn_refcount == 1U) {
                s2->active_xn_pages++;
                *(volatile __u64 *)s2->leaves[i].pte_ptr = el2_s2_leaf_effective_pte(&s2->leaves[i]);
#if defined(__aarch64__)
                el2_flush_s2_tlb_ipa_vmid1(el2_s2_vmid1_vttbr(s2), ipa_page);
#endif
            }
            return true;
        }
        if (!s2->leaves[i].active && free_idx < 0)
            free_idx = (int)i;
    }

    if (free_idx < 0)
        return false;

    pte_ptr = el2_s2_ensure_private_l3(s2, api, ipa_page);
    if (!pte_ptr)
        return false;
    cur_pte = *(volatile __u64 *)pte_ptr;
    if ((cur_pte & S2_DESC_VALID) == 0ULL)
        return false;

    s2->leaves[free_idx].active = true;
    s2->leaves[free_idx].temp_relax_xn = false;
    s2->leaves[free_idx].xn_refcount = 1U;
    s2->leaves[free_idx].ipa_page = ipa_page;
    s2->leaves[free_idx].pte_ptr = pte_ptr;
    s2->leaves[free_idx].orig_pte = cur_pte;
    s2->active_xn_pages++;

    *(volatile __u64 *)pte_ptr = el2_s2_leaf_effective_pte(&s2->leaves[free_idx]);
#if defined(__aarch64__)
    el2_flush_s2_tlb_ipa_vmid1(el2_s2_vmid1_vttbr(s2), ipa_page);
#endif
    return true;
}

static void el2_s2_remove_page_xn(struct el2_s2_overlay *s2, __u64 ipa)
{
    __u64 ipa_page = ipa & S2_PAGE_MASK;
    if (!s2->initialized)
        return;
    for (__u32 i = 0; i < RURI_LSP_MAX_S2_LEAVES; ++i) {
        if (s2->leaves[i].active && s2->leaves[i].ipa_page == ipa_page) {
            if (s2->leaves[i].xn_refcount > 0U) {
                s2->leaves[i].xn_refcount--;
                if (s2->leaves[i].xn_refcount == 0U) {
                    if (s2->active_xn_pages > 0U)
                        s2->active_xn_pages--;
                    s2->leaves[i].temp_relax_xn = false;
                    *(volatile __u64 *)s2->leaves[i].pte_ptr = s2->leaves[i].orig_pte;
                    s2->leaves[i].active = false;
#if defined(__aarch64__)
                    el2_flush_s2_tlb_ipa_vmid1(el2_s2_vmid1_vttbr(s2), ipa_page);
#endif
                }
            }
            return;
        }
    }
}

static bool el2_s2_is_page_xn(const struct el2_s2_overlay *s2, __u64 ipa)
{
    __u64 ipa_page = ipa & S2_PAGE_MASK;
    if (!s2->initialized)
        return false;
    for (__u32 i = 0; i < RURI_LSP_MAX_S2_LEAVES; ++i) {
        if (s2->leaves[i].active &&
            s2->leaves[i].ipa_page == ipa_page &&
            s2->leaves[i].xn_refcount > 0U)
            return true;
    }
    return false;
}

static bool el2_s2_set_temp_relax_xn(struct el2_s2_overlay *s2, __u64 ipa, bool relax)
{
    __u64 ipa_page = ipa & S2_PAGE_MASK;
    if (!s2->initialized)
        return false;
    for (__u32 i = 0; i < RURI_LSP_MAX_S2_LEAVES; ++i) {
        if (s2->leaves[i].active && s2->leaves[i].ipa_page == ipa_page) {
            if (s2->leaves[i].temp_relax_xn != relax) {
                s2->leaves[i].temp_relax_xn = relax;
                *(volatile __u64 *)s2->leaves[i].pte_ptr = el2_s2_leaf_effective_pte(&s2->leaves[i]);
#if defined(__aarch64__)
                el2_flush_s2_tlb_ipa_vmid1(el2_s2_vmid1_vttbr(s2), ipa_page);
#endif
            }
            return true;
        }
    }
    return false;
}

#endif /* RURI_LSPOSED_EL2_S2_OVERLAY_H */
