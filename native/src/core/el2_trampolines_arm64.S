/* SPDX-License-Identifier: GPL-2.0-only */
#if defined(__aarch64__)

.text
.align 4

.macro EMIT_STUB prefix, idx
    .global \prefix\()_\idx
    .type \prefix\()_\idx, %function
\prefix\()_\idx:
    bti c
    brk #(0x5200 + \idx)
    ret
.endm

.macro EMIT_STUB_PACIA prefix, idx
    .global \prefix\()_\idx
    .type \prefix\()_\idx, %function
\prefix\()_\idx:
    bti c
    paciasp
    brk #(0x5200 + \idx)
    ret
.endm

.macro EMIT_STUB_PACIB prefix, idx
    .global \prefix\()_\idx
    .type \prefix\()_\idx, %function
\prefix\()_\idx:
    bti c
    pacibsp
    brk #(0x5200 + \idx)
    ret
.endm

.altmacro
.macro EMIT_ALL_64 macro_name, prefix
    .set i, 0
    .rept 64
        EMIT_64_ONE \macro_name, \prefix, %i
        .set i, i + 1
    .endr
.endm

.macro EMIT_64_ONE macro_name, prefix, num
    \macro_name \prefix, \num
.endm

EMIT_ALL_64 EMIT_STUB, ruri_tramp_gen
EMIT_ALL_64 EMIT_STUB_PACIA, ruri_tramp_pacia
EMIT_ALL_64 EMIT_STUB_PACIB, ruri_tramp_pacib

.global ruri_el2_hcall_asm
.type ruri_el2_hcall_asm, %function
ruri_el2_hcall_asm:
    bti c
    mov x6, x2
    mov x7, x3
    brk #0x51F0
    ret

.data
.align 3
.macro EMIT_PTR_TABLE table_name, prefix
    .global \table_name
\table_name:
    .set i, 0
    .rept 64
        EMIT_PTR_ONE \prefix, %i
        .set i, i + 1
    .endr
.endm

.macro EMIT_PTR_ONE prefix, num
    .quad \prefix\()_\num
.endm

EMIT_PTR_TABLE g_ruri_tramp_gen_tbl, ruri_tramp_gen
EMIT_PTR_TABLE g_ruri_tramp_pacia_tbl, ruri_tramp_pacia
EMIT_PTR_TABLE g_ruri_tramp_pacib_tbl, ruri_tramp_pacib

#endif
