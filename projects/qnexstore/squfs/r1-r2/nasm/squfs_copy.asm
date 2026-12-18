; SPDX-License-Identifier: GPL-3.0
; SQUFS ЭТАП 6 (stage6): block-copy hot paths (canon C.2.1). Three bodies,
; one entry contract each; the accel driver picks by CPUID at init:
;   ERMS  — `rep movsb` (CPUID.7.0:EBX[9]), best on modern cores for all sizes
;   AVX2  — 32-byte vector loop (CPUID.7.0:EBX[5]) with byte tail
;   SSE2  — 16-byte vector loop (baseline on x86-64, no CPUID gate)

BITS 64
default rel

global squfs_copy_erms:function
global squfs_copy_avx2:function
global squfs_copy_sse2:function

section .text

; void squfs_copy_erms(void* rdi dst, const void* rsi src, size_t rdx n)
squfs_copy_erms:
    mov     rcx, rdx
    rep movsb
    ret

; void squfs_copy_avx2(void* rdi, const void* rsi, size_t rdx)
squfs_copy_avx2:
    cmp     rdx, 32
    jb      .tail8
.loop32:
    vmovdqu ymm0, [rsi]
    vmovdqu [rdi], ymm0
    add     rsi, 32
    add     rdi, 32
    sub     rdx, 32
    cmp     rdx, 32
    jae     .loop32
    vzeroupper
.tail8:
    cmp     rdx, 8
    jb      .tail1
    mov     rax, [rsi]
    mov     [rdi], rax
    add     rsi, 8
    add     rdi, 8
    sub     rdx, 8
    jmp     .tail8
.tail1:
    test    rdx, rdx
    jz      .done
    mov     al, [rsi]
    mov     [rdi], al
    add     rsi, 1
    add     rdi, 1
    sub     rdx, 1
    jmp     .tail1
.done:
    ret

; void squfs_copy_sse2(void* rdi, const void* rsi, size_t rdx)
squfs_copy_sse2:
    cmp     rdx, 16
    jb      .tail8
.loop16:
    movdqu  xmm0, [rsi]
    movdqu  [rdi], xmm0
    add     rsi, 16
    add     rdi, 16
    sub     rdx, 16
    cmp     rdx, 16
    jae     .loop16
.tail8:
    cmp     rdx, 8
    jb      .tail1
    mov     rax, [rsi]
    mov     [rdi], rax
    add     rsi, 8
    add     rdi, 8
    sub     rdx, 8
    jmp     .tail8
.tail1:
    test    rdx, rdx
    jz      .done
    mov     al, [rsi]
    mov     [rdi], al
    add     rsi, 1
    add     rdi, 1
    sub     rdx, 1
    jmp     .tail1
.done:
    ret
section .note.GNU-stack noalloc noexec nowrite progbits
