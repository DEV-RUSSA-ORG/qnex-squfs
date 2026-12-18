; SPDX-License-Identifier: GPL-3.0
; SQUFS ЭТАП 6 (stage6): GF(2)-extensive hot paths for the qmem-heal and
; CAS operator paths (canon C.2.1: GF(2) pair/unpair belong to NASM).
;
;   squfs_xor_avx2 / squfs_xor_sse2 : dst[i] = a[i] ^ b[i] over an arena
;   squfs_gf2_mul64_pclmul          : 64x64 -> 128 carry-less product
;                                     (PCLMULQDQ, CPUID.1:ECX[1])
;   squfs_gf2_pair / squfs_gf2_unpair: the 512-bit GF(2) permutation of the
;                                     qmem duplet (bit i <-> bit perm[i]);
;                                     branchless bt/sbb accumulation.

BITS 64
default rel

global squfs_xor_avx2:function
global squfs_xor_sse2:function
global squfs_gf2_mul64_pclmul:function
global squfs_gf2_pair:function
global squfs_gf2_unpair:function

section .text

; void squfs_xor_avx2(uint8_t* rdi dst, const uint8_t* rsi a,
;                     const uint8_t* rdx b, size_t rcx n)
squfs_xor_avx2:
    cmp     rcx, 32
    jb      .tail8
.loop32:
    vmovdqu ymm0, [rsi]
    vpxor   ymm0, ymm0, [rdx]
    vmovdqu [rdi], ymm0
    add     rsi, 32
    add     rdx, 32
    add     rdi, 32
    sub     rcx, 32
    cmp     rcx, 32
    jae     .loop32
    vzeroupper
.tail8:
    cmp     rcx, 8
    jb      .tail1
    mov     rax, [rsi]
    xor     rax, [rdx]
    mov     [rdi], rax
    add     rsi, 8
    add     rdx, 8
    add     rdi, 8
    sub     rcx, 8
    jmp     .tail8
.tail1:
    test    rcx, rcx
    jz      .done
    mov     al, [rsi]
    xor     al, [rdx]
    mov     [rdi], al
    add     rsi, 1
    add     rdx, 1
    add     rdi, 1
    sub     rcx, 1
    jmp     .tail1
.done:
    ret

; void squfs_xor_sse2(uint8_t* rdi, const uint8_t* rsi, const uint8_t* rdx, size_t rcx)
squfs_xor_sse2:
    cmp     rcx, 16
    jb      .tail8
.loop16:
    movdqu  xmm0, [rsi]
    movdqa  xmm1, [rdx]
    pxor    xmm0, xmm1
    movdqu  [rdi], xmm0
    add     rsi, 16
    add     rdx, 16
    add     rdi, 16
    sub     rcx, 16
    cmp     rcx, 16
    jae     .loop16
.tail8:
    cmp     rcx, 8
    jb      .tail1
    mov     rax, [rsi]
    xor     rax, [rdx]
    mov     [rdi], rax
    add     rsi, 8
    add     rdx, 8
    add     rdi, 8
    sub     rcx, 8
    jmp     .tail8
.tail1:
    test    rcx, rcx
    jz      .done
    mov     al, [rsi]
    xor     al, [rdx]
    mov     [rdi], al
    add     rsi, 1
    add     rdx, 1
    add     rdi, 1
    sub     rcx, 1
    jmp     .tail1
.done:
    ret

; void squfs_gf2_mul64_pclmul(uint64_t rdi a, uint64_t rsi b, uint64_t* rdx out128)
squfs_gf2_mul64_pclmul:
    movq    xmm0, rdi
    movq    xmm1, rsi
    pclmulqdq xmm0, xmm1, 0x00
    movq    [rdx], xmm0
    pshufd  xmm0, xmm0, 0x4e      ; swap 64-bit halves
    movq    [rdx+8], xmm0
    ret

; void squfs_gf2_pair(const uint8_t* rdi h1, uint8_t* rsi twin,
;                     const uint16_t* rdx perm)
; twin[perm[i]>>3] |= ((h1[i>>3] >> (i&7)) & 1) << (perm[i]&7), i = 0..511
squfs_gf2_pair:
    push    rbx
    xor     ecx, ecx              ; i
.loop:
    mov     rax, rcx
    shr     rax, 3
    movzx   r8d, byte [rdi+rax]   ; h1[i>>3]
    mov     r9d, ecx
    and     r9d, 7
    bt      r8d, r9d              ; CF = source bit
    sbb     r8d, r8d              ; r8d = 0 / 0xffffffff
    movzx   eax, word [rdx+rcx*2] ; p = perm[i]
    mov     r10d, eax
    shr     r10d, 3               ; target byte
    and     eax, 7                ; target bit
    mov     r11d, 1
    xchg    eax, ecx              ; cl = target bit; eax = i
    shl     r11d, cl
    mov     ecx, eax              ; restore i
    and     r11d, r8d             ; mask = 0 / (0xff << bit)
    or      [rsi+r10], r11b
    inc     ecx
    cmp     ecx, 512
    jb      .loop
    pop     rbx
    ret

; void squfs_gf2_unpair(const uint8_t* rdi twin, uint8_t* rsi h1,
;                       const uint16_t* rdx perm)   ; SAME table as pair
; h1[i>>3] |= ((twin[perm[i]>>3] >> (perm[i]&7)) & 1) << (i&7), i = 0..511
squfs_gf2_unpair:
    push    rbx
    xor     ecx, ecx              ; i
.loop:
    movzx   eax, word [rdx+rcx*2] ; p = inv[i]
    mov     r10d, eax
    shr     r10d, 3
    movzx   r8d, byte [rdi+r10]   ; twin[p>>3]
    and     eax, 7
    xchg    eax, ecx              ; cl = p&7; eax = i
    bt      r8d, ecx
    mov     ecx, eax              ; restore i
    sbb     r8d, r8d
    mov     eax, ecx
    and     eax, 7                ; target bit = i&7
    mov     r11d, 1
    xchg    eax, ecx
    shl     r11d, cl
    mov     ecx, eax
    and     r11d, r8d
    mov     eax, ecx
    shr     eax, 3                ; target byte = i>>3
    or      [rsi+rax], r11b
    inc     ecx
    cmp     ecx, 512
    jb      .loop
    pop     rbx
    ret
section .note.GNU-stack noalloc noexec nowrite progbits
