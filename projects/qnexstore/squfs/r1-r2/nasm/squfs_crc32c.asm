; SPDX-License-Identifier: GPL-3.0
; SQUFS ЭТАП 6 (stage6): CRC32C hot paths (canon C.2.1 — NASM for all
; speed-critical primitives). SSE4.2 `crc32` instruction forms.
;
; squfs_crc32c_1way(data, len) -> eax          full CRC (init/xorout inside)
; squfs_crc32c_seg4_raw(data, len, init, out)  one contiguous segment, raw
;                                              register (no xorout): the
;                                              4-way driver folds segments
;                                              with GF(2) shift tables built
;                                              and verified at accel init.

BITS 64
default rel

global squfs_crc32c_1way:function
global squfs_crc32c_seg4_raw:function

section .text

; uint32_t squfs_crc32c_1way(const void* rdi, size_t rsi)
squfs_crc32c_1way:
    mov     rax, 0xffffffff
.loop8:
    cmp     rsi, 8
    jb      .tail4
    crc32   rax, qword [rdi]
    add     rdi, 8
    sub     rsi, 8
    jmp     .loop8
.tail4:
    cmp     rsi, 4
    jb      .tail1
    crc32   eax, dword [rdi]
    add     rdi, 4
    sub     rsi, 4
.tail1:
    cmp     rsi, 1
    jb      .done
    crc32   eax, byte [rdi]
    add     rdi, 1
    sub     rsi, 1
    jmp     .tail1
.done:
    xor     eax, 0xffffffff
    ret

; void squfs_crc32c_seg4_raw(const uint8_t* rdi, size_t rsi,
;                            uint32_t edx /*init*/, uint32_t* rcx /*out*/)
; len is NOT required to be a multiple of 8: the tail is handled with the
; dword/byte forms. The out register is the raw (pre-xorout) value.
squfs_crc32c_seg4_raw:
    mov     rax, rdx
.loop8:
    cmp     rsi, 8
    jb      .tail4
    crc32   rax, qword [rdi]
    add     rdi, 8
    sub     rsi, 8
    jmp     .loop8
.tail4:
    cmp     rsi, 4
    jb      .tail1
    crc32   eax, dword [rdi]
    add     rdi, 4
    sub     rsi, 4
.tail1:
    cmp     rsi, 1
    jb      .done
    crc32   eax, byte [rdi]
    add     rdi, 1
    sub     rsi, 1
    jmp     .tail1
.done:
    mov     [rcx], eax
    ret
section .note.GNU-stack noalloc noexec nowrite progbits
