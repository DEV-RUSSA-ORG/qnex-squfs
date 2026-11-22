; МИНЕРАЛ — SHA-256 compress core (NASM x86-64, System V AMD64)
; void sha256_compress(uint32_t *state /*rdi*/, const uint8_t *block /*rsi*/)
; Одна итерация сжатия 64-байтного блока. К сообщению добавляет не изменяет
; состояние без финального сложения — суммирование выполняет вызывающий (C++).

BITS 64
default rel

section .rodata
align 64
K:
    dd 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5
    dd 0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5
    dd 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3
    dd 0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174
    dd 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc
    dd 0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da
    dd 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7
    dd 0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967
    dd 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13
    dd 0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85
    dd 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3
    dd 0xd192e819,0xd6990624,0xf40e3585,0x106aa070
    dd 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5
    dd 0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3
    dd 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208
    dd 0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2

section .text
global sha256_compress:function

%macro ROUND 1
    mov eax, r12d
    ror eax, 6
    mov ecx, r12d
    ror ecx, 11
    xor eax, ecx
    mov ecx, r12d
    ror ecx, 25
    xor eax, ecx            ; S1(e)
    mov ecx, r12d
    and ecx, r13d           ; e&f
    mov edx, r12d
    not edx
    and edx, r14d           ; ~e&g
    xor ecx, edx            ; ch
    add eax, ecx
    add eax, r15d           ; h
    add eax, [rel K + (%1)*4]
    add eax, [rsp + (%1)*4] ; t1
    mov ecx, ebx
    ror ecx, 2
    mov edx, ebx
    ror edx, 13
    xor ecx, edx
    mov edx, ebx
    ror edx, 22
    xor ecx, edx            ; S0(a)
    mov edx, ebx
    and edx, ebp
    mov r8d, ebx
    and r8d, r9d
    xor edx, r8d
    mov r8d, ebp
    and r8d, r9d
    xor edx, r8d            ; maj
    add ecx, edx            ; t2
    mov r15d, r14d          ; h=g
    mov r14d, r13d          ; g=f
    mov r13d, r12d          ; f=e
    add edi, eax
    mov r12d, edi           ; e=d+t1
    mov edi, r9d            ; d=c
    mov r9d, ebp            ; c=b
    mov ebp, ebx            ; b=a
    lea ebx, [eax + ecx]    ; a=t1+t2
%endmacro

sha256_compress:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 264            ; w[0..63] + saved rdi (rsp: 264 -> 16-выравнивание)
    mov [rsp + 256], rdi
    ; a..h
    mov ebx,  [rdi+0]
    mov ebp,  [rdi+4]
    mov r9d,  [rdi+8]
    mov r12d, [rdi+16]
    mov r13d, [rdi+20]
    mov r14d, [rdi+24]
    mov r15d, [rdi+28]
    mov edi,  [rdi+12]
    ; w[0..15] = bswap(block)
%assign i 0
%rep 16
    mov eax, [rsi + i*4]
    bswap eax
    mov [rsp + i*4], eax
%assign i i+1
%endrep
    ; w[16..63]
%assign i 16
%rep 48
    mov eax, [rsp + (i-15)*4]
    mov edx, eax
    ror edx, 7
    mov ecx, eax
    ror ecx, 18
    xor edx, ecx
    shr eax, 3
    xor edx, eax            ; s0
    mov eax, [rsp + (i-2)*4]
    mov ecx, eax
    ror ecx, 17
    mov r8d, eax
    ror r8d, 19
    xor ecx, r8d
    shr eax, 10
    xor ecx, eax            ; s1
    mov eax, [rsp + (i-16)*4]
    add eax, [rsp + (i-7)*4]
    add eax, edx
    add eax, ecx
    mov [rsp + i*4], eax
%assign i i+1
%endrep
%assign i 0
%rep 64
    ROUND i
%assign i i+1
%endrep
    ; сложить с state (d спасаем до восстановления rdi)
    mov ecx, edi
    mov rdi, [rsp + 256]
    add [rdi+0],  ebx
    add [rdi+4],  ebp
    add [rdi+8],  r9d
    add [rdi+12], ecx
    add [rdi+16], r12d
    add [rdi+20], r13d
    add [rdi+24], r14d
    add [rdi+28], r15d
    add rsp, 264
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
