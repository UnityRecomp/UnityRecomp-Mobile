; urm_invoke(fn, const In* in, Out* out): call an original x86-64 function with
; RCX/RDX/R8/R9, XMM0-3 and 8 stack arguments from `in`; store RAX/RDX/XMM0/XMM1.
; In:  gpr[4] @0, xmm[4][2] @32, stack[8] @96      Out: rax @0, rdx @8, xmm0 @16, xmm1 @32
.code
urm_invoke PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 60h
    .allocstack 60h
    .endprolog
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov rax, [rsi+96]
    mov [rsp+20h], rax
    mov rax, [rsi+104]
    mov [rsp+28h], rax
    mov rax, [rsi+112]
    mov [rsp+30h], rax
    mov rax, [rsi+120]
    mov [rsp+38h], rax
    mov rax, [rsi+128]
    mov [rsp+40h], rax
    mov rax, [rsi+136]
    mov [rsp+48h], rax
    mov rax, [rsi+144]
    mov [rsp+50h], rax
    mov rax, [rsi+152]
    mov [rsp+58h], rax
    movdqu xmm0, xmmword ptr [rsi+32]
    movdqu xmm1, xmmword ptr [rsi+48]
    movdqu xmm2, xmmword ptr [rsi+64]
    movdqu xmm3, xmmword ptr [rsi+80]
    mov rcx, [rsi]
    mov rdx, [rsi+8]
    mov r8, [rsi+16]
    mov r9, [rsi+24]
    call rbx
    mov [rdi], rax
    mov [rdi+8], rdx
    movdqu xmmword ptr [rdi+16], xmm0
    movdqu xmmword ptr [rdi+32], xmm1
    add rsp, 60h
    pop rdi
    pop rsi
    pop rbx
    ret
urm_invoke ENDP
END
