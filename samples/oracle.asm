.code
PUBLIC combine
combine PROC
    mov rax, rcx
    add rax, rdx
    xor rax, r8
    sub rax, r9
    ret
combine ENDP

PUBLIC choose
choose PROC
    mov rax, rcx
    cmp rcx, rdx
    jge short win
    mov rax, r8
    jmp short done
win:
    mov rax, r9
done:
    ret
choose ENDP

PUBLIC repeat_sum
repeat_sum PROC
    mov rax, 0
    and ecx, 15
    jz short sum_done
sum_next:
    add rax, rdx
    dec ecx
    jne short sum_next
sum_done:
    ret
repeat_sum ENDP

PUBLIC flag_bits
flag_bits PROC
    mov rax, rcx
    add rax, rdx
    setb al
    seto ah
    movzx eax, ax
    and eax, 0101h
    ret
flag_bits ENDP

PUBLIC stack_widths
stack_widths PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov [rsp+16], rcx
    mov rax, [rsp+16]
    mov ah, dl
    movsx rax, al
    add rax, r8
    add rsp, 28h
    ret
stack_widths ENDP

PUBLIC sse_mix
sse_mix PROC
    movq xmm0, rcx
    movq xmm1, rdx
    movdqa xmm2, xmm0
    pxor xmm0, xmm1
    movq xmm1, r8
    pand xmm0, xmm1
    por xmm0, xmm2
    movq rax, xmm0
    add rax, r9
    ret
sse_mix ENDP

PUBLIC unsupported_call
unsupported_call PROC
    call combine
    ret
unsupported_call ENDP
END
