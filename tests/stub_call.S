/* stub_call.S — вызов тестируемого стаба с маркерами во ВСЕХ 16 GPR.
 * void stub_call(void *entry, const uint64_t *in, uint64_t *out);
 * После возврата: out[0..15] = rax..r15 (out[4]=rsp НЕ пишется),
 * g_flags_out = rflags.
 *
 * ЖГУТ ДОЛЖЕН СОБЛЮДАТЬ ABI: callee-saved (rbx, rbp, r12-r15)
 * сохраняются на входе и восстанавливаются на выходе — иначе
 * C-код валидатора (компилятор рассчитывает на их живость после
 * call) падает на убитом указателе (урок B-2046: краш валидатора
 * на mov (%r14,%r12,8) с r14=маркер 0x5105).
 *
 * Кадр после пролога (сверху вниз):
 *   [rsp+0]  out   [rsp+8]  in    [rsp+16] entry
 *   [rsp+24] r15(исх) ... [rsp+64] rbx(исх)   — 6 callee-saved
 *   выравнивание: вход rsp≡8 (mod 16), 9 push → rsp≡0 (mod 16) ✓
 */
    .text
    .globl stub_call
stub_call:
    /* rdi=entry, rsi=in, rdx=out */
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
    push %rdx                    /* out   → [rsp+0]  */
    push %rsi                    /* in    → [rsp+8]  */
    push %rdi                    /* entry → [rsp+16] */

    /* загрузка маркеров: rax = база in (её маркер — последним) */
    mov 8(%rsp), %rax
    mov 8(%rax), %rcx            /* in[1]  */
    mov 16(%rax), %rdx           /* in[2]  */
    mov 24(%rax), %rbx           /* in[3]  */
    /* in[4] = rsp-маркер: не загружаем (rsp не тестируем)        */
    mov 40(%rax), %rbp           /* in[5]  */
    mov 48(%rax), %rsi           /* in[6]  */
    mov 56(%rax), %rdi           /* in[7]  */
    mov 64(%rax), %r8            /* in[8]  */
    mov 72(%rax), %r9            /* in[9]  */
    mov 80(%rax), %r10           /* in[10] */
    mov 88(%rax), %r11           /* in[11] */
    mov 96(%rax), %r12           /* in[12] */
    mov 104(%rax), %r13          /* in[13] */
    mov 112(%rax), %r14          /* in[14] */
    mov 120(%rax), %r15          /* in[15] */
    mov 0(%rax), %rax            /* in[0] — маркер rax, последним */

    call *0(%rsp)                /* entry: [инстр (E9→стаб)] [ret] */

    /* снимок результата: 15 GPR + flags (flags — последним,
       чтобы лежал на [rsp+0])                                    */
    push %rax                    /* [rsp+120] */
    push %rcx                    /* [rsp+112] */
    push %rdx                    /* [rsp+104] */
    push %rbx                    /* [rsp+96]  */
    push %rbp                    /* [rsp+88]  */
    push %rsi                    /* [rsp+80]  */
    push %rdi                    /* [rsp+72]  */
    push %r8                     /* [rsp+64]  */
    push %r9                     /* [rsp+56]  */
    push %r10                    /* [rsp+48]  */
    push %r11                    /* [rsp+40]  */
    push %r12                    /* [rsp+32]  */
    push %r13                    /* [rsp+24]  */
    push %r14                    /* [rsp+16]  */
    push %r15                    /* [rsp+8]   */
    pushfq                       /* [rsp+0]   */

    /* копия в out[] (out теперь на [rsp+144]) */
    mov 144(%rsp), %rdx          /* out */
    mov 120(%rsp), %rcx
    mov  %rcx, 0(%rdx)           /* out[0]  = rax  */
    mov 112(%rsp), %rcx
    mov  %rcx, 8(%rdx)           /* out[1]  = rcx  */
    mov 104(%rsp), %rcx
    mov  %rcx, 16(%rdx)          /* out[2]  = rdx  */
    mov 96(%rsp),  %rcx
    mov  %rcx, 24(%rdx)          /* out[3]  = rbx  */
    /* out[4] = rsp: не сохраняем (валидатор пропускает)          */
    mov 88(%rsp),  %rcx
    mov  %rcx, 40(%rdx)          /* out[5]  = rbp  */
    mov 80(%rsp),  %rcx
    mov  %rcx, 48(%rdx)          /* out[6]  = rsi  */
    mov 72(%rsp),  %rcx
    mov  %rcx, 56(%rdx)          /* out[7]  = rdi  */
    mov 64(%rsp),  %rcx
    mov  %rcx, 64(%rdx)          /* out[8]  = r8   */
    mov 56(%rsp),  %rcx
    mov  %rcx, 72(%rdx)          /* out[9]  = r9   */
    mov 48(%rsp),  %rcx
    mov  %rcx, 80(%rdx)          /* out[10] = r10  */
    mov 40(%rsp),  %rcx
    mov  %rcx, 88(%rdx)          /* out[11] = r11  */
    mov 32(%rsp),  %rcx
    mov  %rcx, 96(%rdx)          /* out[12] = r12  */
    mov 24(%rsp),  %rcx
    mov  %rcx, 104(%rdx)         /* out[13] = r13  */
    mov 16(%rsp),  %rcx
    mov  %rcx, 112(%rdx)         /* out[14] = r14  */
    mov 8(%rsp),   %rcx
    mov  %rcx, 120(%rdx)         /* out[15] = r15  */
    mov 0(%rsp),   %rcx
    mov  %rcx, g_flags_out(%rip) /* флаги после стаба */

    add $128, %rsp               /* снять снимок (16 × 8)      */
    add $24, %rsp                /* снять out/in/entry         */
    pop %r15                     /* восстановить callee-saved  */
    pop %r14
    pop %r13
    pop %r12
    pop %rbp
    pop %rbx
    ret
