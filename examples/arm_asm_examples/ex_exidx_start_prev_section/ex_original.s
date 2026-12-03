# Same as ex_exidx_start_end, but __exidx_start is defined here, at the end
# of .ARM.extab (the section preceding .ARM.exidx), instead of by the linker.
# This mimics older GNU ld (e.g., binutils 2.30), which assigns
# __exidx_start to the section preceding .ARM.exidx.
#
# ddisasm must treat __exidx_start as the start of .ARM.exidx, not as an
# "End" symbol of .ARM.extab, so the GOT entry is symbolized with it.

    .syntax unified
    .arch armv7-a
    .arm

    .text
    .align 2
    .global main
    .type main, %function
main:
    .fnstart
    push {r4, r5, r6, lr}
    .save {r4, r5, r6, lr}

    ldr r6, .L_got_base
.L_pic:
    add r6, pc, r6

    ldr r4, .L_got_exidx_start
    ldr r4, [r6, r4]
    ldr r5, .L_got_exidx_end
    ldr r5, [r6, r5]

    # Valid table: size >= 0 (may be empty) and a multiple of 8-byte entries.
    subs r0, r5, r4
    blt .L_fail
    tst r0, #7
    bne .L_fail

    adr r0, .L_ok_msg
    bl puts
    mov r0, #0
    pop {r4, r5, r6, pc}

.L_fail:
    adr r0, .L_fail_msg
    bl puts
    mov r0, #1
    pop {r4, r5, r6, pc}

    .align 2
.L_got_base:
    .word _GLOBAL_OFFSET_TABLE_ - (.L_pic + 8)
.L_got_exidx_start:
    # Must be printed as __exidx_start(GOT); a label inside .ARM.exidx is
    # undefined when that section is not printed.
    .word __exidx_start(GOT)
.L_got_exidx_end:
    .word __exidx_end(GOT)
.L_ok_msg:
    .asciz "exidx OK"
.L_fail_msg:
    .asciz "exidx FAIL"
    .align 2
    .fnend
    .size main, .-main

    # .ARM.extab immediately precedes .ARM.exidx, and both are 4-byte
    # aligned, so its end is the start of .ARM.exidx.
    .section .ARM.extab,"a",%progbits
    .align 2
    .word 0
    .hidden __exidx_start
__exidx_start:

    .section .note.GNU-stack,"",%progbits
