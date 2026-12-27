// Replacement for libtermux-auth.so (upstream is GPL-3.0, which is
// incompatible with this project's GPL-2.0-only license).
//
// sshd-auth calls termux_auth(user, password) to check a password during
// SSH password authentication (Termux's OpenSSH patch replaces the shadow
// lookup with this call).  This implementation accepts the password when
// its FNV-1a 64-bit hash matches the 16 lowercase hex characters stored in
// /data/local/tmp/d/etc/pw (root-only, written by the app).  The password
// itself is never stored on the device in clear text.
    .text
    .p2align 2
    .global termux_auth
    .type termux_auth, %function
termux_auth:
    stp x29, x30, [sp, #-128]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    mov x19, x1                 // x1 = password (x0 = user, ignored)
    cbz x19, .Lfail

    // fd = openat(AT_FDCWD, "/data/local/tmp/d/etc/pw", O_RDONLY)
    mov x0, #-100
    adrp x1, .Lpw_path
    add x1, x1, :lo12:.Lpw_path
    mov x2, #0
    mov x3, #0
    mov x8, #56
    svc #0
    tbnz x0, #63, .Lfail
    mov x20, x0

    // n = read(fd, sp + 48, 32)
    mov x0, x20
    add x1, sp, #48
    mov x2, #32
    mov x8, #63
    svc #0
    mov x21, x0

    // close(fd)
    mov x0, x20
    mov x8, #57
    svc #0

    cmp x21, #16
    b.lt .Lfail

    // FNV-1a 64-bit over password bytes
    movz x2, #0x2325
    movk x2, #0x8422, lsl #16
    movk x2, #0x9ce4, lsl #32
    movk x2, #0xcbf2, lsl #48   // offset basis 0xcbf29ce484222325
    movz x3, #0x01b3
    movk x3, #0x0100, lsl #32   // prime 0x100000001b3
    mov x4, x19
.Lhash:
    ldrb w5, [x4], #1
    cbz w5, .Lhex
    eor x2, x2, x5
    mul x2, x2, x3
    b .Lhash

    // format hash as 16 lowercase hex chars at sp + 80
.Lhex:
    add x6, sp, #96
    mov x7, #16
    adrp x9, .Lhexdig
    add x9, x9, :lo12:.Lhexdig
.Lhexloop:
    sub x6, x6, #1
    and x8, x2, #0xf
    add x10, x9, x8
    ldrb w8, [x10]
    strb w8, [x6]
    lsr x2, x2, #4
    subs x7, x7, #1
    b.ne .Lhexloop

    // compare 16 chars: file contents (sp + 48) vs computed hex (sp + 80)
    add x9, sp, #48
    add x10, sp, #80
    mov x7, #16
.Lcmp:
    ldrb w8, [x9], #1
    ldrb w11, [x10], #1
    cmp w8, w11
    b.ne .Lfail
    subs x7, x7, #1
    b.ne .Lcmp
    mov w0, #1
    b .Lout

.Lfail:
    mov w0, #0
.Lout:
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #128
    ret
    .size termux_auth, .-termux_auth

    .global termux_passwd_hash
    .type termux_passwd_hash, %function
termux_passwd_hash:
    mov x0, #0
    ret
    .size termux_passwd_hash, .-termux_passwd_hash

    .global termux_change_passwd
    .type termux_change_passwd, %function
termux_change_passwd:
    mov w0, #0
    ret
    .size termux_change_passwd, .-termux_change_passwd

    .global termux_remove_passwd
    .type termux_remove_passwd, %function
termux_remove_passwd:
    mov w0, #0
    ret
    .size termux_remove_passwd, .-termux_remove_passwd

    .section .rodata
.Lpw_path:
    .asciz "/data/local/tmp/d/etc/pw"
.Lhexdig:
    .ascii "0123456789abcdef"
