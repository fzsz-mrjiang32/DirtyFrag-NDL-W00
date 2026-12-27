// Minimal replacement for libtermux-auth.so (upstream is GPL-3.0, which is
// incompatible with this project's GPL-2.0-only license).
// Only termux_auth() is referenced by sshd-session/sshd-auth (password auth
// path).  Password authentication is disabled in sshd_config, so this stub
// simply reports failure and never authenticates anyone.
    .text
    .global termux_auth
    .type termux_auth, %function
termux_auth:
    mov w0, #0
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
