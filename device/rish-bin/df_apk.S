// 内嵌已签名的 DirtyFrag-root.apk，编译工作目录为仓库根目录
    .section .rodata
    .global df_apk_start
    .global df_apk_end
    .balign 4
df_apk_start:
    .incbin "exploit/DirtyFrag-root.apk"
df_apk_end:
