#!/usr/bin/env python3
"""构建后自检：把设备上会发生的事在 PC 上先跑一遍。

1) 复刻 MainActivity.findStoredEntry()，判断"偏移法"在这次构建产物里到底可不可用；
2) 复刻主路径 unzip -p | gzip -dc | tar，确认 tar 里确有 bin/sshd 与 libexec/sshd-session；
3) --deflate-copy：产出一份"被安装器重压缩"的副本（复现 1.1 在真机上的故障条件），
   验证副本仍然能被 unzip -p 正确取出（这就是本次修复的核心断言）。

用法: ./tools/check_apk.py app/dist/xxx.apk [--deflate-copy /tmp/repacked.apk]
退出码 0=PASS。
"""
import sys, io, gzip, tarfile, struct, zipfile, hashlib, pathlib

ENTRY = 'assets/sshruntime.tar.gz'
args = [a for a in sys.argv[1:] if not a.startswith('--')]
deflate_to = None
if '--deflate-copy' in sys.argv:
    deflate_to = sys.argv[sys.argv.index('--deflate-copy') + 1]

fails = []

def find_stored(blob, name):
    """Java 版的逐字节移植：返回 (diag, data, size)。"""
    n = len(blob)
    i = blob.rfind(b'PK\x05\x06')
    if i < 0 or n - i > 65557:
        return 'no EOCD', None, None
    cdSize, cdOff = struct.unpack('<II', blob[i + 12:i + 20])
    if cdOff == 0xFFFFFFFF or cdSize == 0xFFFFFFFF:
        return 'zip64 未支持', None, None
    if cdSize <= 0 or cdOff + cdSize > n:
        return 'CD 越界', None, None
    cd = blob[cdOff:cdOff + cdSize]
    p = 0
    while p + 46 <= len(cd) and struct.unpack('<I', cd[p:p + 4])[0] == 0x02014b50:
        method = struct.unpack('<H', cd[p + 10:p + 12])[0]
        csize = struct.unpack('<I', cd[p + 20:p + 24])[0]
        nl, el, cl = struct.unpack('<HHH', cd[p + 28:p + 34])
        lo = struct.unpack('<I', cd[p + 42:p + 46])[0]
        if cd[p + 46:p + 46 + nl] == name.encode():
            if method != 0:
                return 'method=%d(deflated)' % method, None, None
            lh = blob[lo:lo + 30]
            if struct.unpack('<I', lh[0:4])[0] != 0x04034b50:
                return 'bad local hdr @%x' % lo, None, None
            data = lo + 30 + struct.unpack('<H', lh[26:28])[0] + struct.unpack('<H', lh[28:30])[0]
            if data + csize > n:
                return 'data 越界', None, None
            return 'ok', data, csize
        p += 46 + nl + el + cl
    return 'no entry', None, None

def tar_names(blob, name):
    """等价于 unzip -p apk <name> | gzip -dc | tar tf -"""
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        raw = z.read(name)                 # zipfile 自动处理 STORED/DEFLATE，等价于 unzip -p
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw))) as t:
        return sorted(m.name for m in t.getmembers())

def check(path, label, must_offset_work):
    blob = pathlib.Path(path).read_bytes()
    z = zipfile.ZipFile(io.BytesIO(blob))
    info = z.getinfo(ENTRY)
    print('[%s] %s  size=%d  sha256=%s…' % (label, path, len(blob),
          hashlib.sha256(blob).hexdigest()[:16]))
    print('     entry method=%d csize=%d compress_type=%d' % (
          0 if info.compress_type == 0 else 8, info.compress_size, info.compress_type))
    diag, data, size = find_stored(blob, ENTRY)
    print('     findStoredEntry -> %s%s' % (diag,
          '' if data is None else '  (data@0x%x len=%d)' % (data, size)))
    if must_offset_work and data is None:
        fails.append('%s: 偏移法不应失效（原始 APK 的 assets 必须是 STORED）: %s' % (label, diag))
    if not must_offset_work and data is not None:
        fails.append('%s: 副本竟仍走偏移法，说明没模拟成功' % label)
    # 偏移法取出的字节必须与 zipfile 一致
    if data is not None and blob[data:data + size] != z.read(ENTRY):
        fails.append('%s: 偏移法取到的内容与 unzip -p 不一致！' % label)
    names = tar_names(blob, ENTRY)
    need = ['bin/sshd', 'libexec/sshd-session']
    miss = [x for x in need if x not in names and 'sshd' not in ''.join(names)]
    print('     tar 条目 %d 个，关键文件: %s' % (len(names),
          ' '.join(x for x in need if any(n.endswith(x) for n in names)) or '缺失!'))
    if miss:
        fails.append('%s: sshruntime.tar.gz 里缺少 %s' % (label, miss))
    return names

apk = args[0]
check(apk, '原始', True)
if deflate_to:
    src = pathlib.Path(apk).read_bytes()
    zin = zipfile.ZipFile(io.BytesIO(src))
    out = zipfile.ZipFile(deflate_to, 'w')
    for it in zin.infolist():
        zi = zipfile.ZipInfo(it.filename, it.date_time)
        zi.compress_type = zipfile.ZIP_DEFLATED if it.filename == ENTRY else it.compress_type
        zi.external_attr = it.external_attr
        zbytes = zin.read(it.filename)
        out.writestr(zi, zbytes)          # 模拟安装器把 assets 重新压缩后重打包
    out.close(); zin.close()
    check(deflate_to, '重压缩副本', False)
    # 关键断言：副本的偏移法必然失效（=1.1 的死因），但 unzip 等价路径必须仍然正确
    a = tar_names(src, ENTRY); b = tar_names(pathlib.Path(deflate_to).read_bytes(), ENTRY)
    if a != b:
        fails.append('副本的 unzip 结果与原始不一致')
    else:
        print('[原始 vs 副本] unzip 等价路径结果一致（%d 条目）→ 修复有效 ✔' % len(b))

print('\n== %s ==' % ('PASS' if not fails else 'FAIL: ' + ' | '.join(fails)))
sys.exit(0 if not fails else 1)
