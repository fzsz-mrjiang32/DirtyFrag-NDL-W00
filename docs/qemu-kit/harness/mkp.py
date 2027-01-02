import pathlib, gzip
W=pathlib.Path(".")
items=[("init",(W/"ipoc").read_bytes(),0o100755),
       ("glp",(W/"gl_poc").read_bytes(),0o100755),
       ("proc",b"",0o40755),("sys",b"",0o40755),("dev",b"",0o40755),
       ("tmp",b"",0o41777),("root",b"",0o40755),("sbin",b"",0o40755)]
def newc(name,data,mode,ino):
    nb=name.encode()+b"\x00"
    hdr=b"070701"+b"".join(b"%08X"%v for v in (ino,mode,0,0,1,0,len(data),0,0,0,0,len(nb),0))
    assert len(hdr)==110
    pad=(4-((110+len(nb))%4))%4
    return hdr+nb+b"\x00"*pad+data+b"\x00"*((4-len(data)%4)%4)
buf=bytearray()
for i,(n,d,m) in enumerate(items,1): buf+=newc(n,d,m,i)
buf+=newc("TRAILER!!!",b"",0o100644,0xFFFFFFF)
raw=bytes(buf)
pos=0; chk={}
while pos+110<=len(raw) and raw[pos:pos+6]==b"070701":
    f=[int(raw[pos+i:pos+i+8],16) for i in range(6,110,8)]
    nm=raw[pos+110:pos+110+f[11]-1].decode(); do=(pos+110+f[11]+3)&~3
    chk[nm]=raw[do:do+f[6]]; pos=do+((f[6]+3)&~3)
    if nm=="TRAILER!!!": break
for n,d,m in items: assert chk.get(n)==d,("填充错",n)
(W/"glp.cpio.gz").write_bytes(gzip.compress(raw,9))
print("OK",len(raw),sorted(chk))
