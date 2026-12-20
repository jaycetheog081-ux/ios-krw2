import struct, re, sys, json

def rd(d,o,n): return d[o:o+n]
def u32(d,o): return struct.unpack_from('<I',d,o)[0]
def u64(d,o): return struct.unpack_from('<Q',d,o)[0]

def segments(d):
    magic=u32(d,0); ncmds=u32(d,16); p=32; out=[]
    for _ in range(ncmds):
        cmd=u32(d,p); sz=u32(d,p+4)
        if cmd==0x19:
            name=d[p+8:p+24].rstrip(b'\0').decode('latin1')
            vm=u64(d,p+24); vs=u64(d,p+32); fo=u64(d,p+40); fs=u64(d,p+48)
            out.append((name,vm,vs,fo,fs))
        p+=sz
    return out

def kext_map(d):
    """parse __PRELINK_INFO XML plist top-level dict blocks; id -> (load_addr, size)"""
    for name,vm,vs,fo,fs in segments(d):
        if name=='__PRELINK_INFO':
            t=d[fo:fo+fs].decode('utf-8','ignore')
            i=t.find('<key>_PrelinkInfoDictionary</key>')
            out={}
            for b in re.findall(r'\n\t\t<dict>\n(.*?)\n\t\t</dict>', t[i:], re.S):
                kid=re.search(r'CFBundleIdentifier</key>\s*<string>([^<]+)</string>', b)
                la=re.search(r'_PrelinkExecutableLoadAddr</key>\s*<integer>(-?\d+)</integer>', b)
                sz=re.search(r'_PrelinkExecutableSize</key>\s*<integer>(-?\d+)</integer>', b)
                if kid and la and sz:
                    out[kid.group(1)]=(int(la.group(1))&((1<<64)-1), int(sz.group(1)))
            return out
    return {}

def kext_macho(d, load_addr):
    """returns dict segs/sections, parsed from Mach-O header located at load_addr in __PRELINK_TEXT"""
    pl=[s for s in segments(d) if s[0]=='__PRELINK_TEXT'][0]
    off=pl[3]+(load_addr-pl[1])
    magic=u32(d,off)
    if magic!=0xfeedfacf: raise Exception('bad kext magic %x at %x'%(magic,off))
    ncmds=u32(d,off+16); p=off+32
    segs=[]; sects=[]; fstarts=None
    for _ in range(ncmds):
        cmd=u32(d,p); sz=u32(d,p+4)
        if cmd==0x19:
            name=d[p+8:p+24].rstrip(b'\0').decode('latin1')
            vm=u64(d,p+24); vs=u64(d,p+32); fo=u64(d,p+40); fs=u64(d,p+48)
            segs.append((name,vm,vs,fo,fs))
            ns=u32(d,p+64); so=p+72
            for i in range(ns):
                sn=d[so:so+16].rstrip(b'\0').decode('latin1')
                segn=d[so+16:so+32].rstrip(b'\0').decode('latin1')
                addr=u64(d,so+32); size=u64(d,so+40); offset=u32(d,so+48)
                sects.append((segn,sn,addr,size,offset))
                so+=80
        elif cmd==0x26:
            fo,fs=u32(d,p+8),u32(d,p+12)
            raw=d[fo:fo+fs]; vals=[]; cur=0; i=0
            while i<len(raw):
                v=0; sh=0
                while True:
                    b=raw[i]; i+=1; v|=(b&0x7f)<<sh
                    if not (b&0x80): break
                    sh+=7
                cur+=v
                if cur: vals.append(cur)
            fstarts=vals
        p+=sz
    return dict(off=off,segs=segs,sects=sects,fstarts=fstarts)

if __name__=='__main__':
    cmd=sys.argv[1]; kc=sys.argv[2]; d=open(kc,'rb').read()
    if cmd=='list':
        km=kext_map(d)
        kws=[k.lower() for k in sys.argv[3:]]
        print('kexts',len(km))
        for k in sorted(km):
            if not kws or any(w in k.lower() for w in kws):
                print(f"{k:<58} {km[k][1]:>9}  load={km[k][0]:#x}")
    elif cmd=='sections':
        kid=sys.argv[3]; km=kext_map(d); addr,size=km[kid]
        kmo=kext_macho(d,addr)
        print(kid,'size',size,'load',hex(addr),'func_starts',len(kmo['fstarts']) if kmo['fstarts'] else None)
        for segn,sn,sa,ss,so in kmo['sects']:
            print(f"  {segn:<14} {sn:<18} addr={sa:#x} sz={ss:#x} off={so:#x}")
    elif cmd=='text':
        kid=sys.argv[3]; out=sys.argv[4]
        km=kext_map(d); addr,size=km[kid]; kmo=kext_macho(d,addr)
        sec=[s for s in kmo['sects'] if s[0]=='__TEXT_EXEC' and s[1]=='__text'][0]
        open(out,'wb').write(d[sec[4]:sec[4]+sec[3]])
        delta=sec[2]-addr
        starts=[x-delta for x in (kmo['fstarts'] or []) if x>=delta]
        open(out+'.starts','w').write('\n'.join(str(x) for x in starts)+'\n')
        print(kid,'text size',hex(sec[3]),'addr',hex(sec[2]),'load',hex(addr),'nfuncs',len(starts),'first',[hex(x) for x in starts[:3]],'last',hex(starts[-1]) if starts else None)
