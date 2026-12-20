import re, difflib, sys
def load_dis(p):
    L=[]
    for ln in open(p):
        parts=ln.rstrip('\n').split('\t'); L.append((int(parts[0],16), parts[1] if len(parts)>1 else '', parts[2] if len(parts)>2 else ''))
    return L
def load_starts(p):
    return [int(x) for x in open(p) if x.strip()]
def norm_all(op):
    return re.sub(r'#-?[0-9]+','#', re.sub(r'0x[0-9a-f]+','#', op))
def funcs(D,S,textsz):
    out=[]; si=0
    for i,s in enumerate(S):
        e=S[i+1] if i+1<len(S) else textsz
        ins=[(o,m,norm_all(op)) for o,m,op in D if s<=o<e]
        out.append((s,e-s,tuple((m,op) for o,m,op in ins)))
    return out
def analyze(prefix, textszA, textszB):
    DA=load_dis(prefix.replace('@TAG@','2721')+'.txt'); DB=load_dis(prefix.replace('@TAG@','273')+'.txt')
    SA=load_starts(prefix.replace('@TAG@','2721')+'.bin.starts'); SB=load_starts(prefix.replace('@TAG@','273')+'.bin.starts')
    FA=funcs(DA,SA,textszA); FB=funcs(DB,SB,textszB)
    ma={}; mb={}
    for i,f in enumerate(FA): ma.setdefault(f[2],[]).append(i)
    for j,f in enumerate(FB): mb.setdefault(f[2],[]).append(j)
    onlyA=[i for i,f in enumerate(FA) if f[2] not in mb]
    onlyB=[j for j,f in enumerate(FB) if f[2] not in ma]
    print(prefix,'funcs',len(FA),len(FB),'common-skeleton',len(FA)-len(onlyA),'onlyA',len(onlyA),'onlyB',len(onlyB))
    used=set(); pairs=[]
    for i in onlyA:
        cand=sorted(((difflib.SequenceMatcher(None,FA[i][2],FB[j][2]).ratio(),j) for j in onlyB if j not in used), reverse=True)
        if cand and cand[0][0]>0.3:
            used.add(cand[0][1]); pairs.append((i,cand[0][1],cand[0][0]))
    for i,j,r in sorted(pairs,key=lambda x:-x[2]):
        print(f"  A#{i} @0x{FA[i][0]:x} sz {FA[i][1]:#x} ({len(FA[i][2])} ins) -> B#{j} @0x{FB[j][0]:x} sz {FB[j][1]:#x} ({len(FB[j][2])} ins) ratio {r:.3f}")
    for j in onlyB:
        if j not in used: print(f"  NEW B#{j} @0x{FB[j][0]:x} sz {FB[j][1]:#x} ({len(FB[j][2])} ins)")
    return FA,FB,pairs,DA,DB
if __name__=='__main__':
    prefix=sys.argv[1]; a=int(sys.argv[2],16); b=int(sys.argv[3],16)
    analyze(prefix,a,b)
