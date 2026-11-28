import sys,re
data=open('app.js',encoding='utf-8',errors='replace').read()
pat=sys.argv[1]; before=int(sys.argv[2]); after=int(sys.argv[3]); maxn=int(sys.argv[4]) if len(sys.argv)>4 else 3
for i,m in enumerate(re.finditer(re.escape(pat),data)):
    if i>=maxn: break
    s=max(0,m.start()-before); e=min(len(data),m.end()+after)
    print(f"--- match {i} at {m.start()} ---")
    print(data[s:e].replace('\\n','\n'))
    print()
