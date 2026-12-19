#!/usr/bin/env python3
"""Provokes the rare guest crash seen in QEMU: bench/stress_crash.py <pataka> <snap_dir> <rounds> <n>
Run four at once, each with its own n (it sets the ports). On real x86 it should report 0 bad."""
import http.client,json,subprocess,sys,time,socket,os
B,SNAP,N=sys.argv[1],sys.argv[2],int(sys.argv[3]); K=int(sys.argv[4]); A,P=17190+K,17790+K
s=subprocess.Popen([B,"serve",SNAP,f"--listen=127.0.0.1:{A}",f"--preview=127.0.0.1:{P}"],stderr=subprocess.DEVNULL)
def req(port,m,path,body=None,host="localhost"):
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=600); c.request(m,path,json.dumps(body) if body is not None else None,{"Host":host,"content-type":"application/json"}); r=c.getresponse(); return r.status,r.read()
while True:
    try: socket.create_connection(("127.0.0.1",A),1).close(); break
    except OSError: time.sleep(.2)
req(A,"POST","/v1/worlds/main/exec",{"command":"true"})
bad=0
for i in range(N):
    req(A,"POST","/v1/worlds/main/rewind",{"target":"base"})
    g=[]
    for h in ("main","8123.main"):
        try: g.append(req(P,"GET","/",host=h+".pataka.localhost")[0])
        except Exception as e: g.append(repr(e))
    st,b=req(A,"POST","/v1/worlds/main/exec",{"python":"import socket\nc=socket.create_connection(('127.0.0.1',5432),5)\nprint('got', c.recv(10))"})
    if g!=[502,502] or b"got b''" not in b:
        bad+=1; T='/sys/kernel/tracing/tracing_on'
        if os.path.exists(T): open(T,'w').write('0')
        print(i,g,st,b[:500],flush=True)
print(f"{bad} bad of {N}",flush=True); s.terminate(); s.wait()
