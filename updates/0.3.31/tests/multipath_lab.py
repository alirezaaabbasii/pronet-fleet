"""Local network namespaces only. Invoke as root on a disposable Linux runner."""
import contextlib, pathlib, tempfile, os, json, sys, signal, subprocess, time, secrets
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from pronet import multipath as m
from pronet.common import command,write_json,read_json

def run(*args):
    return m.run(*args)

def lab(n):
    with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as s:
        tmp=pathlib.Path(tmp)
        ident=secrets.token_hex(6)
        a,b,u=["pf"+ident[:6]+i for i in "abu"]
        def ns(name,*args):
            return run("ip","netns","exec",name,*args)
        for name in (a,b,u):
            run("ip","netns","add",name)
            s.callback(run,"ip","netns","del",name)
            ns(name,"ip","link","set","lo","up")
        def pair(x,y,left,right,laddr,raddr):
            run("ip","link","add",left,"netns",x,"type","veth","peer","name",right,"netns",y)
            for name,dev,ip in [(x,left,laddr),(y,right,raddr)]:
                ns(name,"ip","addr","add",ip,"dev",dev)
                ns(name,"ip","link","set",dev,"up")
        pair(a,b,"wan","peer","192.0.2.1/24","192.0.2.2/24")
        pair(a,u,"outside","client","198.51.100.1/24","198.51.100.2/24")
        ns(u,"ip","route","add","default","via","198.51.100.1")
        ns(b,"ip","route","add","default","via","192.0.2.1")
        ns(a,"sysctl","-qw","net.ipv4.ip_forward=1")
        for name in (a,b):
            ns(name,"sysctl","-qw","net.ipv4.fib_multipath_hash_policy=1")
        cfg=dict(v=1,id=ident,slot=35,iran="192.0.2.1",foreign="192.0.2.2",port=3443,base=31440,count=n,net="10.222.70.0/27")
        peers={}
        def start(name,code):
            proc=subprocess.Popen(["ip","netns","exec",name,sys.executable,"-u","-c",code],env=dict(os.environ,PYTHONPATH=os.getcwd()))
            def stop():
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(12)
            s.callback(stop)
            return proc
        for name in (a,b):
            folder=tmp/name/ident
            folder.mkdir(parents=True)
            peers[name]=m.generate(folder,cfg)
        workers=[]
        for name,role,other in [(a,"iran",b),(b,"foreign",a)]:
            write_json(tmp/name/ident/"plan.json",dict(config=cfg,role=role,peer=peers[other]))
            workers.append(start(name,f"from pronet import multipath as m; m.HOME=m.Path('{tmp/name}'); m.serve('{ident}')"))
        def wait_live(k):
            for _ in range(35):
                if any(p.poll() is not None for p in workers):raise RuntimeError("agent exited")
                if all(len(read_json(tmp/name/ident/"status.json",{}).get('active',[]))==k for name in (a,b)):return
                time.sleep(1)
            raise RuntimeError("lanes not ready")
        wait_live(n)
        start(b,"""import socket,threading
def handle(c,addr):
    assert addr[0]=='198.51.100.2',addr
    while data:=c.recv(65536):c.sendall(data)
    c.close()
def udp():
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sock.bind(('',3443))
    while True:
        msg,peer=sock.recvfrom(2000)
        assert peer[0]=='198.51.100.2'
        sock.sendto(msg,peer)
threading.Thread(target=udp,daemon=True).start()
s=socket.create_server(('',3443))
while True:threading.Thread(target=handle,args=s.accept(),daemon=True).start()
""")
        time.sleep(1)
        client=start(u,f"""import socket,pathlib,time
root=pathlib.Path('{tmp}')
dest=('192.0.2.1',3443)
udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
udp.settimeout(4)
clients=[socket.create_connection(dest,timeout=8) for _ in range(32)]
for phase in [1,2,3]:
    while phase>1 and not (root/('go'+str(phase))).exists():time.sleep(.1)
    for c in clients:
        msg=b'Q'*8192
        c.sendall(msg)
        buf=bytearray()
        while len(buf)<len(msg):
            piece=c.recv(len(msg)-len(buf))
            assert piece,('unexpected EOF',phase,len(buf))
            buf.extend(piece)
        assert buf==msg,('payload mismatch',phase,len(buf))
    udp.sendto(b'udp',dest)
    assert udp.recv(64)==b'udp', 'unexpected UDP payload'
    (root/str(phase)).touch()
""")
        for phase in [1,2,3]:
            if phase==2:
                used=[i for i in range(n) if int(ns(a,"cat",f"/sys/class/net/pnm35w{i}/statistics/tx_bytes"))>5000]
                assert len(used)>1, ("no load sharing",used)
                print("data lanes active",used,flush=True)
                # Block all outer UDP lanes except one, without touching inner TCP state.
                ns(a,"nft","add","table","ip","testloss")
                ns(a,"nft","add","chain","ip","testloss","out","{ type filter hook output priority 0; }")
                ns(a,"nft","add","rule","ip","testloss","out","udp","dport",f"31440-{31440+n-2}","drop")
                wait_live(1)
            if phase==3:
                ns(a,"nft","delete","table","ip","testloss")
                wait_live(n)
            (tmp/f"go{phase}").touch()
            for _ in range(20):
                if (tmp/str(phase)).exists():break
                assert client.poll() is None
                time.sleep(1)
            assert (tmp/str(phase)).exists()
            print("lanes",n,"phase",phase,"TCP continuity, UDP, source IP OK",flush=True)
        assert client.wait(5)==0
        for p in workers:
            p.terminate()
            assert p.wait(12)==0
        for name in (a,b):
            assert "pnm35" not in ns(name,"ip","link")
            assert "pnm35" not in ns(name,"nft","list","tables")
            assert "42035" not in ns(name,"ip","rule")
if __name__=="__main__":
    for n in [4,8]:lab(n)
