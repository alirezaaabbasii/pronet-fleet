"""Pronet Multipath: routed IPv4 service over independent kernel WireGuard links.

No userspace payload relay. The service address and DNAT tuple survive route
changes. Only the two authenticated endpoints can provision a given link.
"""
import base64
import concurrent.futures
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import threading
import time

from .common import CONFIG, ROOT, APP, PronetError, atomic_write, read_json, write_json, lock, command, ipv4, port

HOME = CONFIG / "multipath"
UNITS = Path("/etc/systemd/system")
INTERVAL = 2
PROTO = "197"


def check(ok, message):
    if not ok:
        raise PronetError(message)


def run(*args, **kw):
    return command([str(x) for x in args], **kw).stdout.strip()


def checked_id(s):
    check(isinstance(s,str) and re.fullmatch("[a-f0-9]{12}",s), "Invalid multipath ID")
    return s


def validate(c):
    check(isinstance(c,dict) and c.get("v")==1, "Invalid multipath plan")
    checked_id(c.get("id"))
    for key in ("iran","foreign"):
        check(isinstance(c.get(key),str) and ipv4(c[key])==c[key], "Bad server address")
    check(c["iran"]!=c["foreign"],"Use distinct endpoints")
    check(c.get("count") in (4,8) and type(c["count"]) is int,"Choose 4 or 8 links")
    check(port(c.get("base"))>=1024 and c["base"]+c["count"]<=65536, "Invalid UDP range")
    check(port(c.get("port"))>=1024,"Use a dedicated unprivileged service port")
    check(type(c.get("slot")) is int and 1<=c["slot"]<=8000,"Invalid network slot")
    net=ipaddress.ip_network(c["net"])
    check(isinstance(net,ipaddress.IPv4Network) and net.prefixlen==27 and
          net.subnet_of(ipaddress.ip_network("10.0.0.0/8")) and str(net)==c["net"], "Expected a dedicated 10.x.x.x/27")
    for field in ("iran6","foreign6"):
        if c.get(field):
            addr=ipaddress.IPv6Address(c[field])
            check(str(addr)==c[field] and addr.is_global,"Expected global IPv6")
    check(bool(c.get("iran6"))==bool(c.get("foreign6")),"Both IPv6 addresses required")
    return c


def keys_ok(values,count):
    check(isinstance(values,list) and len(values)==count, "Wrong number of peer keys")
    for value in values:
        check(isinstance(value,str) and len(value)==44 and len(base64.b64decode(value,validate=True))==32
              and value != base64.b64encode(bytes(32)).decode(), "Invalid peer key")
    check(len(set(values))==count,"Duplicate peer keys")
    return values


def bundle(c, role, keys):
    validate(c)
    data=dict(config=c,side=role,keys=keys_ok(keys,c["count"]))
    return "PNM1_"+base64.urlsafe_b64encode(json.dumps(data,separators=(",",":")).encode()).decode()


def unpack(text,expected):
    check(text.startswith("PNM1_") and len(text)<4000,"Expected PNM1_ public pairing data")
    data=json.loads(base64.b64decode(text[5:],altchars=b"-_",validate=True))
    check(isinstance(data,dict) and data.get("side")==expected,"Wrong side")
    c=validate(data["config"])
    check(set(c)<=set("v id iran foreign iran6 foreign6 count base port net slot".split()),"Unknown setting")
    return c,keys_ok(data["keys"],c["count"])


def generate(folder,c):
    public=[]
    for i in range(c["count"]):
        private=run("wg","genkey")
        atomic_write(folder/f"key{i}",private+"\n")
        public.append(run("wg","pubkey",input=private+"\n"))
    return keys_ok(public,c["count"])


class Health:
    def __init__(self,n):
        self.good=[0]*n
        self.bad=[0]*n
        self.live=set()
    def sample(self,up):
        check(len(up)==len(self.good),"Wrong probe count")
        for i,ok in enumerate(up):
            self.good[i]=self.good[i]+1 if ok else 0
            self.bad[i]=0 if ok else self.bad[i]+1
            if self.bad[i]>=2:
                self.live.discard(i)
            if self.good[i]>=2:
                self.live.add(i)
        return tuple(sorted(self.live))


class Link:
    def __init__(self,folder,c,role,peer):
        self.folder=Path(folder)
        self.c=validate(c)
        check(role in ("iran","foreign"),"Invalid role")
        self.iran=role=="iran"
        self.role=role
        self.remote="foreign" if self.iran else "iran"
        self.n=c["count"]
        self.peer=keys_ok(peer,self.n)
        self.net=ipaddress.ip_network(c["net"])
        self.vip=str(self.net[30])
        self.table=42000+c["slot"]
        self.pref=12000+c["slot"]
        self.name="pnm"+str(c["slot"])
        self.owner="pronet-multipath-"+c["id"]
        self.devs=[self.name+"w"+str(i) for i in range(self.n)]
        self.dummy=self.name+"v"
        self.dest=self.vip+"/32" if self.iran else "default"
        self.rule=["pref",str(self.pref),"to" if self.iran else "from",self.vip+"/32","lookup",str(self.table)]
        self.health=Health(self.n)
        self.active=None
        self.stop=threading.Event()

    def addresses(self,i):
        offset=2*i
        return str(self.net[offset+int(not self.iran)]),str(self.net[offset+int(self.iran)])

    def outer(self,i):
        v6=bool(self.c.get("iran6")) and i>=self.n//2
        addr=self.c[self.remote+("6" if v6 else "")]
        return ("["+addr+"]" if v6 else addr)+":"+str(self.c["base"]+i)

    def rules(self):
        # Restrict authenticated tunnel ingress to the dedicated VIP, one
        # service port and point-to-point health checks. Never SNAT clients.
        service=self.c["port"]
        lines=[f"create table ip {self.name}",
               f'add chain ip {self.name} guard {{ type filter hook prerouting priority -150; policy accept; }}']
        guard=f"add rule ip {self.name} guard"
        for i,dev in enumerate(self.devs):
            local,peer=self.addresses(i)
            prefix=f'{guard} iifname "{dev}"'
            lines.append(f"{prefix} ip saddr {peer} ip daddr {local} icmp type {{ echo-request, echo-reply }} accept")
            if self.iran:
                for proto in ("tcp","udp"):
                    lines.append(f"{prefix} ip saddr {self.vip} {proto} sport {service} ct state established accept")
            else:
                lines.append(f"{prefix} fib saddr type local drop")
                lines.append(f"{prefix} ip saddr {{ 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3, {self.net} }} drop")
                for proto in ("tcp","udp"):
                    lines.append(f"{prefix} ip daddr {self.vip} {proto} dport {service} accept")
            lines.append(prefix+" drop")
        lines.append(f"{guard} ip daddr {self.net} drop")
        if self.iran:
            lines.append(f"add chain ip {self.name} redirect_in {{ type nat hook prerouting priority -105; policy accept; }}")
            for proto in ("tcp","udp"):
                lines.append(f"add rule ip {self.name} redirect_in ip daddr {self.c['iran']} {proto} dport {service} counter dnat to {self.vip}")
            lines.append(f"add chain ip {self.name} mss {{ type filter hook forward priority -145; policy accept; }}")
            for field in ("saddr","daddr"):
                lines.append(f"add rule ip {self.name} mss ip {field} {self.vip} tcp flags & syn == syn tcp option maxseg size > 1240 tcp option maxseg size set 1240")
        return "\n".join(lines)+"\n"

    def preflight(self):
        for tool in ("ip","wg","ping","nft","ss"):
            check(shutil.which(tool),f"Missing {tool}. Install wireguard-tools iproute2 iputils-ping nftables")
        check(all((self.folder/f"key{i}").is_file() for i in range(self.n)),"Missing private keys")
        ips={row["local"] for item in json.loads(run("ip","-j","addr")) for row in item.get("addr_info",[])}
        check(self.c[self.role] in ips,"The public IPv4 must be assigned directly to this server")
        if self.c.get("iran6"):
            check(self.c[self.role+"6"] in ips,"IPv6 not assigned here")
        if self.iran:
            check(Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()=="1",
                  "IPv4 forwarding must already be enabled on Iran. Fleet will not change global forwarding.")
        for dev in self.devs+[self.dummy]:
            check(not Path("/sys/class/net",dev).exists(),"Device already exists: "+dev)
        check("table ip "+self.name not in run("nft","list","tables").splitlines(),"Existing firewall table")
        for r in json.loads(run("ip","-j","-4","rule","show")):
            check(r.get("priority")!=self.pref and str(r.get("table"))!=str(self.table),"Policy rule or table conflict")
        for r in json.loads(run("ip","-j","-4","route","show","table","all")):
            check(str(r.get("table"))!=str(self.table),"Routing table already in use")
            if r.get("dst") and r["dst"]!="default":
                check(not self.net.overlaps(ipaddress.ip_network(r["dst"],strict=False)),"Internal subnet overlaps a route")
        for line in run("ss","-H","-lntu").splitlines():
            fields=line.split()
            if len(fields)<5: continue
            num=fields[4].rsplit(":",1)[-1]
            if not num.isdecimal(): continue
            if fields[0]=="udp":
                check(int(num) not in range(self.c["base"],self.c["base"]+self.n),"UDP lane port busy")
            if self.iran:
                check(int(num)!=self.c["port"],"Service port busy on Iran")
        run("nft","-c","-f","-",input=self.rules())

    def route(self,active):
        if active==self.active:
            return
        if self.iran:
            use=active
        else:
            use=active
        cmd=["ip","-4","route","replace","table",self.table]
        if not use:
            cmd+=["blackhole",self.dest,"proto",PROTO,"metric","10"]
        else:
            cmd+=[self.dest,"proto",PROTO,"metric","10","mtu","1280"]
            for i in use:
                cmd+=["nexthop","dev",self.devs[i],"weight","1"]
        run(*cmd)
        self.active=active

    def setup(self,stack):
        self.preflight()
        def undo(*args):
            stack.callback(run,*args,check=False)
        run("nft","-f","-",input=self.rules())
        undo("nft","delete","table","ip",self.name)
        run("ip","-4","route","add","blackhole",self.dest,"table",self.table,"metric","32000","proto",PROTO)
        undo("ip","-4","route","flush","table",self.table,"proto",PROTO)
        run("ip","-4","rule","add",*self.rule)
        undo("ip","-4","rule","del",*self.rule)
        if not self.iran:
            run("ip","link","add",self.dummy,"type","dummy")
            undo("ip","link","del",self.dummy)
            run("ip","addr","add",self.vip+"/32","dev",self.dummy)
            run("ip","link","set",self.dummy,"up")
        for i,dev in enumerate(self.devs):
            local,peer=self.addresses(i)
            run("ip","link","add",dev,"type","wireguard")
            undo("ip","link","del",dev)
            run("ip","link","set",dev,"alias",self.owner)
            run("ip","addr","add",local+"/31","dev",dev)
            # Loose lookup only on dedicated interfaces: asymmetric ECMP replies.
            Path("/proc/sys/net/ipv4/conf",dev,"rp_filter").write_text("2\n")
            allowed=peer+"/32,"+self.vip+"/32" if self.iran else "0.0.0.0/0"
            run("wg","set",dev,"listen-port",self.c["base"]+i,"private-key",self.folder/f"key{i}",
                "peer",self.peer[i],"allowed-ips",allowed,"endpoint",self.outer(i),"persistent-keepalive","20")
            run("ip","link","set",dev,"mtu","1280","up")
        self.route(())

    def probe(self,i):
        try:
            result=command(["ping","-n","-4","-c","1","-W","1","-I",self.devs[i],self.addresses(i)[1]],timeout=3,check=False)
            return result.returncode==0
        except PronetError:
            return False

    def serve(self):
        with contextlib.ExitStack() as stack:
            self.setup(stack)
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.n) as pool:
                while not self.stop.is_set():
                    states=list(pool.map(self.probe, range(self.n)))
                    self.route(self.health.sample(states))
                    write_json(self.folder/"status.json",dict(role=self.role,updated=time.time(),lanes=self.n,
                               active=list(self.active),probes=states,service=self.c["port"],vip=self.vip),durable=False)
                    self.stop.wait(INTERVAL)


def serve(ident):
    folder=HOME/checked_id(ident)
    cfg=read_json(folder/"plan.json")
    check(cfg["config"]["id"]==ident,"Plan ID mismatch")
    link=Link(folder,cfg["config"],cfg["role"],cfg["peer"])
    for sig in (signal.SIGTERM,signal.SIGINT):
        signal.signal(sig,lambda *_: link.stop.set())
    with lock(folder/"run.lock",blocking=False):
        link.serve()
