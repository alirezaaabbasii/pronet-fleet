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
    check(c["port"] not in range(c["base"],c["base"]+c["count"]),"Service and lane ports must differ")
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


def unit_file(ident):
    return UNITS/("pronetf-mp-"+checked_id(ident)+".service")


def unit_body(ident):
    return f"""# Pronet Fleet owner={checked_id(ident)}000000000000
[Unit]
Description=Pronet Multipath {ident}
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 {APP}/main.py multipath-run {ident}
UMask=0077
Restart=on-failure
RestartSec=10
TimeoutStopSec=60
[Install]
WantedBy=multi-user.target
"""


def check_owned(file,ident):
    check(not file.is_symlink() and file.is_file() and file.read_text().splitlines()[:1]==unit_body(ident).splitlines()[:1],
          "Not an owned multipath service")


def launch(folder,plan):
    ident=plan["config"]["id"]
    unit=unit_file(ident)
    check(not unit.exists() and not unit.is_symlink(),"Service exists. Check status before changing it.")
    Link(folder,plan["config"],plan["role"],plan["peer"]).preflight()
    write_json(folder/"plan.json",plan)
    atomic_write(unit,unit_body(ident),0o644)
    run("systemctl","daemon-reload")
    try:
        run("systemctl","enable","--now",unit.name,timeout=60)
        limit=time.monotonic()+30
        while time.monotonic()<limit:
            status=read_json(folder/"status.json",{})
            if 0 <= time.time()-status.get("updated",0)<6:
                return
            if run("systemctl","is-active",unit.name,check=False)=="failed":
                break
            time.sleep(1)
        raise PronetError("No recent health sample; inspect journalctl -u "+unit.name)
    except BaseException:
        run("systemctl","disable","--now",unit.name,timeout=70,check=False)
        raise


def summary(c,say):
    say(f"{c['id']} | {c['iran']} -> {c['foreign']} | TCP+UDP {c['port']} | {c['count']} lanes")
    say(f"Allow UDP {c['base']}-{c['base']+c['count']-1} between the two peers in BOTH directions.")
    say(f"Reserved network {c['net']} | table {42000+c['slot']} | priority {12000+c['slot']}")
    if c.get("iran6"):
        say("IPv6 peers: "+c["iran6"]+" / "+c["foreign6"])


def prepare(c,role):
    validate(c)
    folder=HOME/checked_id(c["id"])
    check(not folder.exists(),"A plan with this ID already exists.")
    folder.mkdir(mode=0o700,parents=True)
    try:
        keys=generate(folder,c)
        plan=dict(config=c,role=role,public=keys)
        write_json(folder/"plan.json",plan)
    except BaseException:
        shutil.rmtree(folder)
        raise
    return folder,plan


def menu(cli):
    cli.root_linux()
    ask,say=cli.ask,cli.say
    say("Pronet Multipath | experimental kernel WireGuard | 4 or 8 lanes | no Hashem")
    say("Dedicated public IPv4 on both sides. Check firewalls, forwarding and provider policy first.")
    cli.menu_options([("1","Iran: new plan and public offer"),("2","Foreign: receive offer and start"),
                      ("3","Iran: receive answer and start"),("4","Status and public pairing data"),
                      ("5","Stop and disable"),("6","Start saved link"),("7","Remove stopped plan"),
                      ("8","Iran: generate optional XHTTP plan for this link"),("0","Back")])
    choice=ask("Select","0")
    if choice=="0": return
    check(choice in tuple("12345678"),"Select a listed action")
    HOME.mkdir(mode=0o700,parents=True,exist_ok=True)
    check(not HOME.is_symlink() and HOME.stat().st_uid==0 and not HOME.stat().st_mode & 0o077,
          "Multipath config directory must be private and root-owned")
    if choice=="1":
        slot=secrets.randbelow(8000)+1
        count=int(ask("Parallel lanes (4 or 8)","4"))
        c=dict(v=1,id=secrets.token_hex(6),iran=ipv4(ask("Iran public IPv4")),foreign=ipv4(ask("Foreign public IPv4")),
               count=count,port=int(ask("New dedicated service port on both servers","3443")),
               base=int(ask("First UDP lane port on both servers",str(32000+slot))),
               net=ask("Dedicated /27 not in use",f"10.{128+slot//256}.{slot%256}.0/27"),slot=slot)
        if ask("Use IPv6 for half the lanes? [y/N]","n").lower()=="y":
            for field in ("iran6","foreign6"):
                c[field]=str(ipaddress.IPv6Address(ask(field+" public IPv6")))
        validate(c)
        summary(c,say)
        if ask("Create keys and save plan only? [y/N]","n").lower()!="y":return
        folder,plan=prepare(c,"iran")
        say("Copy this public offer over a trusted channel to Foreign option 2:")
        say(bundle(c,"iran",plan["public"]))
        say("Use option 8 for a new XHTTP inbound; use option 3 to finish.")
        return
    if choice=="2":
        c,keys=unpack(ask("Public offer from Iran"),"iran")
        summary(c,say)
        say("Trust only your own Iran endpoint. Service must listen on 0.0.0.0. Verify the plan.")
        if ask("Type START to configure this foreign host")!="START":return
        folder,plan=prepare(c,"foreign")
        plan["peer"]=keys
        write_json(folder/"plan.json",plan)
        launch(folder,plan)
        say("Copy this public answer over a trusted channel to Iran option 3:")
        say(bundle(c,"foreign",plan["public"]))
        return
    if choice=="3":
        c,keys=unpack(ask("Public answer from foreign"),"foreign")
        folder=HOME/c["id"]
        plan=read_json(folder/"plan.json")
        check(plan["role"]=="iran" and c==plan["config"] and "peer" not in plan,"No matching pending Iran plan")
        summary(c,say)
        if ask("Type START to configure this Iran host")!="START":return
        plan["peer"]=keys
        write_json(folder/"plan.json",plan)
        launch(folder,plan)
        say("Started. Check option 4 after two successful probes on both servers.")
        return
    folders=sorted(p for p in HOME.iterdir() if re.fullmatch("[a-f0-9]{12}",p.name)
                   and not p.is_symlink() and (p/"plan.json").is_file())
    check(folders,"No local multipath plans")
    for index,folder in enumerate(folders,1):
        saved=read_json(folder/"plan.json")
        say(f"{index}) {saved['role']} {folder.name} / port {saved['config']['port']}")
    index=int(ask("Choose plan (0 cancels)","0"))
    if index==0:return
    check(1<=index<=len(folders),"Unknown plan")
    folder=folders[index-1]
    plan=read_json(folder/"plan.json")
    c=validate(plan["config"])
    ident=checked_id(folder.name)
    check(ident==c["id"],"Plan ID mismatch")
    summary(c,say)
    unit=unit_file(ident)
    if choice=="4":
        state=run("systemctl","is-active",unit.name,check=False)
        status=read_json(folder/"status.json",{})
        if state=="active" and 0<=time.time()-status.get("updated",0)<12:
            say(f"Live lanes {len(status['active'])}/{c['count']} | active indexes {status['active']}")
        else:
            say("No fresh sample. Unit: "+state)
        say(bundle(c,plan["role"],plan["public"]))
    elif choice=="5":
        check_owned(unit,ident)
        if ask("Type STOP to stop and disable this link")=="STOP":
            run("systemctl","disable","--now",unit.name,timeout=70)
    elif choice=="6":
        check("peer" in plan,"Complete pairing first.")
        if unit.exists():
            check_owned(unit,ident)
            run("systemctl","enable","--now",unit.name,timeout=60)
        else:
            launch(folder,plan)
        if plan["role"]=="foreign":say(bundle(c,"foreign",plan["public"]))
    elif choice=="7":
        if ask("Enter the plan ID to delete its keys and files")!=ident:return
        if unit.exists():
            check_owned(unit,ident)
            check(run("systemctl","is-active",unit.name,check=False) in ("inactive","failed"),"Stop the link first")
            run("systemctl","disable",unit.name)
            unit.unlink()
            run("systemctl","daemon-reload")
        shutil.rmtree(folder)
    elif choice=="8":
        check(plan["role"]=="iran","Generate the direct plan on Iran only")
        from .direct import export
        check(not (folder/"direct.json").exists(),"Already generated. Read direct.json in the plan folder.")
        out=export(c["iran"],c["port"],ask,say,ROOT,endpoint=c["foreign"],independent=True)
        write_json(folder/"direct.json",dict(path=str(out)))
        say("After adding the inbound to the foreign core, use sudo pronet pronet-direct > 2 for hosts or 3 for test JSON.")
