"""Loopback-only XHTTP/TLS lab. Run from a disposable CI directory."""
import asyncio
import json
import subprocess
import uuid
from pathlib import Path
from adapter import pn_profile

uid = str(uuid.uuid4())
path = "/pronet/dd/3443"
stream = dict(network="xhttp",security="tls",tlsSettings=dict(serverName="localhost",alpn=["h2"]),
              xhttpSettings=dict(mode="stream-up",path=path))
down = dict(stream, address="127.0.0.2",port=3443)
up = dict(stream,xhttpSettings=dict(mode="stream-up",path=path,extra=dict(downloadSettings=down)))
server = dict(inbounds=[dict(listen="127.0.0.1",port=3443,protocol="vless",
    settings=dict(clients=[dict(id=uid)],decryption="none"),
    streamSettings=dict(network="xhttp",security="tls",xhttpSettings=dict(path=path,mode="auto"),
    tlsSettings=dict(alpn=["h2"],certificates=[dict(certificateFile="crt.pem",keyFile="key.pem")])))],
    outbounds=[dict(protocol="freedom")])
client = pn_profile(dict(log=dict(access="access.log"),inbounds=[dict(tag="test",listen="127.0.0.1",
    protocol="socks",port=10808,settings=dict(auth="noauth"))],outbounds=[dict(protocol="vless",tag="proxy",
    settings=dict(vnext=[dict(address="127.0.0.1",port=3443,users=[dict(id=uid,encryption="none")])]),
    streamSettings=up)]),3443)
client["observatory"].update(probeUrl="http://127.0.0.1:18080/check",probeInterval="2s")
peers=set()
blocked=False

async def copy(reader,writer):
    try:
        while data:=await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()

async def relay(reader,writer):
    if blocked:
        writer.close()
        return
    src,dst=await asyncio.open_connection("127.0.0.1",3443)
    peers.update([writer,dst])
    await asyncio.gather(copy(reader,dst),copy(src,writer))
    peers.difference_update([writer,dst])

async def origin(reader,writer):
    await reader.readuntil(b"\r\n\r\n")
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPASS")
    await writer.drain()
    writer.close()

async def check(tag):
    for _ in range(20):
        await asyncio.sleep(1)
        p=await asyncio.create_subprocess_exec("curl","--noproxy","","--max-time","3","-sf",
             "--socks5-hostname","127.0.0.1:10808","http://127.0.0.1:18080/example",stdout=-1)
        data,_=await p.communicate()
        logs=[l for l in Path("access.log").read_text().splitlines() if "test " in l and "18080" in l]
        if data==b"PASS" and logs and tag+"]" in logs[-1] and (tag!="proxy" or peers):
            print("PASS",logs[-1],flush=True)
            return
    raise AssertionError((tag,logs[-2:]))

async def main():
    global blocked
    tasks=[]
    origin_server=await asyncio.start_server(origin,"127.0.0.1",18080)
    bridge=await asyncio.start_server(relay,"127.0.0.2",3443)
    try:
        for name,config in [("server",server),("client",client)]:
            Path(name+".json").write_text(json.dumps(config))
            tasks.append(subprocess.Popen(["./xray","run","-c",name+".json"]))
            await asyncio.sleep(1)
            assert tasks[-1].poll() is None
        await check("proxy")
        blocked=True
        for w in list(peers):
            w.close()
        await check("pnf-iran")
        blocked=False
        await check("proxy")
    finally:
        for proc in tasks:
            proc.terminate()
            proc.wait()
        origin_server.close()
        bridge.close()

asyncio.run(main())
