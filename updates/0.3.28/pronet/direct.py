"""Generate a PasarGuard XHTTP plan locally. No panel credentials or API writes."""
import ipaddress
import json
import re
import tempfile
from pathlib import Path
from .common import ROOT, PronetError, ipv4, port, write_json


def domain(value):
    name = value.strip().lower().rstrip(".")
    if (len(name) > 253 or "." not in name or name.split(".")[-1].isdigit()
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in name.split("."))):
        raise PronetError("Give a DNS name covered by your certificate, without scheme or port.")
    return name


def plan(iran, foreign, number, sni, cert, key):
    iran, number, sni = ipv4(iran), port(number), domain(sni)
    try:
        ipaddress.IPv4Address(foreign)
    except ValueError:
        foreign = domain(foreign)
    else:
        foreign = ipv4(foreign)
    if iran == foreign:
        raise PronetError("Download must reach the foreign server directly.")
    for filename in (cert, key):
        if not re.fullmatch(r"/[a-zA-Z0-9_./-]+", filename) or ".." in Path(filename).parts:
            raise PronetError("Use absolute certificate paths inside the foreign core.")
    if cert == key:
        raise PronetError("Use separate certificate and key paths.")
    tag = f"PNF-DD-{number}"
    path = f"/pronet/dd/{number}"
    inbound = dict(tag=tag, listen="0.0.0.0", port=number, protocol="vless",
                   settings=dict(clients=[], decryption="none"), streamSettings=dict(
                       network="xhttp", security="tls",
                       tlsSettings=dict(alpn=["h2"], certificates=[dict(certificateFile=cert, keyFile=key)]),
                       xhttpSettings=dict(path=path, mode="auto")))
    shared = dict(inbound_tag=tag, port=number, sni=sni, host=sni, path=path,
                  security="tls", mode="stream-up", alpn="h2", allow_insecure=False)
    return inbound, [
        dict(shared, remark=tag+"-DL", address=foreign, disabled=True),
        dict(shared, remark=tag, address=iran, disabled=False, select_download_host=tag+"-DL")]


def reality(stream, hosts, sni):
    """Use OpenSSL's X25519 implementation and check the PKCS8/SPKI formats."""
    import base64
    import secrets
    import subprocess
    try:
        private = subprocess.run(["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER"],
                                 capture_output=True, check=True, timeout=10).stdout
        public = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                                input=private, capture_output=True, check=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise PronetError("OpenSSL with X25519 support is required.") from error
    if private[:-32].hex() != "302e020100300506032b656e04220420" or public[:-32].hex() != "302a300506032b656e032100":
        raise PronetError("Unexpected X25519 encoding. No tunnel created.")
    def encode(data):
        return base64.urlsafe_b64encode(data[-32:]).rstrip(b"=").decode()
    sid = secrets.token_hex(8)
    del stream["tlsSettings"]
    stream.update(security="reality", realitySettings=dict(show=False, target=sni+":443",
                  serverNames=[sni], privateKey=encode(private), shortIds=[sid]))
    for host in hosts:
        host.update(security="reality", fingerprint="chrome", public_key=encode(public), short_id=sid)


def host_payload(host, download_id=None):
    if not host["disabled"] and (type(download_id) is not int or download_id <= 0):
        raise PronetError("Enter the numeric ID of the disabled download host.")
    xhttp = {"mode": "stream-up"}
    if download_id is not None:
        xhttp["download_settings"] = download_id
    return dict(remark=host["remark"], address=[host["address"]], port=host["port"],
                inbound_tag=host["inbound_tag"], priority=1, sni=[host["sni"]],
                host=[host["host"]], path=host["path"], is_disabled=host["disabled"],
                allowinsecure=False, alpn=["h2"], fingerprint=host.get("fingerprint", ""),
                transport_settings={"xhttp_settings": xhttp})


def export(iran, number, ask, say, root=ROOT):
    foreign = ask("Direct foreign IPv4 or DNS name")
    mode = ask("1) REALITY   2) TLS certificate   0) Back", "1")
    if mode == "0":
        return None
    if mode not in ("1", "2"):
        raise PronetError("Choose 1 or 2.")
    sni = domain(ask("Your TLS 1.3 + H2 target domain on port 443" if mode == "1"
                     else "TLS domain on foreign Xray (your certificate)"))
    base = "/etc/letsencrypt/live/" + sni
    cert, key = base+"/fullchain.pem", base+"/privkey.pem"
    if mode == "2":
        cert = ask("Full chain path in foreign Xray", cert)
        key = ask("Key path in foreign Xray", key)
    inbound, hosts = plan(iran, foreign, number, sni, cert, key)
    if mode == "1":
        if number == 443 and sni == foreign.lower().rstrip("."):
            raise PronetError("REALITY target must not loop back to its own inbound.")
        reality(inbound["streamSettings"], hosts, sni)
    folder = root / "direct-download"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.is_symlink():
        raise PronetError("Refusing symlink directory")
    out = Path(tempfile.mkdtemp(prefix=str(number)+"-", dir=folder))
    write_json(out/"inbound.json", inbound)
    write_json(out/"hosts-guide.json", hosts)
    write_json(out/"host-download.json", host_payload(hosts[0]))
    say("PasarGuard 5.5.1+ | Private plan folder: "+str(out))
    say("1. Add ONE inbound on the foreign Xray core. To view privately: sudo cat "+str(out/"inbound.json"))
    say("   Do not share its private key. Allow the test group to use the inbound.")
    say("2. Create these hosts in order (manual fields, not API payloads):")
    say(json.dumps(hosts, indent=2))
    say("   On the active host select the disabled DL host under XHTTP > Download Settings.")
    say("3. Both connections must reach this same Xray process. Test from the user's network.")
    say("No panel changes were made. Full instructions: /opt/pronet-fleet/0.3.28/DIRECT.fa.md")
    return out


def menu(cli):
    import socket
    from .runtime import inventory
    cli.say("Hashem Direct Download | NEW independent tunnel | PasarGuard XHTTP")
    cli.say("Requires direct reachability to the foreign endpoint. Check provider traffic rules.")
    cli.menu_options([("1", "New dedicated tunnel"), ("2", "Create hosts for a saved Hashem plan"), ("0", "Back")])
    choice = cli.ask("Select", "0")
    if choice == "2":
        cli.root_linux()
        folder = cli.ROOT / "direct-download"
        plans = sorted(p for p in folder.glob("*") if not p.is_symlink() and (p/"hosts-guide.json").is_file())
        if not plans:
            raise PronetError("No saved Hashem plans on this server.")
        for i, p in enumerate(plans, 1):
            hosts = cli.read_json(p/"hosts-guide.json")
            cli.say(f"{i}) {p.name}  Iran {hosts[1]['address']}  Foreign {hosts[0]['address']}")
        index = int(cli.ask("Plan (0 cancels)", "0"))
        if index == 0:
            return
        if not 1 <= index <= len(plans):
            raise PronetError("Unknown plan.")
        return create_hosts(plans[index-1], cli.ask, cli.say)
    if choice != "1":
        return
    cli.root_linux()
    cli.check_tools()
    info = inventory()
    registered = (cli.CONFIG / "node.json").exists()
    if registered:
        config = cli.node_config()
        if config["role"] != "iran":
            raise PronetError("Start this wizard on Iran.")
        public, bind = cli.tunnel_address(config, info, interactive=True)
        reserved = config.get("allowed_inbound_ports", [2053])
    else:
        public = ipv4(cli.ask("Iran public IPv4", cli.guess_public_ip(info["ips"])))
        bind = public if public in info["ips"] else ipv4(cli.ask("Local bind IPv4", cli.route_source() or ""))
        if bind not in info["ips"]:
            raise PronetError("Local IP must be assigned to this server.")
        reserved = []
    def unavailable(n):
        return n in reserved or n in cli.HUB_PORTS or cli.port_problem(info, bind, n)
    suggested = next((str(n) for n in (3443, 2087, 2083, 2053, 2443, 30443) if not unavailable(n)), "")
    raw = cli.ask("NEW unused TCP port on both servers (0 cancels)", suggested)
    if raw == "0":
        return
    if not raw.isascii() or not raw.isdecimal() or len(raw)>5:
        raise PronetError("Enter one port number.")
    number = port(int(raw))
    if unavailable(number):
        raise PronetError("Port is occupied or reserved. Choose a new port.")
    out = export(public, number, cli.ask, cli.say, cli.ROOT)
    if not out or cli.ask("Create independent Hashem tunnel now? [y/N]", "n").lower() not in ("y", "yes"):
        return
    if not registered:
        bootstrap, _ = cli.ensure_local_hub(public)
        cli.register_node("iran", bootstrap, socket.gethostname(), public, bind, number,
                          hub_url=cli.local_hub_url(bootstrap))
    else:
        cli.authorize_port(number)
    cli.new_tunnel(number, name="Hashem-DD-"+str(number), public_ip=public, bind_ip=bind)


def create_hosts(folder, ask, say):
    """Explicit create-only action. No change to a core or an existing host."""
    import getpass
    import http.client
    import urllib.parse
    from .common import read_json
    if (folder/"host-ids.json").exists():
        raise PronetError("This plan has already been submitted. Check Hosts before retrying.")
    hosts = read_json(folder/"hosts-guide.json")
    url = urllib.parse.urlsplit(ask("Panel HTTPS base URL (before /api)"))
    if (url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment):
        raise PronetError("Enter an HTTPS origin without credentials or query.")
    say("Create only: "+hosts[0]["remark"]+" (disabled), "+hosts[1]["remark"]+" (active).")
    say("The inbound must already exist. Check no duplicate host exists. Use a test group.")
    if ask("Type CREATE to submit to "+url.netloc) != "CREATE":
        return
    if not __import__("sys").stdin.isatty():
        raise PronetError("Use a private terminal.")
    token = getpass.getpass("Short-lived PasarGuard admin bearer token (not saved): ").strip()
    if not token or not token.isascii() or any(ord(c)<33 or ord(c)>126 for c in token):
        raise PronetError("Invalid bearer token.")
    def post(body):
        conn = http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=15)
        try:
            conn.request("POST", url.path.rstrip("/")+"/api/host/", json.dumps(body),
                         {"Content-Type":"application/json","Authorization":"Bearer "+token})
            resp = conn.getresponse()
            if resp.status != 201:
                raise PronetError("Host creation returned HTTP %d. Check Hosts before retrying." % resp.status)
            data = json.loads(resp.read(262144))
            if (not isinstance(data, dict) or type(data.get("id")) is not int
                    or data.get("is_disabled") != body["is_disabled"]):
                raise PronetError("Unexpected response. Verify hosts manually.")
            return data["id"]
        except (OSError, ValueError, http.client.HTTPException):
            raise PronetError("No verified reply. Inspect Hosts before retrying.") from None
        finally:
            conn.close()
    with (folder/"host-ids.json").open("x") as record:
        record.write('{}\n')
    ids = {}
    for host in hosts:
        ident = post(host_payload(host, ids.get("download")))
        ids["download" if host["disabled"] else "active"] = ident
        write_json(folder/"host-ids.json", ids)
        say("Created "+host["remark"]+" ID "+str(ident))
