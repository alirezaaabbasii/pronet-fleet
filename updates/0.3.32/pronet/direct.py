"""Dedicated direct download setup, plus explicit create-only PasarGuard actions."""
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
    shared = dict(inbound_tag=tag, port=number, sni=sni, host="", path=path,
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
                host=[], path=host["path"], is_disabled=host["disabled"],
                allowinsecure=False, alpn=["h2"], fingerprint=host.get("fingerprint", ""),
                transport_settings={"xhttp_settings": xhttp})


def export(iran, number, ask, say, root=ROOT, *, endpoint=None, independent=False):
    foreign = endpoint or ask("Direct foreign IPv4 or DNS name")
    mode = "1" if endpoint else ask("1) REALITY   2) TLS certificate   0) Back", "1")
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
    folder = root / ("pronet-direct" if independent else "direct-download")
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
    say("No panel changes were made. Full instructions: /opt/pronet-fleet/0.3.31/DIRECT.fa.md")
    return out


def sarab_binary():
    import os
    import platform
    m = re.match(r"(\d+)\.(\d+)", platform.release())
    if platform.system() != "Linux" or not m or tuple(map(int, m.groups())) < (6, 6):
        raise PronetError("Sarab requires Linux 6.6+ on both servers.")
    binary = Path("/usr/local/bin/hashem")
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise PronetError("Install official Hashem Pro on both servers first: https://github.com/pdnczone/hashem-panel")
    for item in (binary.resolve(strict=True), *binary.resolve().parents):
        st = item.stat()
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise PronetError("Check ownership/permissions of the Hashem installation.")
    return str(binary)


def run_sarab(binary, *args):
    import subprocess
    # Interactive CLI only. Do not capture or store the pairing bundle.
    result = subprocess.run([binary, "sarab", *args], check=False)
    if result.returncode:
        raise PronetError("Official Sarab command failed. Check Hashem status and license. No Fleet fallback.")


def menu(cli, independent=False):
    from .runtime import inventory
    if independent:
        cli.say("Pronet Direct | Fleet only, no Hashem | requires direct download access")
        cli.say("One dedicated pair. Up to two healthy carriers for NEW connections.")
        cli.menu_options([("1","New Pronet Direct tunnel + XHTTP REALITY plan"),
                          ("2","Create PasarGuard hosts for a saved plan"),
                          ("3","Export one Xray JSON test profile for an existing test user"),
                          ("0","Back")])
    else:
        cli.say("Hashem Direct Download | official Sarab | Linux 6.6+ and Hashem Pro required")
        cli.say("One Sarab link per server. Inspect status before setup. Existing Sarab settings may be replaced.")
        cli.say("A client needs direct reachability to the foreign port. Check provider traffic rules.")
        cli.menu_options([("1", "Iran: official Sarab + PasarGuard REALITY plan"),
                          ("2", "PasarGuard: create hosts from a saved plan"),
                          ("3", "Foreign: receive official Sarab bundle"),
                          ("4", "Sarab status"), ("5", "Sarab provider firewall ports"),
                          ("6", "Iran: official Sarab, then Falcon in Hashem Configs (lifetime)"),
                          ("0", "Back")])
    choice = cli.ask("Select", "0")
    if choice == "0":
        return
    if choice not in (("1","2","3") if independent else ("1", "2", "3", "4", "5", "6")):
        raise PronetError("Choose a listed action.")
    cli.root_linux()
    registered = (cli.CONFIG / "node.json").exists()
    config = cli.node_config() if registered else {}
    if (independent or choice in ("1","2","6")) and registered and config["role"] != "iran":
        raise PronetError("Start the Iran side on the Iran server.")
    if choice == "3" and registered and config["role"] != "foreign":
        raise PronetError("Receive the bundle on the foreign server only.")
    if not independent and choice in ("3", "4", "5"):
        binary = sarab_binary()
        if choice == "3" and cli.ask("Confirm no existing Sarab link will be replaced. Type FOREIGN") != "FOREIGN":
            return
        run_sarab(binary, {"3":"foreign","4":"status","5":"ports-abroad"}[choice])
        return
    folder = cli.ROOT / ("pronet-direct" if independent else "direct-download")
    if choice == "2" or (independent and choice == "3"):
        plans = sorted(p for p in folder.glob("*") if not p.is_symlink() and (p/"hosts-guide.json").is_file())
        if not plans:
            raise PronetError("No saved plans on this server.")
        for i, p in enumerate(plans, 1):
            hosts = cli.read_json(p/"hosts-guide.json")
            cli.say(f"{i}) {p.name}  Iran {hosts[1]['address']}  Foreign {hosts[0]['address']}")
        index = int(cli.ask("Plan (0 cancels)", "0"))
        if index == 0:
            return
        if not 1 <= index <= len(plans):
            raise PronetError("Unknown plan.")
        selected = plans[index-1]
        if any(h.get("host") for h in cli.read_json(selected/"hosts-guide.json")):
            raise PronetError("Legacy 0.3.28 plan. Review it manually before creating hosts.")
        if choice == "3":
            return test_profile(selected, cli.say)
        return create_hosts(selected, cli.ask, cli.say)
    if not independent:
        binary = sarab_binary()
    else:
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
    foreign = ipv4(cli.ask("Direct public IPv4 of the foreign server"))
    if foreign == public or not ipaddress.IPv4Address(foreign).is_global:
        raise PronetError("Use a different public foreign IPv4.")
    if independent:
        import socket
        export(public, number, cli.ask, cli.say, cli.ROOT, endpoint=foreign, independent=True)
        cli.say("Install the inbound on this foreign node and reserve its port before joining.")
        if cli.ask("Create a NEW Pronet Direct pair? [y/N]", "n").lower() not in ("y","yes"):
            return
        if not registered:
            bootstrap, _ = cli.ensure_local_hub(public)
            cli.register_node("iran", bootstrap, socket.gethostname(), public, bind, number,
                              hub_url=cli.local_hub_url(bootstrap))
        else:
            cli.authorize_port(number)
        return cli.new_tunnel(number, name="Pronet-Direct-"+str(number), public_ip=public,
                              bind_ip=bind, direct_peer=foreign)
    if choice == "1":
        export(public, number, cli.ask, cli.say, cli.ROOT, endpoint=foreign)
    cli.say(f"Official Hashem selects its Iran address independently. Confirm it matches {public}.")
    cli.say(f"Check port {number} is free on both sides and no existing Sarab link needs to be preserved.")
    if cli.ask("Type SARAB to run the official Iran setup") != "SARAB":
        return
    run_sarab(binary, "iran", foreign, str(number))
    cli.say("Foreign: sudo pronet direct-download > 3, or sudo hashem sarab foreign. Paste sb1_ privately.")
    cli.say("Check status on both sides (4) and provider firewall ports (5).")
    if choice == "6":
        cli.say(f"Hashem Pro lifetime: Configs > Falcon > select Sarab port {number}. Create the config there.")
    else:
        cli.say("After installing the inbound, choose 2 for PasarGuard hosts.")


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


def profile(hosts, user_id):
    """Single client profile. Only use the public fields of the two hosts."""
    import uuid
    from tools.pg_direct import fleet_profile
    down, up = hosts
    if not down["disabled"] or up["disabled"] or up["select_download_host"] != down["remark"]:
        raise PronetError("Invalid direct plan")
    uid = str(uuid.UUID(user_id))
    if any(down[k] != up[k] for k in ("port", "path", "public_key", "short_id", "sni")):
        raise PronetError("Download host does not match the inbound")

    def stream(row):
        return {"network":"xhttp", "security":"reality",
                "realitySettings":{"serverName":row["sni"], "fingerprint":"chrome",
                                   "publicKey":row["public_key"], "shortId":row["short_id"]},
                "xhttpSettings":{"path":row["path"], "mode":"stream-up"}}
    settings = stream(up)
    settings["xhttpSettings"]["extra"] = {"downloadSettings":dict(stream(down),
                                            address=down["address"], port=down["port"])}
    remote = dict(address=up["address"], port=up["port"], users=[dict(id=uid,encryption="none")])
    client = dict(remarks="Pronet Direct "+str(up["port"]),
                  inbounds=[dict(tag="socks",listen="127.0.0.1",port=10808,protocol="socks",
                                 settings=dict(auth="noauth",udp=True))],
                  outbounds=[dict(tag="proxy",protocol="vless",settings=dict(vnext=[remote]),
                                  streamSettings=settings)])
    result = fleet_profile(client)
    if "observatory" not in result:
        raise PronetError("Could not build fallback profile")
    return result


def test_profile(folder, say):
    import getpass
    import sys
    from .common import read_json
    if not sys.stdin.isatty():
        raise PronetError("Use a private terminal.")
    data = profile(read_json(folder/"hosts-guide.json"),
                   getpass.getpass("VLESS UUID of your authorized test user (hidden): ").strip())
    dest = Path(tempfile.mkdtemp(prefix="client-",dir=folder))/"client.json"
    write_json(dest, data)
    say("Private test client JSON: "+str(dest))
    say("Contains a user credential. Import privately; delete the file after testing.")
    say("Requires an Xray client preserving routing and observatory. Local SOCKS on 127.0.0.1:10808.")
