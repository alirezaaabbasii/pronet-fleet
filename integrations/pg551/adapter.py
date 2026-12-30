"""Generate opt-in subscription overlays from exact PasarGuard v5.5.1 sources."""
import argparse
import hashlib
import inspect
from pathlib import Path
import tempfile

HASHES = {
    "xray.py": "9f5b0e7809b386e1a5353eb484b1c8b99f32016ece35ae67738a8a659ebf911b",
    "links.py": "43bed9f0f1a88ff1386be1743093b188787167a9d64b8ead1a7654cfef8d60c7",
}


def pn_profile(original, port):
    import copy
    try:
        main = original["outbounds"][0]
        if main.get("protocol") != "vless" or main.get("tag") != "proxy":
            return original
        target, = main["settings"]["vnext"]
        stream = main["streamSettings"]
        net = stream["network"]
        if net not in ("xhttp", "splithttp") or target["port"] != port:
            return original
        key = net + "Settings"
        up = stream[key]
        if up["path"] != f"/pronet/dd/{port}" or not up.get("extra", {}).get("downloadSettings"):
            return original
        safe = copy.deepcopy(original)
        standby = safe["outbounds"][0]
        down = standby["streamSettings"][key]["extra"].pop("downloadSettings")
    except (TypeError, ValueError, IndexError, AttributeError, KeyError):
        return original
    try:
        cfg = copy.deepcopy(original)
        routing = cfg.setdefault("routing", {})
        if (any(k in cfg for k in ("observatory", "burstObservatory"))
                or routing.get("balancers") or routing.get("script")
                or any(o.get("tag", "").startswith(("proxy", "pnf-")) for o in cfg["outbounds"][1:])
                or not down["address"] or down["address"] == target["address"]
                or down["network"] != net or down["port"] != port
                or down["security"] != stream["security"] or stream["security"] not in ("tls","reality")
                or down[key]["path"] != up["path"] or up["mode"] not in ("stream-up","packet-up","auto")):
            return safe
        standby["tag"] = "pnf-iran"
        cfg["outbounds"].append(standby)
        rules = routing.setdefault("rules", [])
        for rule in rules:
            if rule.get("outboundTag") == "proxy":
                del rule["outboundTag"]
                rule["balancerTag"] = "pnf-auto"
        rules.append(dict(type="field", network="tcp,udp", balancerTag="pnf-auto"))
        routing["balancers"] = [dict(tag="pnf-auto", selector=["proxy"],
                                     strategy=dict(type="roundRobin"), fallbackTag="pnf-iran")]
        cfg["observatory"] = dict(subjectSelector=["proxy"], probeInterval="30s",
                                  probeUrl="https://www.google.com/generate_204")
        return cfg
    except (TypeError, ValueError, IndexError, AttributeError, KeyError):
        return safe


def pn_link(payload, path, port, chosen):
    import json
    if (path == f"/pronet/dd/{chosen}" and str(port) == str(chosen)
            and payload.get("type") in ("xhttp","splithttp") and payload.get("extra")):
        extra = json.loads(payload["extra"])
        if isinstance(extra, dict) and "downloadSettings" in extra:
            del extra["downloadSettings"]
            if extra:
                payload["extra"] = json.dumps(extra, separators=(",", ":"))
            else:
                del payload["extra"]


def build(folder, port):
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid service port")
    output = {}
    for filename, digest in HASHES.items():
        raw = (folder / filename).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Expected unmodified PasarGuard v5.5.1 " + filename)
        code = raw.decode()
        if filename == "xray.py":
            old = "        self.config.append(json_template)"
            new = f"        self.config.append(pn_profile(json_template, {port}))"
            fn = pn_profile
        else:
            old = '        self._apply_transport_settings(payload, "vless", inbound, path)'
            new = old + f"\n        pn_link(payload, path, inbound.port, {port})"
            fn = pn_link
        if code.count(old) != 1:
            raise ValueError("Unexpected source")
        output[filename] = code.replace(old, new) + "\n\n" + inspect.getsource(fn)
        compile(output[filename], filename, "exec")
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    files = build(args.source, args.port)
    with tempfile.TemporaryDirectory(dir=args.destination.parent) as tmp:
        dest = Path(tmp) / "overlay"
        dest.mkdir()
        for name, body in files.items():
            (dest / name).write_text(body, encoding="utf-8")
        if args.destination.exists():
            parser.error("Choose a fresh destination")
        dest.rename(args.destination)
