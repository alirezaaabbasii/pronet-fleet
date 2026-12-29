"""Offline opt-in adapter for the stock PasarGuard v5.6.0 Xray subscription builder."""
import argparse
import hashlib
import inspect
from pathlib import Path

SOURCE_SHA256 = "dff22befa87b906436896d474f1cad0a998f8a555b05f8c66c6f16fa42c90273"


def fleet_profile(original):
    """Match only the dedicated TLS XHTTP path. Never mutate the panel template."""
    import copy
    try:
        if any(k in original for k in ("observatory", "burstObservatory")):
            return original
        config = copy.deepcopy(original)
        routes = config.setdefault("routing", {})
        if routes.get("balancers") or routes.get("script"):
            return original
        outs = config["outbounds"]
        main = outs[0]
        if (main["protocol"] != "vless" or main["tag"] != "proxy"
                or any(o.get("tag", "").startswith(("proxy", "pnf-")) for o in outs[1:])):
            return original
        target, = main["settings"]["vnext"]
        stream = main["streamSettings"]
        network = stream["network"]
        if network not in ("xhttp", "splithttp") or stream["security"] not in ("tls", "reality"):
            return original
        key = network + "Settings"
        up = stream[key]
        down = up["extra"]["downloadSettings"]
        if (up["path"] != "/pronet/dd/" + str(target["port"])
                or up.get("mode") not in ("auto", "stream-up", "packet-up")
                or not down["address"] or down["address"] == target["address"]
                or down["port"] != target["port"] or down["security"] != stream["security"]
                or down["network"] != network or down[key]["path"] != up["path"]):
            return original
        backup = copy.deepcopy(main)
        backup["tag"] = "pnf-iran"
        del backup["streamSettings"][key]["extra"]["downloadSettings"]
        outs.append(backup)
        rules = routes.setdefault("rules", [])
        for rule in rules:
            if rule.get("outboundTag") == "proxy":
                del rule["outboundTag"]
                rule["balancerTag"] = "pnf-auto"
        rules.append({"type": "field", "network": "tcp,udp", "balancerTag": "pnf-auto"})
        routes["balancers"] = [{"tag": "pnf-auto", "selector": ["proxy"],
                                "strategy": {"type": "roundRobin"}, "fallbackTag": "pnf-iran"}]
        config["observatory"] = {"subjectSelector": ["proxy"], "probeInterval": "30s",
                                 "probeUrl": "https://www.google.com/generate_204"}
        return config
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return original


def build(src):
    if hashlib.sha256(src).hexdigest() != SOURCE_SHA256:
        raise ValueError("Expected unmodified PasarGuard panel v5.6.0 app/subscription/xray.py")
    marker = "        self.config.append(json_template)"
    body = src.decode().replace(marker, "        self.config.append(fleet_profile(json_template))")
    body += "\n\n" + inspect.getsource(fleet_profile)
    compile(body, "xray.py", "exec")
    return body


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        result = build(args.source.read_bytes())
        with args.destination.open("x", encoding="utf-8") as file:
            file.write(result)
    except (OSError, ValueError) as error:
        parser.error(str(error))
