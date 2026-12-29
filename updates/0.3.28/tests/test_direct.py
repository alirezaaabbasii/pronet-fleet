import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from pronet import cli, direct
from tools.pg_direct import fleet_profile, build


class DirectTests(unittest.TestCase):
    def test_plan(self):
        with tempfile.TemporaryDirectory() as root:
            with patch.object(cli, "ROOT", Path(root)), patch.object(cli, "say"), patch.object(cli, "setup_iran") as create, patch.object(cli, "ask", side_effect=[
                    "203.0.113.1","2","example.com","/cert","/key"]):
                out = direct.export("192.0.2.1",2053,cli.ask,cli.say,cli.ROOT)
            create.assert_not_called()
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
            inbound = json.loads((out/"inbound.json").read_text())
            self.assertEqual(inbound["streamSettings"]["xhttpSettings"]["mode"], "auto")
            down, up = json.loads((out/"hosts-guide.json").read_text())
            self.assertTrue(down["disabled"])
            self.assertFalse(up["disabled"])
            self.assertEqual(up["select_download_host"], down["remark"])
            self.assertEqual(up["inbound_tag"], inbound["tag"])
            self.assertEqual(up["port"], down["port"])

    def test_choices(self):
        with tempfile.TemporaryDirectory() as d, patch.object(cli,"CONFIG",Path(d)), patch.object(cli,"say"), patch.object(cli,"direct_menu") as setup:
            for n in ("5","13"):
                if n == "13":
                    cli.write_json(Path(d)/"node.json", {"role":"iran"})
                with patch.object(cli,"ask",side_effect=[n,"1"]):
                    cli._wizard_once()
                setup.assert_called_once_with()
                setup.reset_mock()

    def test_new(self):
        with tempfile.TemporaryDirectory() as d, patch.object(cli,"CONFIG",Path(d)), patch.object(cli,"ROOT",Path(d)), patch.object(cli,"say"), patch.object(cli,"root_linux"), patch.object(cli,"check_tools"), patch("pronet.runtime.inventory",return_value={"ips":["192.0.2.1"]}), patch.object(cli,"port_problem",return_value=None), patch.object(cli,"authorize_port"), patch.object(cli,"new_tunnel") as new:
            cli.write_json(Path(d)/"node.json", {"role":"iran","public_ip":"192.0.2.1","bind_ip":"192.0.2.1"})
            for confirm in ("n","y"):
                with patch.object(cli,"ask",side_effect=["1","3443","203.0.113.2","2","example.org","/cert","/key",confirm]):
                    direct.menu(cli)
                if confirm=="n":
                    new.assert_not_called()
            new.assert_called_once()
            self.assertEqual(new.call_args.args[0],3443)
            self.assertEqual(new.call_args.kwargs["name"],"Hashem-DD-3443")
            with patch.object(cli,"ask",side_effect=["1","2053"]), self.assertRaises(cli.PronetError):
                direct.menu(cli)
            new.assert_called_once()

    def test_input(self):
        for addr in ["127.0.0.1","192.0.2.1","https://example.org/","bad\nname", ""]:
            with self.assertRaises(cli.PronetError):
                direct.plan("192.0.2.1",addr,443,"example.org","/cert","/key")
        with self.assertRaises(ValueError):
            build(b"other panel")

    def test_fallback(self):
        path = "/pronet/dd/2053"
        down = dict(address="example.org", port=2053, network="xhttp", security="tls", xhttpSettings=dict(path=path))
        up = dict(path=path, mode="stream-up", extra=dict(downloadSettings=down))
        main = dict(tag="proxy", protocol="vless", settings=dict(vnext=[dict(address="192.0.2.1",port=2053,users=[dict(id="test")])]),
                    streamSettings=dict(network="xhttp",security="tls",xhttpSettings=up))
        src = dict(outbounds=[main], routing=dict(rules=[dict(outboundTag="block"),dict(outboundTag="proxy")]))
        saved = copy.deepcopy(src)
        result = fleet_profile(src)
        self.assertEqual(src,saved)
        self.assertEqual(result["routing"]["rules"][0],src["routing"]["rules"][0])
        self.assertEqual(result["routing"]["rules"][1]["balancerTag"],"pnf-auto")
        self.assertEqual(result["routing"]["balancers"][0]["fallbackTag"],result["outbounds"][-1]["tag"])
        self.assertEqual(result["outbounds"][-1]["settings"],main["settings"])
        self.assertNotIn("downloadSettings",result["outbounds"][-1]["streamSettings"]["xhttpSettings"]["extra"])
        self.assertEqual(fleet_profile(result),result)
        up["path"]="/other"
        self.assertIs(fleet_profile(src),src)

    def test_reality_and_api(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as d:
            say = Mock()
            folder = direct.export("192.0.2.1",3443,Mock(side_effect=["203.0.113.1","1","example.org"]),say,Path(d))
            secret = json.loads((folder/"inbound.json").read_text())["streamSettings"]["realitySettings"]["privateKey"]
            self.assertEqual(len(secret),43)
            self.assertNotIn(secret,str(say.call_args_list))
            self.assertEqual((folder/"inbound.json").stat().st_mode & 0o777,0o600)
            with patch("http.client.HTTPSConnection") as https, patch("getpass.getpass",return_value="test"), patch("sys.stdin.isatty",return_value=True):
                response = https.return_value.getresponse.return_value
                response.status = 201
                response.read.side_effect = [b'{"id":11,"is_disabled":true}',b'{"id":12,"is_disabled":false}']
                direct.create_hosts(folder, Mock(side_effect=["https://example.org","CREATE"]),say)
                calls = https.return_value.request.call_args_list
                self.assertEqual(len(calls),2)
                self.assertTrue(json.loads(calls[0].args[2])["is_disabled"])
                self.assertEqual(json.loads(calls[1].args[2])["transport_settings"]["xhttp_settings"]["download_settings"],11)
                with self.assertRaises(cli.PronetError):
                    direct.create_hosts(folder,Mock(),say)
