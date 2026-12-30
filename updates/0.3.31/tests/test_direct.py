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
            self.assertEqual(down["host"],"")
            self.assertEqual(direct.host_payload(up,3)["host"],[])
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

    @patch.object(direct,"sarab_binary",return_value="/usr/local/bin/hashem")
    @patch("subprocess.run")
    def test_official_iran(self, run, binary):
        from unittest.mock import Mock
        run.return_value.returncode = 0
        with tempfile.TemporaryDirectory() as d, patch.object(cli,"CONFIG",Path(d)), patch.object(cli,"ROOT",Path(d)), patch.object(cli,"say"), patch.object(cli,"root_linux"), patch("pronet.runtime.inventory",return_value={"ips":["192.0.2.1"]}), patch.object(cli,"port_problem",return_value=None), patch.object(cli,"new_tunnel") as new, patch.object(direct,"export") as export:
            cli.write_json(Path(d)/"node.json", {"role":"iran","public_ip":"192.0.2.1","bind_ip":"192.0.2.1"})
            for option in ("1","6"):
                with patch.object(cli,"ask",side_effect=[option,"3443","8.8.8.8","SARAB"]):
                    direct.menu(cli)
                run.assert_called_once_with(["/usr/local/bin/hashem","sarab","iran","8.8.8.8","3443"],check=False)
                run.reset_mock()
            export.assert_called_once()
            with patch.object(cli,"ask",side_effect=["1","2053"]), self.assertRaises(cli.PronetError):
                direct.menu(cli)
            new.assert_not_called()

    def test_foreign_and_missing_license(self):
        with tempfile.TemporaryDirectory() as d, patch.object(cli,"CONFIG",Path(d)), patch.object(cli,"say"), patch.object(cli,"root_linux"), patch.object(direct,"sarab_binary",return_value="/usr/local/bin/hashem"), patch.object(cli,"new_tunnel") as new, patch("subprocess.run") as run:
            run.return_value.returncode=1
            with patch.object(cli,"ask",side_effect=["3","FOREIGN"]), self.assertRaises(cli.PronetError):
                direct.menu(cli)
            run.assert_called_once_with(["/usr/local/bin/hashem","sarab","foreign"],check=False)
            new.assert_not_called()

    def test_old_kernel(self):
        with patch("platform.release", return_value="6.5.9"), self.assertRaises(cli.PronetError):
            direct.sarab_binary()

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


class IndependentTests(unittest.TestCase):
    def test_no_hashem(self):
        from unittest.mock import Mock
        cli_mock = Mock()
        with tempfile.TemporaryDirectory() as d, patch.object(direct,"sarab_binary",side_effect=AssertionError), patch("pronet.runtime.inventory",return_value={"ips":["192.0.2.1"]}):
            cli_mock.CONFIG=cli_mock.ROOT=Path(d)
            (Path(d)/"node.json").touch()
            cli_mock.node_config.return_value={"role":"iran"}
            cli_mock.tunnel_address.return_value=("192.0.2.1","192.0.2.1")
            cli_mock.HUB_PORTS=[]
            cli_mock.port_problem.return_value=""
            cli_mock.ask.side_effect=["1","3443","8.8.8.8","example.org","y"]
            direct.menu(cli_mock,independent=True)
            cli_mock.new_tunnel.assert_called_once_with(3443,name="Pronet-Direct-3443",public_ip="192.0.2.1",bind_ip="192.0.2.1",direct_peer="8.8.8.8")
            folder=next((Path(d)/"pronet-direct").iterdir())
            hosts=json.loads((folder/"hosts-guide.json").read_text())
            c=direct.profile(hosts,"3b241101-e2bb-4255-8caf-4136c566a962")
            self.assertNotIn("privateKey",json.dumps(c))
            a,b=c["outbounds"]
            self.assertEqual(a["settings"], b["settings"])
            self.assertEqual(a["settings"]["vnext"][0]["address"],"192.0.2.1")
            self.assertEqual(a["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]["address"],"8.8.8.8")
            self.assertNotIn("downloadSettings",json.dumps(b))
            self.assertEqual(c["routing"]["balancers"][0]["fallbackTag"],b["tag"])

    def test_lane_eligibility(self):
        from pronet.runtime import Runtime
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as d:
            d=Path(d)
            runtime=Mock()
            plan=dict(role="iran",profile="frp-tls",foreign_ip="8.8.8.8",inbound_port=3443,pair_id="a"*24,data_port=2000)
            other=dict(plan,profile="chisel",data_port=2010,token="other")
            cli.write_json(d/"chisel"/"plan.json",other)
            runtime.validate.return_value=other
            gw=d/"gateway.json"
            cli.write_json(gw,{"active_backend":["127.0.0.1",2000]})
            row={"state":"OK","healthy_probes":2}
            sel=dict(active="frp-tls",profiles=["frp-tls","chisel"],last_probe="OK",standby_health={"chisel":row})
            def lane():
                Runtime.direct_lane(runtime,d,sel,plan,100)
                return cli.read_json(gw).get("direct_lane")
            self.assertIsNone(lane())
            cli.write_json(d/"pronet-direct.json",{"foreign_ip":"8.8.8.8","port":3443})
            self.assertEqual(lane()["active_backend"][1],2010)
            row["unstable"]=True
            self.assertIsNone(lane())
            row["unstable"]=False
            other["foreign_ip"]="8.8.4.4"
            self.assertIsNone(lane())


class LocalTransferTests(unittest.IsolatedAsyncioTestCase):
    async def test_two_real_tcp_paths(self):
        import asyncio,time
        from pronet.wire import Gateway
        async def echo(r,w,tag):
            try:
                w.write(tag+await r.readexactly(4))
                await w.drain()
            finally:
                w.close()
        servers=[await asyncio.start_server(lambda r,w,t=t:echo(r,w,t),"127.0.0.1",0) for t in (b"A",b"B")]
        with tempfile.TemporaryDirectory() as d:
            cfg=Path(d)/"gateway.json"
            conf=dict(bind_ip="127.0.0.1",port=0,active_backend=servers[0].sockets[0].getsockname(),
                      direct_lane=dict(expires=time.time()+60,active_backend=servers[1].sockets[0].getsockname()))
            cli.write_json(cfg,conf)
            gateway=Gateway(cfg,Path(d)/"stats.json")
            addr=await gateway.start()
            async def check(tag):
                r,w=await asyncio.open_connection(*addr)
                try:
                    w.write(b"test")
                    self.assertEqual(await asyncio.wait_for(r.readexactly(5),2),tag+b"test")
                finally:
                    w.close()
                    await w.wait_closed()
            try:
                await check(b"A")
                await check(b"B")
                servers[1].close()
                await servers[1].wait_closed()
                await check(b"A")
                await check(b"A")
                self.assertEqual(gateway.stats["direct_lane_retries"],1)
            finally:
                await gateway.close()
                for server in servers:
                    server.close()
                    await server.wait_closed()
