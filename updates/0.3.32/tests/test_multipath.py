import base64
import contextlib
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock,patch
from pronet import multipath as m,cli


def plan(count=4):
    return dict(v=1,id='aa1234567890',iran="192.0.2.1",foreign="192.0.2.2",net="10.215.99.0/27",
                port=3443,base=35000,slot=50,count=count)


def keys(n=4):
    return [base64.b64encode(bytes([i+1])*32).decode() for i in range(n)]


class MultipathTests(unittest.TestCase):
    def test_bundle(self):
        for n in (4,8):
            offer=m.bundle(plan(n),"iran",keys(n))
            self.assertEqual(m.unpack(offer,"iran"),(plan(n),keys(n)))
            with self.assertRaises(m.PronetError):m.unpack(offer,"foreign")
        with self.assertRaises(m.PronetError):m.bundle(plan(),"iran",keys(1)*4)

    def test_bad_config(self):
        for changes in (dict(count=5),dict(net="0.0.0.0/0"),dict(slot=-1),dict(port=22),dict(port=35002),
                        dict(iran="host; echo"),dict(base=65534),dict(id="../PLAN")):
            with self.assertRaises((m.PronetError,ValueError)):
                m.validate(dict(plan(),**changes))

    def test_each_lane(self):
        for role in ("iran","foreign"):
            cfg=dict(plan(8),iran6="2001:4860:1::1",foreign6="2001:4860:2::1")
            link=m.Link(Path("."),cfg,role,keys(8))
            self.assertEqual(len({link.outer(i) for i in range(8)}),8)
            self.assertEqual(link.outer(7)[0],"[")
            self.assertNotIn("snat",link.rules())
            self.assertNotIn("masquerade",link.rules())
            self.assertEqual("dnat to" in link.rules(),role=="iran")
            self.assertIn(" drop",link.rules())

    def test_monitored_recovery(self):
        h=m.Health(4)
        self.assertFalse(h.sample([1]*4))
        self.assertEqual(h.sample([1]*4),(0,1,2,3))
        self.assertEqual(h.sample([0,1,0,1]),(0,1,2,3))
        self.assertEqual(h.sample([0,1,0,1]),(1,3))
        self.assertEqual(h.sample([1]*4),(1,3))
        self.assertEqual(h.sample([1]*4),(0,1,2,3))

    def test_routes_are_scoped(self):
        link=m.Link(".",plan(),"foreign",keys())
        with patch.object(m,"run") as run:
            link.route((0,3))
            link.route((0,3))
            self.assertEqual(run.call_count,1)
            self.assertEqual(run.call_args.args.count("nexthop"),2)
            self.assertIn(42050,run.call_args.args)
            link.route(())
            self.assertIn("blackhole",run.call_args.args)
            self.assertNotIn("main",run.call_args.args)

    def test_rollback(self):
        link=m.Link(".",plan(),"iran",keys())
        calls=[]
        def fake(*args,**kwargs):
            calls.append(args)
            if args[:3]==("ip","addr","add"):
                raise m.PronetError("busy")
        with patch.object(link,"preflight"),patch.object(m,"run",side_effect=fake):
            with self.assertRaises(m.PronetError),contextlib.ExitStack() as stack:
                link.setup(stack)
        self.assertEqual(calls[-1],("nft","delete","table","ip","pnm50"))
        self.assertIn(("ip","link","del","pnm50w0"),calls)
        self.assertFalse(any("main" in row for row in calls))

    def test_command_dispatch(self):
        with tempfile.TemporaryDirectory() as d,patch.object(cli,"CONFIG",Path(d)),patch.object(cli,"say"),patch.object(cli,"multipath_menu") as action:
            for role,number in [(None,"7"),("iran","15"),("foreign","7")]:
                if role:cli.write_json(Path(d)/"node.json",{"role":role})
                with patch.object(cli,"ask",return_value=number):
                    cli._wizard_once()
            self.assertEqual(action.call_count,3)
