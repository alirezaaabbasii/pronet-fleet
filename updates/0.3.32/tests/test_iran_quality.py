import contextlib
import io
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from pronet import cli, model, runtime, learning, wire, report
from pronet.common import PronetError, secret
from pronet.controller import Controller, reach_window


def sample(n=4, rounds=5, **changes):
    row = dict(profile="frp-tls", test_quality="iran", echo_rounds=rounds, attempts=1,
               passed=True, echo_ms=[22]*n, success_ratio=n/rounds, integrity=True,
               half_close=True, after_idle=True, download_mbps=22, upload_mbps=22,
               seconds=3, errors=[])
    return dict(row, **changes)


class IranTests(unittest.TestCase):
    def test_english_options_and_default(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(cli,'CONFIG',Path(tmp)), \
                patch.object(cli,'ROOT',Path(tmp)), patch.object(cli,'setup_iran') as setup:
            for installed, number in ((False,'8'), (True,'16')):
                if installed:
                    cli.write_json(Path(tmp)/'node.json',{'role':'iran'})
                out=io.StringIO()
                with patch.object(cli,'ask',side_effect=[number,'1']),contextlib.redirect_stdout(out):
                    cli._wizard_once()
                    self.assertEqual(setup.call_args.args[0].quality,'iran')
                    cli._wizard_once()
                    setup.assert_called_with()
                self.assertIn(number+') Iran (Unstable Network)',out.getvalue())
                self.assertTrue(out.getvalue().isascii())

    def test_scoped(self):
        req=dict(public_ip='192.0.2.4', name='trial')
        self.assertEqual(model.validate_request(req)['quality'],'balanced')
        self.assertEqual(model.validate_request(dict(req,quality='iran'))['quality'],'iran')
        for key in ('gaming','emergency'):
            with self.assertRaises(PronetError):
                model.validate_request(dict(req,quality='iran',**{key:True}))
        self.assertEqual(reach_window({'request':req}),20)
        self.assertEqual(reach_window({'request':dict(req,quality='iran')}),40)

    def test_thresholds(self):
        for rounds,n in ((5,4),(15,12)):
            self.assertTrue(model.ranking([sample(n,rounds)]))
            self.assertFalse(model.ranking([sample(n-1,rounds)]))
            self.assertFalse(model.ranking([sample(n,rounds,test_quality='balanced')]))
            self.assertFalse(model.ranking([sample(n-1,rounds,success_ratio=.8)]))
            for field in ('half_close','after_idle','integrity','upload_mbps','download_mbps'):
                self.assertFalse(model.ranking([sample(n,rounds,**{field:False})]))

    def test_rank_and_report(self):
        rows=[sample(4,upload_mbps=400,download_mbps=400),sample(5,profile='gre')]
        self.assertEqual(model.ranking(rows)[0]['profile'],'gre')
        self.assertIn('echo 4/5',report._summary_line(rows[0]))

    def test_memory_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            memory=learning.CarrierMemory(Path(tmp)/'db')
            pair={'request':{'quality':'iran'}}
            memory.record(pair,[sample()])
            self.assertEqual(memory.summary()['records'],0)
            store=type('Store',(),{'learning':memory})()
            self.assertTrue(Controller(store).learned_plan(pair,['gre'])['bypassed'])

    def test_retry_and_limit(self):
        for n in (2,3,4):
            with patch.object(runtime,'benchmark', side_effect=[sample(3)]*(n-1)+[sample(4)]) as run, patch.object(runtime.time,'sleep'):
                row=runtime.unstable_benchmark(None,None,{'screen_only':True},None,lambda *_:None)
                self.assertEqual(row['passed'],n<=3)
                self.assertEqual(run.call_count,min(n,3))

    def test_corruption_not_retried(self):
        with patch.object(runtime,'benchmark',return_value=sample(12,15,integrity=False)) as run:
            row=runtime.unstable_benchmark(None,None,{'long_test':True},None,lambda *_:None)
            self.assertFalse(row['passed'])
            self.assertEqual(run.call_count,1)
            self.assertEqual(run.call_args.kwargs['idle'],5)
            self.assertEqual(run.call_args.kwargs['size'],1048576)

    def test_loopback_transfer_with_lost_echo(self):
        key=secret()
        with wire.ProbeServer(('127.0.0.1',0),key) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True)
            worker.start()
            try:
                real=wire.echo
                for long,missing in ((False,1),(True,3)):
                    misses=iter([True]*missing)
                    def echo(*args):
                        if next(misses,False): raise TimeoutError()
                        return real(*args)
                    with patch.object(wire,'echo',echo):
                        row=runtime.unstable_benchmark(server.server_address,key,
                            {'long_test':long,'screen_only':not long},None,lambda *_:None)
                    self.assertEqual(row['success_ratio'],.8)
                    self.assertTrue(row['passed'] and row['integrity'] and row['after_idle'])
                    self.assertEqual(row['attempts'],1)
            finally:
                server.shutdown()
                worker.join()
