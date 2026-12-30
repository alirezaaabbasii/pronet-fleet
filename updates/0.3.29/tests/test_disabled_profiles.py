import unittest
from pronet import model, gaming
from pronet.controller import Controller
from pronet.common import PronetError

OFF = {'bp-l3-quic','bp-l3-quic-reverse','bp-quic','frp-quic'}

class ProfileExclusions(unittest.TestCase):
    def test_lists(self):
        self.assertEqual(set(model.PROFILES)-set(model.TEST_PROFILES), OFF)
        for names,count in [(model.DEFAULT_PROFILES,20),(model.NORMAL_PROFILES,21),(gaming.GAMING_PROFILES,8)]:
            self.assertEqual(len(names),count)
            self.assertFalse(OFF.intersection(names))

    def test_explicit(self):
        for name in OFF:
            with self.assertRaisesRegex(PronetError, 'disabled'):
                model.validate_request(dict(name='test',public_ip='192.0.2.1',profiles=['gre',name],full_test=True))

    def test_recovery_and_forced(self):
        for force in [False,True]:
            self.assertEqual(Controller(None).learned_plan({},list(OFF)+['gre'],force)['profiles'],['gre'])

    def test_legacy_indices(self):
        self.assertEqual([list(model.PROFILES).index(p) for p in ('frp-tls','gre','parsa-spoof')],[7,21,25])
        self.assertIn('bp-l3-quic',gaming.GAMING_ADAPTERS)
