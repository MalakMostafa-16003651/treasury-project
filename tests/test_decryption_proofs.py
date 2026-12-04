"""Chaum-Pedersen decryption-share proof verification (Malak, M2)."""
import hashlib
import json
import unittest

from m2_fixtures import deal, elgamal, prove

from treasury.config import GROUP
from treasury.group_params import G, P, Q
from treasury.opening import (check_decryption_proof, decryption_challenge,
                              verify_decryption_share)
from treasury.sharing import verification_key


class ProofTests(unittest.TestCase):
    def setUp(self):
        _, self.shares, self.C = deal(3, 5)
        self.c1, _ = elgamal(self.C[0], pow(G, 7, P))
        self.h = {i: verification_key(i, self.C, P, Q) for i in self.shares}

    def verify(self, i, d_i, proof, h_i=None):
        return verify_decryption_share(i, self.c1, self.h[i] if h_i is None else h_i,
                                       d_i, proof, P, Q, G)

    def test_challenge_is_the_handout_hash(self):
        i, d_i, T1, T2 = 3, 11, 13, 17
        items = ["ICS505", GROUP, "dec", "3", format(self.c1, "x"), format(self.h[3], "x"),
                 "b", "d", "11"]
        expected = int.from_bytes(hashlib.sha256(
            json.dumps(items, separators=(",", ":")).encode()).digest(), "big") % Q
        self.assertEqual(decryption_challenge(i, self.c1, self.h[3], d_i, T1, T2, Q), expected)

    def test_honest_share_verifies_for_every_member(self):
        for i, s_i in self.shares.items():
            d_i, proof = prove(i, s_i, self.c1, self.C)
            self.assertTrue(self.verify(i, d_i, proof))
            self.assertEqual(check_decryption_proof(i, self.c1, self.h[i], d_i, proof, P, Q, G)
                             | {"e": 0}, {"e": 0, "first": True, "second": True})

    def test_a5_cheat_d_times_g_fails_second_equation(self):
        d_honest = pow(self.c1, self.shares[3], P)
        d_i, proof = prove(3, self.shares[3], self.c1, self.C, d_i=(d_honest * G) % P)
        checks = check_decryption_proof(3, self.c1, self.h[3], d_i, proof, P, Q, G)
        self.assertTrue(checks["first"])
        self.assertFalse(checks["second"])
        self.assertFalse(self.verify(3, d_i, proof))

    def test_a6_share_not_matching_commitments_fails_first_equation(self):
        bad_share = (self.shares[4] + 1) % Q
        d_i, proof = prove(4, bad_share, self.c1, self.C)
        checks = check_decryption_proof(4, self.c1, self.h[4], d_i, proof, P, Q, G)
        self.assertFalse(checks["first"])
        self.assertFalse(self.verify(4, d_i, proof))

    def test_proof_is_bound_to_member_index(self):
        d_i, proof = prove(3, self.shares[3], self.c1, self.C)
        self.assertFalse(self.verify(4, d_i, proof))            # M3's proof checked as M4
        self.assertFalse(self.verify(3, d_i, proof, h_i=self.h[4]))

    def test_changed_proof_values_fail(self):
        d_i, proof = prove(2, self.shares[2], self.c1, self.C)
        for key, change in (("z", lambda v: (v + 1) % Q), ("T1", lambda v: (v * G) % P),
                            ("T2", lambda v: (v * G) % P)):
            self.assertFalse(self.verify(2, d_i, {**proof, key: change(proof[key])}), key)

    def test_malformed_input_is_rejected_not_raised(self):
        d_i, proof = prove(1, self.shares[1], self.c1, self.C)
        bad_proofs = [None, {}, {"T1": proof["T1"], "T2": proof["T2"]},
                      {**proof, "extra": 1}, {**proof, "z": Q}, {**proof, "z": -1},
                      {**proof, "z": True}, {**proof, "T1": 1}, {**proof, "T1": P - 1},
                      {**proof, "T2": "ab"}]
        for bad in bad_proofs:
            self.assertFalse(self.verify(1, d_i, bad), bad)
        for bad_d in (1, 0, P, P - 1, True):  # P-1 has order 2: not in the subgroup
            self.assertFalse(self.verify(1, bad_d, proof), bad_d)
        self.assertFalse(self.verify(0, d_i, proof, h_i=self.h[1]))


if __name__ == "__main__":
    unittest.main()
