"""Member side of M2: make_decryption_share and the share-file reader (Kiki).

These check the prover side on its own; test_m2_member.py then drives it end to
end against Malak's server opener, and Malak's test_decryption_proofs.py checks
the verifier. The fixture `prove` is only a stand-in used by Malak's tests; here
the real treasury.opening.make_decryption_share is exercised.
"""
import json
from pathlib import Path
import tempfile
import unittest
import unittest.mock

from m2_fixtures import deal, elgamal, make_vault

from treasury import role_files
from treasury.config import GROUP, MEMBER_NAMES
from treasury.group_params import G, P, Q
from treasury.opening import (decryption_challenge, make_decryption_share,
                              threshold_decrypt, verify_decryption_share)
from treasury.sharing import verification_key


class MakeDecryptionShareTests(unittest.TestCase):
    def setUp(self):
        self.coeffs, self.shares, self.C = deal(3, 5)
        self.c1, _ = elgamal(self.C[0], pow(G, 9, P))
        self.h = {i: verification_key(i, self.C, P, Q) for i in self.shares}

    def test_honest_share_satisfies_both_equations(self):
        for i, s_i in self.shares.items():
            d_i, proof = make_decryption_share(s_i, i, self.c1, self.C)
            self.assertEqual(d_i, pow(self.c1, s_i, P))
            self.assertEqual(set(proof), {"T1", "T2", "z"})
            self.assertTrue(all(isinstance(proof[k], int) for k in proof))
            self.assertTrue(0 <= proof["z"] < Q)
            # recomputing e from the published values reproduces the challenge
            e = decryption_challenge(i, self.c1, self.h[i], d_i, proof["T1"], proof["T2"], Q)
            self.assertEqual(pow(G, proof["z"], P), (proof["T1"] * pow(self.h[i], e, P)) % P)
            self.assertEqual(pow(self.c1, proof["z"], P), (proof["T2"] * pow(d_i, e, P)) % P)
            self.assertTrue(verify_decryption_share(i, self.c1, self.h[i], d_i, proof, P, Q, G))

    def test_fresh_randomness_each_call(self):
        first = make_decryption_share(self.shares[2], 2, self.c1, self.C)[1]
        second = make_decryption_share(self.shares[2], 2, self.c1, self.C)[1]
        self.assertNotEqual(first["T1"], second["T1"])  # a reused w would repeat T1
        self.assertNotEqual(first["z"], second["z"])

    def test_a5_cheat_keeps_the_proof_but_fails_the_second_equation(self):
        # The cheat proves knowledge of s_3 (equation one holds) but ships
        # d_3 * g, so c_1^z == T_2 * d_i^e cannot hold.
        forged = (pow(self.c1, self.shares[3], P) * G) % P
        d_i, proof = make_decryption_share(self.shares[3], 3, self.c1, self.C, d_i=forged)
        self.assertEqual(d_i, forged)
        self.assertFalse(verify_decryption_share(3, self.c1, self.h[3], d_i, proof, P, Q, G))

    def test_two_subsets_recover_the_same_plaintext(self):
        vault, shares, _ = make_vault(3, 5)
        C, c1, c2 = list(vault.commitments), vault.c1, vault.c2
        values = []
        for subset in ([1, 3, 5], [2, 4, 5]):
            collected = {}
            for i in subset:
                d_i, proof = make_decryption_share(shares[i], i, c1, C)
                self.assertTrue(verify_decryption_share(
                    i, c1, verification_key(i, C, P, Q), d_i, proof, P, Q, G))
                collected[i] = d_i
            values.append(threshold_decrypt(c1, c2, collected, 3, P, Q))
        self.assertEqual(values[0], values[1])

    def test_explicit_group_parameters_match_the_defaults(self):
        # The function takes (p, q, g) so M3 can reuse it for the tally under the
        # same vault key; passing them explicitly must behave like the defaults.
        # (A toy group cannot be used here: the shared valid_group_element the
        # verifier calls is fixed to the project's group.)
        d_i, proof = make_decryption_share(self.shares[4], 4, self.c1, self.C, p=P, q=Q, g=G)
        self.assertEqual(d_i, pow(self.c1, self.shares[4], P))
        self.assertTrue(verify_decryption_share(4, self.c1, self.h[4], d_i, proof, P, Q, G))

    def test_rejects_malformed_inputs(self):
        for bad in (dict(share=-1), dict(share=Q), dict(member_index=0),
                    dict(c1=1), dict(c1=P)):
            kwargs = dict(share=self.shares[1], member_index=1, c1=self.c1, commitments=self.C)
            kwargs.update(bad)
            with self.assertRaises(ValueError, msg=bad):
                make_decryption_share(kwargs["share"], kwargs["member_index"], kwargs["c1"],
                                      kwargs["commitments"])


class LoadShareTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="m2-share-", ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.data = Path(self._tmp.name)
        patcher = unittest.mock.patch.object(role_files, "DATA_DIR", self.data)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, name, value):
        path = self.data / name
        path.mkdir(parents=True, exist_ok=True)
        (path / "share.json").write_text(json.dumps(value), encoding="utf-8")

    def good(self, name="M3", index=3, share=0x2a):
        return {"group": GROUP, "name": name, "index": index, "share": format(share, "x")}

    def test_reads_own_valid_share(self):
        self.write("M3", self.good(share=1234))
        self.assertEqual(role_files.load_share("M3"), (3, 1234))

    def test_missing_file_is_a_clear_error(self):
        with self.assertRaises(ValueError):
            role_files.load_share("M2")

    def test_rejects_wrong_group_name_index_or_range(self):
        cases = [
            self.good(name="M3", index=2),                       # index must be 3 for M3
            {**self.good(), "group": "10000001-10000002-10000003"},
            {**self.good(), "name": "M4"},                       # name does not match file owner M3
            {**self.good(), "share": format(Q, "x")},            # share out of range
            {**self.good(), "extra": 1},
        ]
        for value in cases:
            self.write("M3", value)
            with self.assertRaises(ValueError, msg=value):
                role_files.load_share("M3")

    def test_only_members_have_shares(self):
        with self.assertRaises(ValueError):
            role_files.load_share("server")


if __name__ == "__main__":
    unittest.main()
