"""Lagrange coefficients, h_i, combining and generic threshold decryption (Malak, M2)."""
import unittest

from m2_fixtures import deal, elgamal

from treasury.group_params import G, P, Q
from treasury.opening import (InsufficientShares, combine_decryption_shares,
                              threshold_decrypt)
from treasury.sharing import lagrange_coefficient, verification_key


def f_at(coefficients, x, q=Q):
    return sum(a * pow(x, j, q) for j, a in enumerate(coefficients)) % q


class LagrangeTests(unittest.TestCase):
    def test_small_example_by_hand(self):
        # q = 11, S = {1, 2, 3}: lambda_1 = 2*3/((2-1)(3-1)) = 3,
        # lambda_2 = 1*3/((1-2)(3-2)) = -3 = 8, lambda_3 = 1*2/((1-3)(2-3)) = 1.
        self.assertEqual([lagrange_coefficient(i, [1, 2, 3], 11) for i in (1, 2, 3)],
                         [3, 8, 1])

    def test_coefficients_rebuild_f0_for_any_subset(self):
        # Only used here, on a test polynomial, to show the weights are right.
        for t, subsets in ((3, ([1, 3, 5], [2, 4, 5], [1, 2, 3])),
                           (2, ([1, 4], [2, 3])), (4, ([1, 2, 3, 5], [2, 3, 4, 5]))):
            coefficients = [12345 + t, 678, 91011, 1213][:t]
            for S in subsets:
                rebuilt = sum(lagrange_coefficient(i, S, Q) * f_at(coefficients, i)
                              for i in S) % Q
                self.assertEqual(rebuilt, coefficients[0], (t, S))

    def test_invalid_selections_refused(self):
        for i, S in ((1, [1, 1, 2]), (4, [1, 2, 3]), (0, [0, 1, 2]), (1, [1, Q]),
                     (True, [1, 2]), (1, "123")):
            with self.assertRaises(ValueError, msg=(i, S)):
                lagrange_coefficient(i, S, Q)


class VerificationKeyTests(unittest.TestCase):
    def test_matches_handout_formula_and_share(self):
        coefficients, shares, C = deal(3, 5)
        for i in range(1, 6):
            handout = (C[0] * pow(C[1], i, P) * pow(C[2], i * i, P)) % P
            self.assertEqual(verification_key(i, C, P, Q), handout)
            self.assertEqual(verification_key(i, C, P, Q), pow(G, shares[i], P))

    def test_general_t(self):
        for t in (2, 4, 5):
            _, shares, C = deal(t, 5)
            for i, s_i in shares.items():
                self.assertEqual(verification_key(i, C, P, Q), pow(G, s_i, P))

    def test_bad_input(self):
        for i, C in ((0, [4]), (1, []), (1, [True]), (True, [4])):
            with self.assertRaises(ValueError):
                verification_key(i, C, P, Q)


class CombineTests(unittest.TestCase):
    def setUp(self):
        _, self.shares, self.C = deal(3, 5)
        self.m = pow(G, 424242, P)
        self.c1, self.c2 = elgamal(self.C[0], self.m)

    def d(self, *indices):
        return {i: pow(self.c1, self.shares[i], P) for i in indices}

    def test_required_subsets_give_the_same_m(self):
        for S in ((1, 3, 5), (2, 4, 5), (1, 2, 3), (3, 4, 5)):
            self.assertEqual(threshold_decrypt(self.c1, self.c2, self.d(*S), 3, P, Q), self.m)

    def test_combined_D_is_h_to_the_r(self):
        D = combine_decryption_shares(self.d(1, 3, 5), P, Q)
        self.assertEqual((self.c2 * pow(D, -1, P)) % P, self.m)

    def test_two_members_cannot_open(self):
        with self.assertRaises(InsufficientShares):
            threshold_decrypt(self.c1, self.c2, self.d(1, 3), 3, P, Q)
        # Even combining the two anyway (as if t were 2) gives the wrong m.
        D = combine_decryption_shares(self.d(1, 3), P, Q)
        self.assertNotEqual((self.c2 * pow(D, -1, P)) % P, self.m)

    def test_more_than_t_uses_t_and_still_opens(self):
        self.assertEqual(threshold_decrypt(self.c1, self.c2, self.d(1, 2, 3, 4, 5), 3, P, Q),
                         self.m)

    def test_cheating_share_changes_m(self):
        shares = self.d(1, 3, 5)
        shares[3] = (shares[3] * G) % P  # attack A5's d_3 * g
        self.assertNotEqual(threshold_decrypt(self.c1, self.c2, shares, 3, P, Q), self.m)

    def test_other_thresholds(self):
        for t, n, S in ((2, 4, (1, 4)), (2, 4, (2, 3)), (4, 5, (1, 2, 3, 5)), (5, 5, (1, 2, 3, 4, 5))):
            _, shares, C = deal(t, n)
            m = pow(G, 99 + t, P)
            c1, c2 = elgamal(C[0], m)
            d = {i: pow(c1, shares[i], P) for i in S}
            self.assertEqual(threshold_decrypt(c1, c2, d, t, P, Q), m, (t, n, S))
            with self.assertRaises(InsufficientShares):
                threshold_decrypt(c1, c2, dict(list(d.items())[:t - 1]), t, P, Q)

    def test_m3_style_aggregate(self):
        # M3 reuse: multiply ElGamal ballots, threshold-decrypt to g^T.
        votes = [1, 0, 1, 1, 0]
        C1, C2 = 1, 1
        for v in votes:
            c1, c2 = elgamal(self.C[0], pow(G, v, P))
            C1, C2 = (C1 * c1) % P, (C2 * c2) % P
        d = {i: pow(C1, self.shares[i], P) for i in (2, 4, 5)}
        self.assertEqual(threshold_decrypt(C1, C2, d, 3, P, Q), pow(G, sum(votes), P))

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            combine_decryption_shares({1: 1, 2: 4}, P, Q)          # 1 is not accepted
        with self.assertRaises(ValueError):
            combine_decryption_shares({0: 4}, P, Q)
        with self.assertRaises(ValueError):
            threshold_decrypt(P - 1, self.c2, self.d(1, 3, 5), 3, P, Q)  # c1 outside subgroup
        with self.assertRaises(ValueError):
            threshold_decrypt(self.c1, self.c2, self.d(1, 3, 5), 0, P, Q)


if __name__ == "__main__":
    unittest.main()
