"""Shamir sharing: evaluate_polynomial, make_shares, verify_share (Lama, M2)."""
import unittest

from treasury.group_params import G, P, Q
from treasury.sharing import evaluate_polynomial, make_shares, verification_key, verify_share


class EvaluatePolynomialTests(unittest.TestCase):
    def test_matches_direct_sum(self):
        coefficients = [5, 7, 11]
        for x in (0, 1, 2, 3, Q - 1):
            expected = sum(a * pow(x, j, Q) for j, a in enumerate(coefficients)) % Q
            self.assertEqual(evaluate_polynomial(coefficients, x, Q), expected)

    def test_constant_polynomial_is_the_secret_everywhere(self):
        self.assertEqual(evaluate_polynomial([42], 0, Q), 42)
        self.assertEqual(evaluate_polynomial([42], 7, Q), 42)

    def test_rejects_bad_input(self):
        for coefficients, x in (([], 1), ([1, True], 1), ([1, Q], 1), ([1], True)):
            with self.assertRaises(ValueError, msg=(coefficients, x)):
                evaluate_polynomial(coefficients, x, Q)


class MakeSharesTests(unittest.TestCase):
    def test_shares_match_evaluate_polynomial_and_commitments(self):
        secret = 12345
        for t, n in ((3, 5), (1, 1), (2, 4), (5, 5)):
            coefficients, shares = make_shares(secret, t, n, Q)
            self.assertEqual(len(coefficients), t)
            self.assertEqual(coefficients[0], secret)
            self.assertEqual(len(shares), n)
            for i in range(1, n + 1):
                self.assertEqual(shares[i - 1], evaluate_polynomial(coefficients, i, Q))
            commitments = [pow(G, a, P) for a in coefficients]
            for i in range(1, n + 1):
                self.assertEqual(pow(G, shares[i - 1], P),
                                 verification_key(i, commitments, P, Q))

    def test_fresh_every_call(self):
        _, shares_a = make_shares(1, 3, 5, Q)
        _, shares_b = make_shares(1, 3, 5, Q)
        self.assertNotEqual(shares_a, shares_b)

    def test_t_equals_n_equals_1_is_the_secret_itself(self):
        coefficients, shares = make_shares(99, 1, 1, Q)
        self.assertEqual(coefficients, [99])
        self.assertEqual(shares, [99])

    def test_rejects_bad_input(self):
        for secret, t, n in ((1, 0, 5), (1, 6, 5), (1, 3, 2), (Q, 3, 5), (True, 3, 5)):
            with self.assertRaises(ValueError, msg=(secret, t, n)):
                make_shares(secret, t, n, Q)


class VerifyShareTests(unittest.TestCase):
    def setUp(self):
        self.secret = 54321
        self.t, self.n = 3, 5
        self.coefficients, self.shares = make_shares(self.secret, self.t, self.n, Q)
        self.commitments = [pow(G, a, P) for a in self.coefficients]

    def test_accepts_every_honest_share(self):
        for i in range(1, self.n + 1):
            self.assertTrue(
                verify_share(self.shares[i - 1], i, self.commitments, P, Q, G))

    def test_rejects_a_tampered_share(self):
        tampered = (self.shares[0] + 1) % Q
        self.assertFalse(verify_share(tampered, 1, self.commitments, P, Q, G))

    def test_rejects_a_share_claimed_for_the_wrong_index(self):
        self.assertFalse(verify_share(self.shares[0], 2, self.commitments, P, Q, G))

    def test_rejects_malformed_input_without_raising(self):
        bad = (-1, Q, True, "5", None)
        for share in bad:
            with self.subTest(share=share):
                self.assertFalse(verify_share(share, 1, self.commitments, P, Q, G))
        for index in (0, True, "1", []):
            with self.subTest(index=index):
                self.assertFalse(verify_share(self.shares[0], index, self.commitments, P, Q, G))
        for commitments in ([], [True], None):
            with self.subTest(commitments=commitments):
                self.assertFalse(verify_share(self.shares[0], 1, commitments, P, Q, G))


if __name__ == "__main__":
    unittest.main()
