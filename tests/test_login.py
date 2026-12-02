import secrets
import unittest

from treasury.group_params import G, P, Q, valid_group_element
from treasury.login import (
    make_interactive_commitment,
    make_interactive_response,
    make_noninteractive_response,
    register_login_secret,
    verify_interactive_login,
    verify_noninteractive_login,
)


class LoginSecretTests(unittest.TestCase):
    def test_register_login_secret_returns_a_valid_public_value(self):
        x_M, X_M = register_login_secret("M1", P, Q, G)
        self.assertTrue(0 < x_M < Q)
        self.assertEqual(pow(G, x_M, P), X_M)
        self.assertTrue(valid_group_element(X_M))

    def test_register_login_secret_is_fresh_every_call(self):
        x1, _ = register_login_secret("M1", P, Q, G)
        x2, _ = register_login_secret("M1", P, Q, G)
        self.assertNotEqual(x1, x2)


class InteractiveLoginTests(unittest.TestCase):
    def setUp(self):
        self.x_M, self.X_M = register_login_secret("M1", P, Q, G)

    def test_commitment_is_a_valid_group_element(self):
        k, R = make_interactive_commitment(P, Q, G)
        self.assertTrue(0 < k < Q)
        self.assertEqual(pow(G, k, P), R)
        self.assertTrue(valid_group_element(R))

    def test_honest_proof_is_accepted(self):
        k, R = make_interactive_commitment(P, Q, G)
        e = secrets.randbelow(1 << 128)
        z = make_interactive_response(self.x_M, k, e, Q)
        self.assertTrue(verify_interactive_login(R, z, e, self.X_M, P, Q, G))

    def test_wrong_secret_is_rejected(self):
        k, R = make_interactive_commitment(P, Q, G)
        e = secrets.randbelow(1 << 128)
        wrong_x_M, _ = register_login_secret("M1", P, Q, G)
        z = make_interactive_response(wrong_x_M, k, e, Q)
        self.assertFalse(verify_interactive_login(R, z, e, self.X_M, P, Q, G))

    def test_tampered_response_is_rejected(self):
        k, R = make_interactive_commitment(P, Q, G)
        e = secrets.randbelow(1 << 128)
        z = make_interactive_response(self.x_M, k, e, Q)
        self.assertFalse(verify_interactive_login(R, (z + 1) % Q, e, self.X_M, P, Q, G))

    def test_mismatched_challenge_is_rejected(self):
        k, R = make_interactive_commitment(P, Q, G)
        e = secrets.randbelow(1 << 128)
        z = make_interactive_response(self.x_M, k, e, Q)
        self.assertFalse(verify_interactive_login(R, z, (e + 1) % (1 << 128), self.X_M, P, Q, G))

    def test_replayed_commitment_with_new_challenge_is_rejected(self):
        # Reusing an old (R, z) against a fresh challenge must fail: this is
        # exactly what stops attack A4-style replay against the interactive form.
        k, R = make_interactive_commitment(P, Q, G)
        e1 = secrets.randbelow(1 << 128)
        z = make_interactive_response(self.x_M, k, e1, Q)
        e2 = (e1 + 1) % (1 << 128)
        self.assertFalse(verify_interactive_login(R, z, e2, self.X_M, P, Q, G))

    def test_rejects_out_of_range_and_boolean_inputs(self):
        k, R = make_interactive_commitment(P, Q, G)
        e = secrets.randbelow(1 << 128)
        z = make_interactive_response(self.x_M, k, e, Q)
        self.assertFalse(verify_interactive_login(R, Q, e, self.X_M, P, Q, G))  # z == Q, out of range
        self.assertFalse(verify_interactive_login(R, -1, e, self.X_M, P, Q, G))
        self.assertFalse(verify_interactive_login(R, z, 1 << 128, self.X_M, P, Q, G))  # e too large
        self.assertFalse(verify_interactive_login(0, z, e, self.X_M, P, Q, G))  # R invalid
        self.assertFalse(verify_interactive_login(R, True, e, self.X_M, P, Q, G))  # bool z
        self.assertFalse(verify_interactive_login(R, z, True, self.X_M, P, Q, G))  # bool e


class NonInteractiveLoginTests(unittest.TestCase):
    def setUp(self):
        self.x_M, self.X_M = register_login_secret("M2", P, Q, G)

    def test_honest_proof_is_accepted(self):
        N = secrets.randbelow(1 << 128)
        R, z = make_noninteractive_response("M2", self.x_M, self.X_M, N, P, Q, G)
        self.assertTrue(verify_noninteractive_login("M2", R, z, self.X_M, N, P, Q, G))

    def test_proof_is_bound_to_the_claimed_name(self):
        N = secrets.randbelow(1 << 128)
        R, z = make_noninteractive_response("M2", self.x_M, self.X_M, N, P, Q, G)
        self.assertFalse(verify_noninteractive_login("M3", R, z, self.X_M, N, P, Q, G))

    def test_replaying_a_captured_proof_with_the_same_N_still_verifies_the_equation(self):
        # verify_noninteractive_login only checks the Schnorr equation; it is
        # the caller's job (server-side nonce bookkeeping) to reject a reused
        # N. This pins down that division of responsibility.
        N = secrets.randbelow(1 << 128)
        R, z = make_noninteractive_response("M2", self.x_M, self.X_M, N, P, Q, G)
        self.assertTrue(verify_noninteractive_login("M2", R, z, self.X_M, N, P, Q, G))
        self.assertTrue(verify_noninteractive_login("M2", R, z, self.X_M, N, P, Q, G))

    def test_wrong_N_is_rejected(self):
        N = secrets.randbelow(1 << 128)
        R, z = make_noninteractive_response("M2", self.x_M, self.X_M, N, P, Q, G)
        other_N = (N + 1) % (1 << 128)
        self.assertFalse(verify_noninteractive_login("M2", R, z, self.X_M, other_N, P, Q, G))

    def test_tampered_R_is_rejected(self):
        N = secrets.randbelow(1 << 128)
        R, z = make_noninteractive_response("M2", self.x_M, self.X_M, N, P, Q, G)
        tampered_R = pow(G, 2, P) if R != pow(G, 2, P) else pow(G, 3, P)
        self.assertFalse(verify_noninteractive_login("M2", tampered_R, z, self.X_M, N, P, Q, G))

    def test_rejects_out_of_range_N(self):
        R, z = make_noninteractive_response("M2", self.x_M, self.X_M, 1, P, Q, G)
        self.assertFalse(verify_noninteractive_login("M2", R, z, self.X_M, 1 << 128, P, Q, G))
        self.assertFalse(verify_noninteractive_login("M2", R, z, self.X_M, -1, P, Q, G))


if __name__ == "__main__":
    unittest.main()
