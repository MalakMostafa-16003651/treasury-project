import unittest

from treasury.group_params import G, P, Q, valid_group_element


class GroupParamsTests(unittest.TestCase):
    def test_bit_lengths_match_rfc3526_group_14(self):
        self.assertEqual(P.bit_length(), 2048)
        self.assertIn(Q.bit_length(), (2047, 2048))

    def test_q_is_p_minus_one_over_two(self):
        self.assertEqual(Q, (P - 1) // 2)

    def test_generator_has_order_q(self):
        self.assertEqual(pow(G, Q, P), 1)
        self.assertNotEqual(G, 1)

    def test_generator_is_a_valid_group_element(self):
        self.assertTrue(valid_group_element(G))

    def test_rejects_boundary_and_out_of_range_values(self):
        self.assertFalse(valid_group_element(0))
        self.assertFalse(valid_group_element(1))
        self.assertFalse(valid_group_element(P))
        self.assertFalse(valid_group_element(P + 1))
        self.assertFalse(valid_group_element(-1))

    def test_rejects_non_members_of_the_order_q_subgroup(self):
        # P - 1 (i.e. -1 mod P) always has order 2, never order Q, since Q is
        # an odd prime: (-1)**Q == -1 != 1 for any odd exponent.
        self.assertFalse(valid_group_element(P - 1))

    def test_rejects_booleans_even_though_bool_is_an_int_subclass(self):
        self.assertFalse(valid_group_element(True))
        self.assertFalse(valid_group_element(False))

    def test_rejects_non_integers(self):
        self.assertFalse(valid_group_element(1.0))
        self.assertFalse(valid_group_element("4"))
        self.assertFalse(valid_group_element(None))


if __name__ == "__main__":
    unittest.main()
