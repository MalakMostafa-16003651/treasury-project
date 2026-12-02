import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from treasury import certificates, crypto_utils, role_files
from treasury.config import GROUP
from treasury.group_params import G, P, Q


class RoleFilesTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.paths = patch.multiple(role_files, DATA_DIR=self.root / 'data',
                                     PUBLIC_DIR=self.root / 'public')
        self.paths.start()
        self.addCleanup(self.paths.stop)
        self.log = Mock()

    def issued_identity(self, name='M1'):
        role_files.init_identity(name, self.log)
        founder, public = crypto_utils.generate_p256_keypair()
        (self.root / 'public/founder.pub').write_text(crypto_utils.public_key_to_pem(public))
        request = (self.root / f'public/key-requests/{name}.pub').read_text()
        certificate = certificates.create_certificate(founder, name, request, '2026-12-31')
        folder = self.root / 'public/certificates'
        folder.mkdir(exist_ok=True)
        (folder / f'{name}.json').write_text(json.dumps(certificate.to_dict()))

    def test_init_exports_matching_public_key_and_never_overwrites(self):
        role_files.init_identity('M1', self.log)
        key_path = self.root / 'data/M1/signing.key.pem'
        original = key_path.read_bytes()
        private = crypto_utils.load_private_key(original.decode())
        public = crypto_utils.load_public_key((self.root / 'public/key-requests/M1.pub').read_text())
        self.assertEqual(private.public_key().public_numbers(), public.public_numbers())
        with self.assertRaises(ValueError):
            role_files.init_identity('M1', self.log)
        self.assertEqual(key_path.read_bytes(), original)

    def test_existing_public_identity_blocks_new_private_identity(self):
        request = self.root / 'public/key-requests/M1.pub'
        request.parent.mkdir(parents=True)
        request.write_text('existing public request')
        with self.assertRaises(ValueError):
            role_files.init_identity('M1', self.log)
        self.assertFalse((self.root / 'data/M1/signing.key.pem').exists())

    def test_owner_can_load_without_any_other_roles_private_files(self):
        self.issued_identity()
        private, certificate, founder = role_files.load_identity('M1')
        self.assertTrue(certificates.verify_certificate(certificate, founder, 'M1'))
        self.assertEqual(private.public_key().public_numbers(),
                         crypto_utils.load_public_key(certificate['public_key']).public_numbers())
        self.assertFalse((self.root / 'data/founder').exists())
        self.assertFalse((self.root / 'data/server').exists())

    def test_certificate_must_match_owners_private_key(self):
        self.issued_identity()
        other, _ = crypto_utils.generate_p256_keypair()
        (self.root / 'data/M1/signing.key.pem').write_text(crypto_utils.private_key_to_pem(other))
        with self.assertRaisesRegex(ValueError, 'does not match'):
            role_files.load_identity('M1')

    def test_login_secret_saved_before_registration_and_reused(self):
        first = role_files.login_secret('M1', registered=False)
        self.assertEqual(first, role_files.login_secret('M1', registered=True))
        self.assertEqual(first, role_files.login_secret('M1', registered=False))
        self.assertEqual(pow(G, first[0], P), first[1])
        self.assertTrue(0 < first[0] < Q)

    def test_registered_identity_without_secret_does_not_get_replaced(self):
        with self.assertRaisesRegex(ValueError, 'missing'):
            role_files.login_secret('M1', registered=True)
        self.assertFalse((self.root / 'data/M1/login.json').exists())

    def test_mismatched_group_or_invalid_secret_is_rejected(self):
        role_files.login_secret('M1', registered=False)
        path = self.root / 'data/M1/login.json'
        original = json.loads(path.read_text())
        for update in ({'group': 'other'}, {'name': 'M2'}, {'x_M': '0'}, {'X_M': '1'}, {'x_M': '00'}):
            with self.subTest(update=update):
                path.write_text(json.dumps({**original, **update}))
                with self.assertRaises(ValueError):
                    role_files.login_secret('M1', registered=True)

    def test_request_sequence_survives_reload_and_refuses_bad_state(self):
        self.assertEqual(role_files.next_sequence('M1'), 1)
        role_files.save_next_sequence('M1', 12)
        self.assertEqual(role_files.next_sequence('M1'), 12)
        path = self.root / 'data/M1/request_state.json'
        path.write_text(json.dumps({'group': GROUP, 'name': 'M1', 'next_seq': True}))
        with self.assertRaises(ValueError):
            role_files.next_sequence('M1')

    def test_failed_sequence_save_preserves_previous_state(self):
        role_files.save_next_sequence('M1', 4)
        with patch.object(role_files.os, 'replace', side_effect=OSError('disk error')):
            with self.assertRaises(OSError):
                role_files.save_next_sequence('M1', 5)
        self.assertEqual(role_files.next_sequence('M1'), 4)

    def test_invalid_identity_never_becomes_a_filesystem_path(self):
        with self.assertRaises(ValueError):
            role_files.init_identity('../server', self.log)


if __name__ == '__main__':
    unittest.main()
