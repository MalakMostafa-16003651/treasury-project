"""Transport integration against the agreed identity API, not Lama's TODO code.

The test identity helpers perform real P-256 signing. Certificate verification
is a test double; these tests do not claim to validate the production CA code.
"""
from copy import deepcopy
import logging
import socket
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import channel
from treasury.config import GROUP
from treasury.encoding import canonical_json
from treasury.framing import ProtocolError, recv_frame, recv_json, send_frame, send_json


def keypair():
    private = ec.generate_private_key(ec.SECP256R1())
    return private, private.public_key()


def pem(key):
    return key.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def sign(key, value):
    return key.sign(canonical_json(value), ec.ECDSA(hashes.SHA256())).hex()


def verify(key, value, signature):
    try:
        key.verify(bytes.fromhex(signature), canonical_json(value), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


class HandshakeTests(unittest.TestCase):
    def setUp(self):
        self.founder, self.founder_public = keypair()
        self.server_key, self.server_public = keypair()
        self.member_key, self.member_public = keypair()
        self.server_cert = self.certificate('server', self.server_public)
        self.member_cert = self.certificate('M1', self.member_public)
        self.helpers = SimpleNamespace(
            generate_p256_keypair=keypair,
            sign_json=Mock(side_effect=sign), verify_json=Mock(side_effect=verify),
            load_public_key=lambda text: serialization.load_pem_public_key(text.encode()),
        )
        self.logger = Mock(spec=logging.Logger)
        self.identity_patch = patch.object(channel, '_identity_helpers', return_value=self.helpers)
        self.identity_patch.start()
        self.addCleanup(self.identity_patch.stop)
        self.certificate_patch = patch.object(channel.certificates, 'verify_certificate',
                                               side_effect=self.certificate_contract)
        self.certificate_mock = self.certificate_patch.start()
        self.addCleanup(self.certificate_patch.stop)
        self.logger_patch = patch.object(channel, 'get_logger', return_value=self.logger)
        self.logger_patch.start()
        self.addCleanup(self.logger_patch.stop)

    def certificate(self, name, public):
        result = {'group': GROUP, 'name': name, 'public_key': pem(public),
                  'expires': '2026-12-31'}
        result['sig'] = sign(self.founder, result)
        return result

    def certificate_contract(self, certificate, founder_public, expected_name):
        if (not isinstance(certificate, dict)
                or set(certificate) != {'group', 'name', 'public_key', 'expires', 'sig'}
                or certificate['group'] != GROUP or certificate['name'] != expected_name
                or certificate['expires'] != '2026-12-31'):
            return False
        unsigned = {k: v for k, v in certificate.items() if k != 'sig'}
        return verify(founder_public, unsigned, certificate['sig'])

    def sockets(self):
        server, member = socket.socketpair()
        server.settimeout(2)
        member.settimeout(2)
        self.addCleanup(server.close)
        self.addCleanup(member.close)
        return server, member

    def background(self, function):
        result = {}

        def run():
            try:
                result['value'] = function()
            except Exception as exc:
                result['error'] = exc

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        return thread, result

    def connected(self, weak=None):
        server_sock, member_sock = self.sockets()
        thread, result = self.background(lambda: channel.server_handshake(
            server_sock, self.server_key, self.server_cert, self.founder_public,
            expected_member='M1', weak=weak))
        member = channel.member_handshake(member_sock, 'M1', self.member_key,
                                          self.member_cert, self.founder_public, weak=weak)
        thread.join(3)
        self.assertFalse(thread.is_alive(), 'Server handshake did not finish')
        if 'error' in result:
            raise result['error']
        server = result['value']
        self.addCleanup(server.close)
        self.addCleanup(member.close)
        return server, member

    def scripted_server_rejection(self, change):
        server_sock, member_sock = self.sockets()

        def reply():
            hello = recv_json(server_sock)
            _, ephemeral = keypair()
            Y = ephemeral.public_bytes(serialization.Encoding.X962,
                                        serialization.PublicFormat.UncompressedPoint).hex()
            transcript = ['hs-server', GROUP, 'M1', hello['X'], Y]
            response = {'cert': deepcopy(self.server_cert), 'Y': Y,
                        'sig': sign(self.server_key, transcript)}
            change(response, transcript)
            send_json(server_sock, response)

        thread, result = self.background(reply)
        with self.assertRaises(ProtocolError):
            channel.member_handshake(member_sock, 'M1', self.member_key,
                                     self.member_cert, self.founder_public)
        thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', result)
        self.assertEqual(member_sock.fileno(), -1)

    def test_secure_handshake_preserves_identity_and_multiple_messages(self):
        server, member = self.connected()
        self.assertEqual(server.member_name, 'M1')
        self.assertEqual(member.member_name, 'M1')
        self.assertEqual(member.peer_name, 'server')
        self.assertEqual(server.peer_public_key.public_numbers(), self.member_public.public_numbers())
        self.assertFalse(server.logged_in)
        self.assertFalse(member.logged_in)
        self.assertEqual(member.channel.send_key, server.channel.receive_key)
        self.assertEqual(member.channel.receive_key, server.channel.send_key)
        for number in (1, 2):
            channel.send_message(member, {'type': 'test', 'number': number, 'name': 'M2'})
            self.assertEqual(channel.receive_message(server)['number'], number)
            self.assertEqual(server.member_name, 'M1')
            channel.send_message(server, {'type': 'reply', 'number': number})
            self.assertEqual(channel.receive_message(member)['number'], number)
        labels = [call.args[1][0] for call in self.helpers.sign_json.call_args_list]
        self.assertCountEqual(labels, ['hs-server', 'hs-member'])

    def test_each_connection_uses_fresh_ephemeral_points_and_keys(self):
        first_server, first_member = self.connected()
        first_key = first_member.channel.send_key
        first_transcripts = [c.args[1] for c in self.helpers.sign_json.call_args_list]
        self.helpers.sign_json.reset_mock()
        second_server, second_member = self.connected()
        second_transcripts = [c.args[1] for c in self.helpers.sign_json.call_args_list]
        self.assertNotEqual(first_key, second_member.channel.send_key)
        self.assertNotEqual(first_transcripts[0][3:], second_transcripts[0][3:])

    def test_wire_payload_is_binary_ciphertext_without_json_wrapper(self):
        server, member = self.connected()
        message = {'type': 'test', 'text': 'plaintext marker'}
        channel.send_message(member, message)
        payload = recv_frame(server.sock)
        self.assertEqual(payload[:12], bytes(12))
        self.assertNotIn(b'plaintext marker', payload)
        self.assertEqual(server.channel.decrypt(payload), canonical_json(message))

    def test_unsigned_handshake_keeps_cert_checks_and_encryption(self):
        with patch.object(channel, 'send_json', wraps=send_json) as sends:
            server, member = self.connected('unsigned-handshake')
        self.helpers.sign_json.assert_not_called()
        self.assertEqual(self.certificate_mock.call_count, 4)
        shapes = [set(call.args[1]) for call in sends.call_args_list]
        self.assertEqual(shapes, [{'cert', 'X'}, {'cert', 'Y'}, set()])
        channel.send_message(member, {'type': 'test', 'text': 'secret marker'})
        payload = recv_frame(server.sock)
        self.assertNotIn(b'secret marker', payload)
        self.assertEqual(server.channel.decrypt(payload),
                         canonical_json({'type': 'test', 'text': 'secret marker'}))

    def test_no_encryption_keeps_signatures_and_sends_plain_json(self):
        server, member = self.connected('no-encryption')
        self.assertEqual(self.helpers.sign_json.call_count, 2)
        message = {'type': 'capture', 'R': 'abc'}
        channel.send_message(member, message)
        self.assertEqual(recv_frame(server.sock), canonical_json(message))
        self.assertEqual(member.channel.send_counter, 0)

    def test_missing_signature_never_switches_secure_member_to_weak_mode(self):
        self.scripted_server_rejection(lambda reply, transcript: reply.pop('sig'))

    def test_bad_server_signature_is_rejected(self):
        self.scripted_server_rejection(lambda reply, transcript: reply.update(sig='00'))

    def test_wrong_transcript_label_group_identity_or_point_is_rejected(self):
        for index, value in [(0, 'hs-member'), (1, 'another-group'), (2, 'M2'), (3, '04' + '00' * 64)]:
            with self.subTest(field=index):
                def change(reply, transcript):
                    transcript[index] = value
                    reply['sig'] = sign(self.server_key, transcript)
                self.scripted_server_rejection(change)

    def test_wrong_server_certificate_name_group_signer_or_expiry_is_rejected(self):
        for field, value in [('name', 'M2'), ('group', 'other'), ('expires', '2000-01-01'), ('sig', '00')]:
            with self.subTest(field=field):
                self.scripted_server_rejection(lambda reply, transcript:
                                                reply['cert'].update({field: value}))

    def test_invalid_point_encodings_and_off_curve_point_are_rejected(self):
        for point in ['', '02' + '00' * 32, '04' + '00' * 64, '04' + 'AB' * 64, None]:
            with self.subTest(point=point):
                self.scripted_server_rejection(lambda reply, transcript: reply.update(Y=point))

    def test_server_pins_expected_member_before_returning_a_session(self):
        server_sock, member_sock = self.sockets()
        thread, result = self.background(lambda: channel.server_handshake(
            server_sock, self.server_key, self.server_cert, self.founder_public,
            expected_member='M2'))
        with self.assertRaises(ProtocolError):
            channel.member_handshake(member_sock, 'M1', self.member_key,
                                     self.member_cert, self.founder_public)
        thread.join(3)
        self.assertIsInstance(result.get('error'), ProtocolError)
        self.assertEqual(server_sock.fileno(), -1)

    def test_server_checks_the_members_final_signature(self):
        server_sock, member_sock = self.sockets()
        thread, result = self.background(lambda: channel.server_handshake(
            server_sock, self.server_key, self.server_cert, self.founder_public))
        _, public = keypair()
        X = public.public_bytes(serialization.Encoding.X962,
                                serialization.PublicFormat.UncompressedPoint).hex()
        send_json(member_sock, {'cert': self.member_cert, 'X': X})
        self.assertIn('sig', recv_json(member_sock))
        send_json(member_sock, {'sig': '00'})
        thread.join(3)
        self.assertIsInstance(result.get('error'), ProtocolError)
        self.assertEqual(server_sock.fileno(), -1)

    def test_unsigned_mode_does_not_bypass_certificate_failure(self):
        self.certificate_mock.return_value = False
        self.certificate_mock.side_effect = None
        server_sock, member_sock = self.sockets()
        with self.assertRaisesRegex(ProtocolError, 'Certificate'):
            channel.member_handshake(member_sock, 'M1', self.member_key,
                                     self.member_cert, self.founder_public,
                                     weak='unsigned-handshake')
        self.assertEqual(member_sock.fileno(), -1)

    def test_local_key_mismatch_fails_before_sending(self):
        server_sock, member_sock = self.sockets()
        wrong_key, _ = keypair()
        with self.assertRaisesRegex(ProtocolError, 'does not match'):
            channel.member_handshake(member_sock, 'M1', wrong_key,
                                     self.member_cert, self.founder_public)
        self.assertEqual(server_sock.recv(1), b'')

    def test_unimplemented_identity_dependency_fails_clearly(self):
        self.certificate_mock.side_effect = NotImplementedError
        server_sock, member_sock = self.sockets()
        with self.assertRaisesRegex(RuntimeError, 'certificate verification'):
            channel.member_handshake(member_sock, 'M1', self.member_key,
                                     self.member_cert, self.founder_public)
        self.assertEqual(member_sock.fileno(), -1)

    def test_missing_crypto_utils_fails_clearly_without_fallback(self):
        with patch.object(channel, 'import_module', side_effect=ModuleNotFoundError(
                "No module named 'treasury.crypto_utils'", name='treasury.crypto_utils')):
            self.identity_patch.stop()
            with self.assertRaisesRegex(RuntimeError, 'crypto_utils'):
                channel.generate_p256_keypair()

    def test_replay_closes_session_and_records_the_reason(self):
        server, member = self.connected()
        payload = member.channel.encrypt(canonical_json({'type': 'test'}))
        send_frame(member.sock, payload)
        self.assertEqual(channel.receive_message(server), {'type': 'test'})
        send_frame(member.sock, payload)
        with self.assertRaisesRegex(ProtocolError, 'counter'):
            channel.receive_message(server)
        self.assertTrue(server.closed)
        self.assertEqual(server.sock.fileno(), -1)
        log_args = self.logger.warning.call_args.args
        self.assertIn('counter', str(log_args[1]))

    def test_validly_encrypted_non_json_or_non_object_payload_closes(self):
        for plaintext in (b'\xff', b'{bad json', b'[]', b'null'):
            with self.subTest(plaintext=plaintext):
                server, member = self.connected()
                send_frame(member.sock, member.channel.encrypt(plaintext))
                with self.assertRaises(ProtocolError):
                    channel.receive_message(server)
                self.assertTrue(server.closed)

    def test_clean_eof_closes_and_clears_login_state(self):
        server, member = self.connected()
        server.logged_in = True
        server.pending_login = {'N': 42}
        member.close()
        self.assertIsNone(channel.receive_message(server))
        self.assertTrue(server.closed)
        self.assertFalse(server.logged_in)
        self.assertIsNone(server.pending_login)
        with self.assertRaises(ProtocolError):
            channel.receive_message(server)

    def test_send_failure_destroys_the_session(self):
        sock = Mock()
        sock.sendall.side_effect = OSError('connection lost')
        session = channel.Session(sock, 'M1', 'server', self.server_public,
                                  channel.SecureChannel(b'a' * 32, b'b' * 32))
        with self.assertRaises(OSError):
            channel.send_message(session, {'type': 'test'})
        self.assertTrue(session.closed)
        sock.close.assert_called_once()
        with self.assertRaises(ProtocolError):
            session.channel.encrypt(b'never reuse this connection')


if __name__ == '__main__':
    unittest.main()
