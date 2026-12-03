# Milestone 1 — test evidence

Automated test suite for M1. **181 tests, all passing.** Each test's
expected result is the behaviour named in its row; the actual result was PASS
in every case. Reproduce from the repo root with:

```
python -m unittest discover -s tests -v
```

The suite covers normal behaviour, invalid inputs, replay and tamper attempts,
persistence across restart, the required certificate refusals and attack A1.

## Signing and key helpers (`crypto_utils`)  (9)

| Test | Result | What it verifies |
|---|---|---|
| `test_generate_p256_keypair_is_fresh_every_call` | PASS | Generate p256 keypair is fresh every call. |
| `test_generate_p256_keypair_returns_matching_pair` | PASS | Generate p256 keypair returns matching pair. |
| `test_private_key_pem_round_trips_through_load_private_key` | PASS | Private key pem round trips through load private key. |
| `test_public_key_pem_round_trips_through_load_public_key` | PASS | Public key pem round trips through load public key. |
| `test_sign_and_verify_json_round_trip` | PASS | Sign and verify json round trip. |
| `test_signature_made_with_loaded_private_key_still_verifies` | PASS | Signature made with loaded private key still verifies. |
| `test_verify_json_rejects_malformed_signature_without_raising` | PASS | Verify json rejects malformed signature without raising. |
| `test_verify_json_rejects_signature_from_a_different_key` | PASS | Verify json rejects signature from a different key. |
| `test_verify_json_rejects_tampered_value` | PASS | Verify json rejects tampered value. |

## Finite-group parameters p, q, g (`group_params`)  (8)

| Test | Result | What it verifies |
|---|---|---|
| `test_bit_lengths_match_rfc3526_group_14` | PASS | Bit lengths match rfc3526 group 14. |
| `test_generator_has_order_q` | PASS | Generator has order q. |
| `test_generator_is_a_valid_group_element` | PASS | Generator is a valid group element. |
| `test_q_is_p_minus_one_over_two` | PASS | Q is p minus one over two. |
| `test_rejects_booleans_even_though_bool_is_an_int_subclass` | PASS | Rejects booleans even though bool is an int subclass. |
| `test_rejects_boundary_and_out_of_range_values` | PASS | Rejects boundary and out of range values. |
| `test_rejects_non_integers` | PASS | Rejects non integers. |
| `test_rejects_non_members_of_the_order_q_subgroup` | PASS | Rejects non members of the order q subgroup. |

## Canonical JSON and the hash H (`encoding`)  (1)

| Test | Result | What it verifies |
|---|---|---|
| `test_canonical_json_sorts_keys_and_removes_spaces` | PASS | Canonical json sorts keys and removes spaces. |

## JSON length-prefixed framing (`framing`)  (3)

| Test | Result | What it verifies |
|---|---|---|
| `test_json_rejects_invalid_utf8_and_malformed_json` | PASS | Json rejects invalid utf8 and malformed json. |
| `test_json_returns_none_for_clean_eof` | PASS | Json returns none for clean eof. |
| `test_round_trip` | PASS | Round trip. |

## Raw byte framing (`framing`)  (10)

| Test | Result | What it verifies |
|---|---|---|
| `test_binary_round_trip_preserves_non_json_bytes` | PASS | Binary round trip preserves non json bytes. |
| `test_clean_eof_before_header` | PASS | Clean eof before header. |
| `test_consecutive_frames_remain_separate` | PASS | Consecutive frames remain separate. |
| `test_exact_maximum_payload_is_allowed` | PASS | Exact maximum payload is allowed. |
| `test_fragmented_header_and_payload` | PASS | Fragmented header and payload. |
| `test_missing_or_truncated_payload_is_an_error` | PASS | Missing or truncated payload is an error. |
| `test_partial_header_is_an_error` | PASS | Partial header is an error. |
| `test_receive_rejects_invalid_length_before_reading_body` | PASS | Receive rejects invalid length before reading body. |
| `test_send_rejects_invalid_length_without_writing` | PASS | Send rejects invalid length without writing. |
| `test_send_uses_four_byte_big_endian_byte_length` | PASS | Send uses four byte big endian byte length. |

## Founder-signed certificates (`certificates`)  (15)

| Test | Result | What it verifies |
|---|---|---|
| `test_create_certificate_has_the_exact_five_fields` | PASS | Create certificate has the exact five fields. |
| `test_creation_rejects_unsupported_curve_as_an_invalid_key_request` | PASS | Creation rejects unsupported curve as an invalid key request. |
| `test_rejects_certificate_from_another_group` | PASS | Rejects certificate from another group. |
| `test_rejects_expired_certificate` | PASS | Rejects expired certificate. |
| `test_rejects_malformed_expiry_at_creation` | PASS | Rejects malformed expiry at creation. |
| `test_rejects_missing_or_extra_fields` | PASS | Rejects missing or extra fields. |
| `test_rejects_non_dict_certificate` | PASS | Rejects non dict certificate. |
| `test_rejects_non_p256_public_key_at_creation` | PASS | Rejects non p256 public key at creation. |
| `test_rejects_signature_from_a_non_founder_key` | PASS | Rejects signature from a non founder key. |
| `test_rejects_signed_compact_expiry` | PASS | Rejects signed compact expiry. |
| `test_rejects_tampered_public_key` | PASS | Rejects tampered public key. |
| `test_rejects_unsupported_curve_without_a_valid_founder_signature` | PASS | Rejects unsupported curve without a valid founder signature. |
| `test_rejects_wrong_expected_name` | PASS | Rejects wrong expected name. |
| `test_round_trip_through_json_still_verifies` | PASS | Round trip through json still verifies. |
| `test_valid_through_the_expiry_date_itself` | PASS | Valid through the expiry date itself. |

## Founder identity and certificate issuance (`founder`)  (9)

| Test | Result | What it verifies |
|---|---|---|
| `test_init_key_creates_private_key_and_trust_key` | PASS | Init key creates private key and trust key. |
| `test_init_key_does_not_overwrite_a_private_key_created_after_the_check` | PASS | Init key does not overwrite a private key created after the check. |
| `test_init_key_preserves_existing_trust_key_when_private_key_is_missing` | PASS | Init key preserves existing trust key when private key is missing. |
| `test_init_key_refuses_to_overwrite_an_existing_identity` | PASS | Init key refuses to overwrite an existing identity. |
| `test_issue_certificate_rejects_a_non_p256_key_request` | PASS | Issue certificate rejects a non p256 key request. |
| `test_issue_certificate_rejects_unknown_name` | PASS | Issue certificate rejects unknown name. |
| `test_issue_certificate_requires_a_key_request_file` | PASS | Issue certificate requires a key request file. |
| `test_issue_certificate_requires_the_founder_key_first` | PASS | Issue certificate requires the founder key first. |
| `test_issue_certificate_round_trip` | PASS | Issue certificate round trip. |

## Private role files and persistence (`role_files`)  (10)

| Test | Result | What it verifies |
|---|---|---|
| `test_certificate_must_match_owners_private_key` | PASS | Certificate must match owners private key. |
| `test_existing_public_identity_blocks_new_private_identity` | PASS | Existing public identity blocks new private identity. |
| `test_failed_sequence_save_preserves_previous_state` | PASS | Failed sequence save preserves previous state. |
| `test_init_exports_matching_public_key_and_never_overwrites` | PASS | Init exports matching public key and never overwrites. |
| `test_invalid_identity_never_becomes_a_filesystem_path` | PASS | Invalid identity never becomes a filesystem path. |
| `test_login_secret_saved_before_registration_and_reused` | PASS | Login secret saved before registration and reused. |
| `test_mismatched_group_or_invalid_secret_is_rejected` | PASS | Mismatched group or invalid secret is rejected. |
| `test_owner_can_load_without_any_other_roles_private_files` | PASS | Owner can load without any other roles private files. |
| `test_registered_identity_without_secret_does_not_get_replaced` | PASS | Registered identity without secret does not get replaced. |
| `test_request_sequence_survives_reload_and_refuses_bad_state` | PASS | Request sequence survives reload and refuses bad state. |

## Encrypted channel: directional keys and AES-GCM (`channel`)  (14)

| Test | Result | What it verifies |
|---|---|---|
| `test_changed_ciphertext_or_tag_fails_closed` | PASS | Changed ciphertext or tag fails closed. |
| `test_decrypt_accepts_external_aesgcm_frames` | PASS | Decrypt accepts external aesgcm frames. |
| `test_directions_use_independent_keys_and_counters` | PASS | Directions use independent keys and counters. |
| `test_encrypt_matches_raw_aesgcm_frame` | PASS | Encrypt matches raw aesgcm frame. |
| `test_exhausted_receive_counter_fails_closed` | PASS | Exhausted receive counter fails closed. |
| `test_keys_bind_configured_group` | PASS | Keys bind configured group. |
| `test_keys_bind_member_points_and_shared_secret` | PASS | Keys bind member points and shared secret. |
| `test_matches_independent_hkdf_and_direction_order` | PASS | Matches independent hkdf and direction order. |
| `test_replay_fails_and_cannot_be_followed_by_a_valid_frame` | PASS | Replay fails and cannot be followed by a valid frame. |
| `test_requires_256_bit_keys_in_both_directions` | PASS | Requires 256 bit keys in both directions. |
| `test_send_uses_last_nonce_once_then_refuses_exhaustion` | PASS | Send uses last nonce once then refuses exhaustion. |
| `test_short_frames_fail_closed_without_advancing_counter` | PASS | Short frames fail closed without advancing counter. |
| `test_skipped_counter_fails_without_resynchronizing` | PASS | Skipped counter fails without resynchronizing. |
| `test_wrong_key_fails_closed` | PASS | Wrong key fails closed. |

## Signed ephemeral ECDH handshake (`channel`)  (20)

| Test | Result | What it verifies |
|---|---|---|
| `test_bad_server_signature_is_rejected` | PASS | Bad server signature is rejected. |
| `test_clean_eof_closes_and_clears_login_state` | PASS | Clean eof closes and clears login state. |
| `test_each_connection_uses_fresh_ephemeral_points_and_keys` | PASS | Each connection uses fresh ephemeral points and keys. |
| `test_invalid_point_encodings_and_off_curve_point_are_rejected` | PASS | Invalid point encodings and off curve point are rejected. |
| `test_local_key_mismatch_fails_before_sending` | PASS | Local key mismatch fails before sending. |
| `test_missing_crypto_utils_fails_clearly_without_fallback` | PASS | Missing crypto utils fails clearly without fallback. |
| `test_missing_signature_never_switches_secure_member_to_weak_mode` | PASS | Missing signature never switches secure member to weak mode. |
| `test_no_encryption_keeps_signatures_and_sends_plain_json` | PASS | No encryption keeps signatures and sends plain json. |
| `test_replay_closes_session_and_records_the_reason` | PASS | Replay closes session and records the reason. |
| `test_secure_handshake_preserves_identity_and_multiple_messages` | PASS | Secure handshake preserves identity and multiple messages. |
| `test_send_failure_destroys_the_session` | PASS | Send failure destroys the session. |
| `test_server_checks_the_members_final_signature` | PASS | Server checks the members final signature. |
| `test_server_pins_expected_member_before_returning_a_session` | PASS | Server pins expected member before returning a session. |
| `test_unimplemented_identity_dependency_fails_clearly` | PASS | Unimplemented identity dependency fails clearly. |
| `test_unsigned_handshake_keeps_cert_checks_and_encryption` | PASS | Unsigned handshake keeps cert checks and encryption. |
| `test_unsigned_mode_does_not_bypass_certificate_failure` | PASS | Unsigned mode does not bypass certificate failure. |
| `test_validly_encrypted_non_json_or_non_object_payload_closes` | PASS | Validly encrypted non json or non object payload closes. |
| `test_wire_payload_is_binary_ciphertext_without_json_wrapper` | PASS | Wire payload is binary ciphertext without json wrapper. |
| `test_wrong_server_certificate_name_group_signer_or_expiry_is_rejected` | PASS | Wrong server certificate name group signer or expiry is rejected. |
| `test_wrong_transcript_label_group_identity_or_point_is_rejected` | PASS | Wrong transcript label group identity or point is rejected. |

## Persistent connections (`network`/`channel`)  (11)

| Test | Result | What it verifies |
|---|---|---|
| `test_connect_failure_does_not_start_handshake` | PASS | Connect failure does not start handshake. |
| `test_connect_once_and_leave_successful_session_open_for_caller` | PASS | Connect once and leave successful session open for caller. |
| `test_dependency_failure_stops_listener_after_cleaning_connection` | PASS | Dependency failure stops listener after cleaning connection. |
| `test_handler_failure_is_not_swallowed_and_closes_session` | PASS | Handler failure is not swallowed and closes session. |
| `test_handler_gets_verified_session_and_session_always_closes` | PASS | Handler gets verified session and session always closes. |
| `test_missing_identity_dependency_closes_socket_and_propagates` | PASS | Missing identity dependency closes socket and propagates. |
| `test_missing_identity_dependency_closes_unowned_socket` | PASS | Missing identity dependency closes unowned socket. |
| `test_protocol_rejection_is_logged_and_next_connection_is_served` | PASS | Protocol rejection is logged and next connection is served. |
| `test_rejected_handshake_closes_socket_and_propagates` | PASS | Rejected handshake closes socket and propagates. |
| `test_timeout_setup_failure_also_closes_socket` | PASS | Timeout setup failure also closes socket. |
| `test_two_encrypted_messages_share_one_handler_session` | PASS | Two encrypted messages share one handler session. |

## Login proof mathematics (`login`)  (15)

| Test | Result | What it verifies |
|---|---|---|
| `test_commitment_is_a_valid_group_element` | PASS | Commitment is a valid group element. |
| `test_honest_proof_is_accepted` | PASS | Honest proof is accepted. |
| `test_honest_proof_is_accepted` | PASS | Honest proof is accepted. |
| `test_mismatched_challenge_is_rejected` | PASS | Mismatched challenge is rejected. |
| `test_proof_is_bound_to_the_claimed_name` | PASS | Proof is bound to the claimed name. |
| `test_register_login_secret_is_fresh_every_call` | PASS | Register login secret is fresh every call. |
| `test_register_login_secret_returns_a_valid_public_value` | PASS | Register login secret returns a valid public value. |
| `test_rejects_out_of_range_N` | PASS | Rejects out of range N. |
| `test_rejects_out_of_range_and_boolean_inputs` | PASS | Rejects out of range and boolean inputs. |
| `test_replayed_commitment_with_new_challenge_is_rejected` | PASS | Replayed commitment with new challenge is rejected. |
| `test_replaying_a_captured_proof_with_the_same_N_still_verifies_the_equation` | PASS | Replaying a captured proof with the same N still verifies the equation. |
| `test_tampered_R_is_rejected` | PASS | Tampered R is rejected. |
| `test_tampered_response_is_rejected` | PASS | Tampered response is rejected. |
| `test_wrong_N_is_rejected` | PASS | Wrong N is rejected. |
| `test_wrong_secret_is_rejected` | PASS | Wrong secret is rejected. |

## Registration and login handlers (`login`)  (14)

| Test | Result | What it verifies |
|---|---|---|
| `test_login_response_without_a_pending_login_is_rejected` | PASS | Login response without a pending login is rejected. |
| `test_login_start_before_registration_is_rejected` | PASS | Login start before registration is rejected. |
| `test_nothing_is_accepted_once_logged_in` | PASS | Nothing is accepted once logged in. |
| `test_register_then_interactive_login_round_trip` | PASS | Register then interactive login round trip. |
| `test_register_then_noninteractive_login_round_trip` | PASS | Register then noninteractive login round trip. |
| `test_registering_a_different_value_is_rejected_and_closes` | PASS | Registering a different value is rejected and closes. |
| `test_registering_the_same_value_twice_still_succeeds` | PASS | Registering the same value twice still succeeds. |
| `test_rejects_non_canonical_hex_and_invalid_group_elements` | PASS | Rejects non canonical hex and invalid group elements. |
| `test_replaying_a_noninteractive_login_response_is_rejected_and_closes` | PASS | Replaying a noninteractive login response is rejected and closes. |
| `test_second_login_start_while_pending_is_rejected` | PASS | Second login start while pending is rejected. |
| `test_start_auth_reports_registered` | PASS | Start auth reports registered. |
| `test_start_auth_reports_unregistered` | PASS | Start auth reports unregistered. |
| `test_unknown_message_type_is_rejected` | PASS | Unknown message type is rejected. |
| `test_wrong_z_in_interactive_login_is_rejected_and_closes` | PASS | Wrong z in interactive login is rejected and closes. |

## Login rejection paths (`login`)  (8)

| Test | Result | What it verifies |
|---|---|---|
| `test_consumption_failure_cannot_authenticate` | PASS | Consumption failure cannot authenticate. |
| `test_failed_interactive_proof_logs_failed_equation_and_decision` | PASS | Failed interactive proof logs failed equation and decision. |
| `test_malformed_interactive_response_closes` | PASS | Malformed interactive response closes. |
| `test_malformed_proof_also_consumes_nonce_and_closes` | PASS | Malformed proof also consumes nonce and closes. |
| `test_non_string_message_types_are_protocol_rejections` | PASS | Non string message types are protocol rejections. |
| `test_success_logs_public_noninteractive_values_and_not_secrets` | PASS | Success logs public noninteractive values and not secrets. |
| `test_valid_proof_consumes_once_before_authentication_and_cannot_replay` | PASS | Valid proof consumes once before authentication and cannot replay. |
| `test_wrong_proof_consumes_nonce_before_rejecting_and_closing` | PASS | Wrong proof consumes nonce before rejecting and closing. |

## Auth-only persistent state (`auth_state`)  (9)

| Test | Result | What it verifies |
|---|---|---|
| `test_concurrent_nonce_operations_keep_unique_complete_state` | PASS | Concurrent nonce operations keep unique complete state. |
| `test_empty_state_has_no_registration_or_accepted_requests` | PASS | Empty state has no registration or accepted requests. |
| `test_existing_corrupt_schema_is_never_silently_reinitialized` | PASS | Existing corrupt schema is never silently reinitialized. |
| `test_failed_nonce_save_does_not_reserve_or_consume_in_memory` | PASS | Failed nonce save does not reserve or consume in memory. |
| `test_failed_registration_save_preserves_memory_and_disk` | PASS | Failed registration save preserves memory and disk. |
| `test_malformed_json_and_duplicate_fields_are_rejected` | PASS | Malformed json and duplicate fields are rejected. |
| `test_nonce_reservation_and_consumption_survive_restart` | PASS | Nonce reservation and consumption survive restart. |
| `test_registration_rejects_unknown_names_and_invalid_elements` | PASS | Registration rejects unknown names and invalid elements. |
| `test_registration_survives_restart_and_cannot_be_replaced` | PASS | Registration survives restart and cannot be replaced. |

## Signed requests, sequences and ledger (`requests`)  (13)

| Test | Result | What it verifies |
|---|---|---|
| `test_accept_updates_ledger_and_sequence_together` | PASS | Accept updates ledger and sequence together. |
| `test_accepts_then_rejects_replay` | PASS | Accepts then rejects replay. |
| `test_bad_state_files_are_refused` | PASS | Bad state files are refused. |
| `test_bool_and_nonpositive_sequences_refused` | PASS | Bool and nonpositive sequences refused. |
| `test_changes_are_rejected` | PASS | Changes are rejected. |
| `test_identity_comes_from_session_not_message` | PASS | Identity comes from session not message. |
| `test_nonces_are_single_use_across_restart` | PASS | Nonces are single use across restart. |
| `test_registration_first_wins_and_persists` | PASS | Registration first wins and persists. |
| `test_rejections_leave_state_unchanged` | PASS | Rejections leave state unchanged. |
| `test_requires_login` | PASS | Requires login. |
| `test_sequence_must_increase` | PASS | Sequence must increase. |
| `test_signed_request_verifies` | PASS | Signed request verifies. |
| `test_transcript_matches_specification` | PASS | Transcript matches specification. |

## End-to-end CLI: server and member processes  (3)

| Test | Result | What it verifies |
|---|---|---|
| `test_auth_only_rejects_a_signed_request_after_real_login` | PASS | Auth only rejects a signed request after real login. |
| `test_both_members_use_both_logins_and_keep_registration_after_restart` | PASS | Both members use both logins and keep registration after restart. |
| `test_members_send_signed_requests_that_reach_the_ledger` | PASS | Members send signed requests that reach the ledger. |

## Attack A1 man-in-the-middle (`mallory`)  (3)

| Test | Result | What it verifies |
|---|---|---|
| `test_secure_handshake_shuts_mallory_out` | PASS | Secure handshake shuts mallory out. |
| `test_weak_lets_mallory_read_login_and_request` | PASS | Weak lets mallory read login and request. |
| `test_weak_tamper_is_rejected_by_the_server` | PASS | Weak tamper is rejected by the server. |

## Replayed / changed encrypted frame (`mallory`+`channel`)  (2)

| Test | Result | What it verifies |
|---|---|---|
| `test_changed_frame_is_rejected_by_aes_gcm` | PASS | Changed frame is rejected by aes gcm. |
| `test_replayed_frame_is_rejected_by_the_counter` | PASS | Replayed frame is rejected by the counter. |

## Refused-certificate demo (`cert_demo`)  (4)

| Test | Result | What it verifies |
|---|---|---|
| `test_bad_certificates_differ_in_exactly_one_field` | PASS | Bad certificates differ in exactly one field. |
| `test_each_bad_certificate_is_refused` | PASS | Each bad certificate is refused. |
| `test_live_server_refuses_all_three` | PASS | Live server refuses all three. |
| `test_valid_certificate_is_accepted` | PASS | Valid certificate is accepted. |
