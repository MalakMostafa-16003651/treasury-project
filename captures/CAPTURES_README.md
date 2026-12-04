# Milestone 1 Wireshark captures

Generated from the real programs on the loopback interface, ports 5050 (server)
and 6000 (Mallory), by `tools/capture_m1.py`. Open the `.pcapng` files in
Wireshark (File > Open). Display filter: `tcp.port == 5050 || tcp.port == 6000`.
Use Analyze > Follow > TCP Stream to read a whole conversation. Each folder holds
the logs of every program from the same run. Each packet is recorded once: the
loopback interface's duplicate outgoing copy is dropped, so Wireshark shows no
false retransmissions.

## 1_plain  (member run with --weak no-encryption)
Signed handshake, then application frames in clear. Follow the 127.0.0.1:5050
stream: the login `R` and `z` (login_start / login_response) and the request
`{"op":"spend","body":{"amount":50,"reason":"pizza"}}` are readable. The server
log shows `login M1 ... OK` and `added to ledger`.

## 2_secure  (the same run, secure)
The three handshake messages are clear: the GROUP inside both certificates, and
X and Y. After them every frame is ciphertext. Each encrypted frame begins with
the 12-byte nonce counter 0, 1, 2, ... The request text is not on the wire.

## 3_A1_mitm  (attack A1, --weak unsigned-handshake)
Two TCP connections: M1 -> Mallory on port 6000, and Mallory -> server on port
5050. The X that M1 sends differs from the X' Mallory sends onward (see both
values in mallory.log). In the weak run Mallory decrypts the login and request
inside her proxy (mallory.log), so the plaintext is in her log, not on the wire.

## 6_replayed_frame  (--attack replay-frame, secure channel)
Mallory relays the signed handshake, then resends one member->server encrypted
frame. The repeated nonce counter (0, then 0 again) is visible, and the server closes the
connection (server.log: "Unexpected encrypted frame counter").

## Not included
4_A3_short_challenge and 5_A4_replay belong to bonus attacks A3/A4. This team
chose no M1 bonus, so they do not apply. The overview mentions six captures;
confirm with the TA whether these two are waived (team plan note).
