#!/usr/bin/env python3
"""
Independent SIP022 (Shadowsocks 2022) end-to-end integration test suite.
Verifies a single-process multi-port ss2022-server instance across all 3 ciphers:
  - 2022-blake3-aes-128-gcm
  - 2022-blake3-aes-256-gcm
  - 2022-blake3-chacha20-poly1305
Covering TCP (small, large multi-chunk, domain target), UDP NAT relay, replay protection,
padding validation, active probing resistance, and graceful SIGTERM shutdown.
"""

import base64
import json
import os
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
import nacl.bindings

# --- Minimal independent pure-Python BLAKE3 for derive_key ---
_B3_IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
_B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
_M32 = 0xFFFFFFFF


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _M32)) & _M32


def _b3_g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & _M32
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & _M32
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotr(s[b] ^ s[c], 7)


def _b3_compress(cv, block: bytes, block_len: int, counter: int, flags: int):
    m = list(struct.unpack("<16I", block.ljust(64, b"\x00")))
    s = list(cv) + _B3_IV[:4] + [counter & _M32, (counter >> 32) & _M32, block_len, flags]
    for r in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1])
        _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5])
        _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9])
        _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13])
        _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _B3_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def _b3_single_chunk(cv, data: bytes, base_flags: int) -> bytes:
    assert len(data) <= 64
    words = _b3_compress(cv, data, len(data), 0, base_flags | 1 | 2 | 8)
    return struct.pack("<8I", *words[:8])


def blake3_derive_key(context: bytes, material: bytes, out_len: int) -> bytes:
    ctx_key = _b3_single_chunk(_B3_IV, context, 32)
    ctx_words = list(struct.unpack("<8I", ctx_key))
    out = _b3_single_chunk(ctx_words, material, 64)
    return out[:out_len]


def sip022_subkey(psk: bytes, salt: bytes) -> bytes:
    return blake3_derive_key(b"shadowsocks 2022 session subkey", psk + salt, len(psk))


def aes_ecb_encrypt(key: bytes, block16: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block16) + enc.finalize()


def aes_ecb_decrypt(key: bytes, block16: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return dec.update(block16) + dec.finalize()


def make_aead(method: str, key: bytes):
    if method in ("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"):
        return AESGCM(key)
    if method == "2022-blake3-chacha20-poly1305":
        return ChaCha20Poly1305(key)
    raise ValueError(method)


class NonceCounter:
    def __init__(self):
        self.n = 0

    def next(self) -> bytes:
        v = self.n.to_bytes(12, "little")
        self.n += 1
        return v


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def encode_socks_addr(host: str, port: int, as_domain: bool = False) -> bytes:
    if as_domain:
        b = host.encode("ascii")
        return bytes([3, len(b)]) + b + struct.pack("!H", port)
    try:
        return b"\x01" + socket.inet_pton(socket.AF_INET, host) + struct.pack("!H", port)
    except OSError:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host) + struct.pack("!H", port)


def start_tcp_echo_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def handle(conn):
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)

    def accept_loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                threading.Thread(target=handle, args=(c,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    return srv, port, stop


def start_udp_echo_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                data, addr = srv.recvfrom(65535)
                srv.sendto(b"ECHO:" + data, addr)
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return srv, port, stop


def sip022_tcp_echo(ss_port: int, method: str, psk: bytes,
                    target_host: str, target_port: int,
                    init_payload: bytes, extra_chunks: list[bytes],
                    padding_len: int = 16, as_domain: bool = False,
                    fixed_salt: bytes | None = None, ts_offset: int = 0) -> bytes:
    salt = fixed_salt if fixed_salt is not None else secrets.token_bytes(len(psk))
    enc = make_aead(method, sip022_subkey(psk, salt))
    c_nonce = NonceCounter()

    addr_bytes = encode_socks_addr(target_host, target_port, as_domain=as_domain)
    var_hdr = addr_bytes + struct.pack("!H", padding_len) + secrets.token_bytes(padding_len) + init_payload
    fixed_hdr = struct.pack("!BQH", 0, int(time.time()) + ts_offset, len(var_hdr))

    wire = bytearray()
    wire.extend(salt)
    wire.extend(enc.encrypt(c_nonce.next(), fixed_hdr, None))
    wire.extend(enc.encrypt(c_nonce.next(), var_hdr, None))

    for ch in extra_chunks:
        wire.extend(enc.encrypt(c_nonce.next(), struct.pack("!H", len(ch)), None))
        wire.extend(enc.encrypt(c_nonce.next(), ch, None))

    with socket.create_connection(("127.0.0.1", ss_port), timeout=5.0) as s:
        s.sendall(wire)
        s.shutdown(socket.SHUT_WR)

        resp_salt = recv_exact(s, len(psk))
        dec = make_aead(method, sip022_subkey(psk, resp_salt))
        s_nonce = NonceCounter()

        rf_len = 1 + 8 + len(psk) + 2 + 16
        rf_pt = dec.decrypt(s_nonce.next(), recv_exact(s, rf_len), None)
        rtype, rts = struct.unpack("!BQ", rf_pt[:9])
        echoed_salt = rf_pt[9:9 + len(psk)]
        first_len = struct.unpack("!H", rf_pt[9 + len(psk):])[0]
        assert rtype == 1, f"bad resp type {rtype}"
        assert abs(rts - int(time.time())) <= 30
        assert echoed_salt == salt, "request salt mismatch in response header"

        result = bytearray()
        result.extend(dec.decrypt(s_nonce.next(), recv_exact(s, first_len + 16), None))
        while True:
            try:
                len_ct = recv_exact(s, 2 + 16)
            except EOFError:
                break
            clen = struct.unpack("!H", dec.decrypt(s_nonce.next(), len_ct, None))[0]
            result.extend(dec.decrypt(s_nonce.next(), recv_exact(s, clen + 16), None))
        return bytes(result)


def sip022_udp_exchange(ss_port: int, method: str, psk: bytes,
                        target_host: str, target_port: int,
                        packets: list[bytes], as_domain: bool = False):
    client_sid = secrets.token_bytes(8)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3.0)
    try:
        for pkt_id, payload in enumerate(packets):
            ts = int(time.time())
            pad = secrets.token_bytes(11)
            addr_b = encode_socks_addr(target_host, target_port, as_domain=as_domain)
            if method in ("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"):
                sep = client_sid + struct.pack("!Q", pkt_id)
                enc_sep = aes_ecb_encrypt(psk, sep)
                subkey = sip022_subkey(psk, client_sid)
                body_pt = struct.pack("!BQH", 0, ts, len(pad)) + pad + addr_b + payload
                body_ct = AESGCM(subkey).encrypt(sep[4:16], body_pt, None)
                wire = enc_sep + body_ct
            else:
                nonce = secrets.token_bytes(24)
                body_pt = client_sid + struct.pack("!QBQH", pkt_id, 0, ts, len(pad)) + pad + addr_b + payload
                body_ct = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
                    body_pt, None, nonce, psk
                )
                wire = nonce + body_ct

            s.sendto(wire, ("127.0.0.1", ss_port))
            resp, _ = s.recvfrom(65535)

            if method in ("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"):
                r_sep = aes_ecb_decrypt(psk, resp[:16])
                srv_sid = r_sep[:8]
                srv_pid = struct.unpack("!Q", r_sep[8:16])[0]
                r_subkey = sip022_subkey(psk, srv_sid)
                r_pt = AESGCM(r_subkey).decrypt(r_sep[4:16], resp[16:], None)
                off = 0
            else:
                r_nonce = resp[:24]
                r_pt = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                    resp[24:], None, r_nonce, psk
                )
                srv_sid = r_pt[:8]
                srv_pid = struct.unpack("!Q", r_pt[8:16])[0]
                off = 16

            assert srv_pid == pkt_id, f"unexpected server packet_id {srv_pid} != {pkt_id}"
            rtype, rts = struct.unpack("!BQ", r_pt[off:off + 9])
            echoed_csid = r_pt[off + 9:off + 17]
            rpad_len = struct.unpack("!H", r_pt[off + 17:off + 19])[0]
            assert rtype == 1
            assert abs(rts - int(time.time())) <= 30
            assert echoed_csid == client_sid
            pos = off + 19 + rpad_len
            atyp = r_pt[pos]
            assert atyp == 1
            src_port = struct.unpack("!H", r_pt[pos + 5:pos + 7])[0]
            assert src_port == target_port
            r_payload = r_pt[pos + 7:]
            assert r_payload == b"ECHO:" + payload, f"UDP payload mismatch: {r_payload!r}"

            # Replay check: re-sending exact same wire packet MUST receive NO response
            if pkt_id == 0:
                s.sendto(wire, ("127.0.0.1", ss_port))
                s.settimeout(0.35)
                try:
                    dup, _ = s.recvfrom(65535)
                    raise AssertionError(f"UDP replay was NOT dropped: {dup!r}")
                except socket.timeout:
                    pass
                finally:
                    s.settimeout(3.0)
    finally:
        s.close()


def alloc_free_ports(n: int) -> list[int]:
    socks = []
    ports = []
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        socks.append(s)
    for s in socks:
        s.close()
    return ports


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path-to-ss2022-server>")
        sys.exit(2)
    server_bin = sys.argv[1]

    tcp_echo_sock, tcp_echo_port, tcp_stop = start_tcp_echo_server()
    udp_echo_sock, udp_echo_port, udp_stop = start_udp_echo_server()

    ports = alloc_free_ports(3)
    cases = [
        (ports[0], "2022-blake3-aes-128-gcm", secrets.token_bytes(16)),
        (ports[1], "2022-blake3-aes-256-gcm", secrets.token_bytes(32)),
        (ports[2], "2022-blake3-chacha20-poly1305", secrets.token_bytes(32)),
    ]

    cfg = {
        "log_level": "debug",
        "dns_threads": 2,
        "max_connections": 256,
        "max_udp_sessions": 128,
        "handshake_timeout": 5,
        "servers": [
            {
                "server": "127.0.0.1",
                "server_port": p,
                "method": m,
                "password": base64.b64encode(k).decode("ascii"),
                "mode": "tcp_and_udp",
                "timeout": 30,
                "udp_timeout": 15,
            }
            for p, m, k in cases
        ],
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(cfg, tf)
        cfg_path = tf.name

    # Verify -t config validation flag
    subprocess.run([server_bin, "-c", cfg_path, "-t"], check=True)

    # Verify --gen-key works
    gen = subprocess.check_output([server_bin, "--gen-key", "2022-blake3-aes-256-gcm"]).strip()
    assert len(base64.b64decode(gen)) == 32

    proc = subprocess.Popen([server_bin, "-c", cfg_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        # Wait until all 3 ports are accepting connections
        deadline = time.time() + 5.0
        for p, _, _ in cases:
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", p), timeout=0.5):
                        break
                except OSError:
                    if time.time() > deadline:
                        raise RuntimeError(f"server failed to bind port {p}")
                    time.sleep(0.05)

        for p, m, k in cases:
            print(f"[TEST] {m} on port {p} ...")

            # 1. TCP small + multi-chunk (> 100 KB, including max 65535 chunk)
            init_data = b"initial-hello-" + m.encode()
            big_chunk1 = secrets.token_bytes(65535)
            big_chunk2 = secrets.token_bytes(40000)
            got = sip022_tcp_echo(p, m, k, "127.0.0.1", tcp_echo_port,
                                  init_data, [big_chunk1, big_chunk2])
            assert got == init_data + big_chunk1 + big_chunk2

            # 2. TCP with empty initial payload + valid non-zero padding + domain "localhost" (tests async DNS!)
            msg_after = b"domain-resolved-payload"
            got = sip022_tcp_echo(p, m, k, "localhost", tcp_echo_port,
                                  b"", [msg_after], padding_len=128, as_domain=True)
            assert got == msg_after

            # 3. Security: empty initial payload + 0 padding MUST be rejected
            try:
                sip022_tcp_echo(p, m, k, "127.0.0.1", tcp_echo_port,
                                b"", [b"should-fail"], padding_len=0)
                raise AssertionError("0-padding empty initial payload was accepted!")
            except (EOFError, ConnectionResetError, BrokenPipeError):
                pass

            # 4. Security: TCP salt replay MUST be rejected
            reused_salt = secrets.token_bytes(len(k))
            got = sip022_tcp_echo(p, m, k, "127.0.0.1", tcp_echo_port,
                                  b"first-use", [], fixed_salt=reused_salt)
            assert got == b"first-use"
            try:
                sip022_tcp_echo(p, m, k, "127.0.0.1", tcp_echo_port,
                                b"replay-use", [], fixed_salt=reused_salt)
                raise AssertionError("TCP salt replay was NOT rejected!")
            except (EOFError, ConnectionResetError, BrokenPipeError):
                pass

            # 5. Security: Expired timestamp (>30s) MUST be rejected
            try:
                sip022_tcp_echo(p, m, k, "127.0.0.1", tcp_echo_port,
                                b"stale-ts", [], ts_offset=-60)
                raise AssertionError("Expired TCP timestamp was NOT rejected!")
            except (EOFError, ConnectionResetError, BrokenPipeError):
                pass

            # 6. Security: Active probing random junk -> immediate close with 0 response bytes
            with socket.create_connection(("127.0.0.1", p), timeout=3.0) as probe:
                probe.sendall(secrets.token_bytes(128))
                probe.shutdown(socket.SHUT_WR)
                resp = probe.recv(1024)
                assert resp == b"", f"Prober received unexpected bytes: {resp!r}"

            # 7. UDP relay (IPv4 + multiple packets + replay drop + domain lookup)
            sip022_udp_exchange(p, m, k, "127.0.0.1", udp_echo_port,
                                [b"udp-pkt-0", b"udp-pkt-1", secrets.token_bytes(1200)])
            sip022_udp_exchange(p, m, k, "localhost", udp_echo_port,
                                [b"udp-domain-pkt"], as_domain=True)

            print(f"[PASS] {m} (TCP + UDP + Async DNS + Replay + Anti-Probe)")

        # Graceful shutdown via SIGTERM
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5)
        assert rc == 0, f"non-zero exit code on SIGTERM: {rc}"
        print(f"ALL INTEGRATION TESTS PASSED FOR {server_bin}!")
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            try:
                out, err = proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
        else:
            out, err = proc.communicate()
        print("--- SERVER STDOUT ---", file=sys.stderr)
        print(out.decode(errors="replace"), file=sys.stderr)
        print("--- SERVER STDERR ---", file=sys.stderr)
        print(err.decode(errors="replace"), file=sys.stderr)
        raise
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.unlink(cfg_path)
        tcp_stop.set()
        udp_stop.set()
        tcp_echo_sock.close()
        udp_echo_sock.close()


if __name__ == "__main__":
    main()
