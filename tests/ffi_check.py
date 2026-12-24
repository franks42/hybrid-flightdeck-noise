#!/usr/bin/env python3
"""
Checks the shared library through FFI, the way Babashka will use it: opaque buffers,
sizes from hfn_*_size(), only byte arrays and integers across the boundary.
Recomputes the deterministic handshake and compares it with vectors/vectors.json.

    python3 tests/ffi_check.py build/libhfn_vectors.so [path/to/libsodium.so]
"""
import ctypes as C
import json
import sys

lib_path = sys.argv[1]
if len(sys.argv) > 2:
    C.CDLL(sys.argv[2], mode=C.RTLD_GLOBAL)
lib = C.CDLL(lib_path)
sodium = lib  # libhfn links libsodium, so its symbols resolve through it

vec = json.load(open("vectors/vectors.json"))
b = bytes.fromhex

PK, SK = 1216, 32


def buf(n, data=b""):
    out = C.create_string_buffer(n)
    out.raw = data.ljust(n, b"\0")[:n] if data else out.raw
    return out


assert sodium.sodium_init() >= 0
a_pk, a_sk, b_pk, b_sk = buf(PK), buf(SK), buf(PK), buf(SK)
sodium.crypto_kem_xwing_seed_keypair(a_pk, a_sk, buf(32, b(vec["initiator_static_seed"])))
sodium.crypto_kem_xwing_seed_keypair(b_pk, b_sk, buf(32, b(vec["responder_static_seed"])))
seed = buf(32, b(vec["test_seed"]))

lib.hfn_handshake_size.restype = C.c_size_t
lib.hfn_session_size.restype = C.c_size_t
hs_a, hs_b = buf(lib.hfn_handshake_size()), buf(lib.hfn_handshake_size())
lib.hfn_init(hs_a, 1, a_pk, a_sk, b_pk)
lib.hfn_init(hs_b, 2, b_pk, b_sk, a_pk)
lib.hfn_set_test_seed(hs_a, seed)
lib.hfn_set_test_seed(hs_b, seed)

out, n, got = buf(8192), C.c_size_t(), buf(256)
p1, p2 = vec["payload1"].encode(), vec["payload2"].encode()

assert lib.hfn_write_message1(hs_a, out, C.c_size_t(8192), C.byref(n), p1, C.c_size_t(len(p1))) == 0
m1 = out.raw[: n.value]
assert m1 == b(vec["message1"]), "message 1 differs from the vectors"
assert lib.hfn_read_message1(hs_b, got, C.c_size_t(256), C.byref(n), m1, C.c_size_t(len(m1))) == 0
assert got.raw[: n.value] == p1

assert lib.hfn_write_message2(hs_b, out, C.c_size_t(8192), C.byref(n), p2, C.c_size_t(len(p2))) == 0
m2 = out.raw[: n.value]
assert m2 == b(vec["message2"]), "message 2 differs from the vectors"
assert lib.hfn_read_message2(hs_a, got, C.c_size_t(256), C.byref(n), m2, C.c_size_t(len(m2))) == 0
assert got.raw[: n.value] == p2

h = buf(32)
lib.hfn_handshake_hash(hs_a, h)
assert h.raw == b(vec["handshake_hash"])

s_a, s_b = buf(lib.hfn_session_size()), buf(lib.hfn_session_size())
assert lib.hfn_split(hs_a, s_a) == 0 and lib.hfn_split(hs_b, s_b) == 0
q1 = vec["transport_i2r_plaintext"].encode()
c1 = buf(len(q1) + 32)
lib.hfn_session_encrypt(s_a, c1, q1, C.c_size_t(len(q1)))
assert c1.raw == b(vec["transport_i2r"])
m = buf(len(q1))
assert lib.hfn_session_decrypt(s_b, m, c1, C.c_size_t(len(c1.raw))) == 0 and m.raw == q1

print("FFI check passed: shared library reproduces vectors/vectors.json")
