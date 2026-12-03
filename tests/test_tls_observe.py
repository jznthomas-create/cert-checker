import datetime as dt
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519
import tls_observe as T


def _server_hello(group_id, hrr=False, with_share=True):
    random = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C") if hrr else b"\x11" * 32
    sid = b"\x22" * 32
    cipher = b"\x13\x01"
    if hrr or not with_share:
        ks_body = group_id.to_bytes(2, "big")  # HRR: selected_group only
    else:
        share = b"\xab" * 32  # dummy; parser must not need or return this
        ks_body = group_id.to_bytes(2, "big") + len(share).to_bytes(2, "big") + share
    ext = (51).to_bytes(2, "big") + len(ks_body).to_bytes(2, "big") + ks_body
    body = b"\x03\x03" + random + bytes([len(sid)]) + sid + cipher + b"\x00" + len(ext).to_bytes(2, "big") + ext
    hs = bytes([2]) + len(body).to_bytes(3, "big") + body
    rec = bytes([22, 3, 3]) + len(hs).to_bytes(2, "big") + hs
    return rec, share if with_share and not hrr else b""


def _ske_named(group_id):
    # TLS 1.2 ServerKeyExchange: named_curve + group + dummy point (unread)
    body = bytes([3]) + group_id.to_bytes(2, "big") + bytes([4]) + b"\xcd" * 32
    hs = bytes([12]) + len(body).to_bytes(3, "big") + body
    return bytes([22, 3, 3]) + len(hs).to_bytes(2, "big") + hs


def test_parse_x25519_and_does_not_echo_share():
    rec, share = _server_hello(29)
    assert T.parse_negotiated_group(rec) == "X25519"
    assert share and share not in (T.parse_negotiated_group(rec) or "").encode()


def test_parse_x25519mlkem768():
    rec, _ = _server_hello(4588)
    assert T.parse_negotiated_group(rec) == "X25519MLKEM768"


def test_parse_unknown_group_id_not_invented():
    rec, _ = _server_hello(0xABCD)
    assert T.parse_negotiated_group(rec) == "unnamed-0xabcd"


def test_parse_hrr_then_final_prefers_final():
    hrr, _ = _server_hello(4588, hrr=True)
    final, _ = _server_hello(29)
    assert T.parse_negotiated_group(hrr + final) == "X25519"


def test_parse_hrr_only():
    rec, _ = _server_hello(4588, hrr=True)
    assert T.parse_negotiated_group(rec) == "X25519MLKEM768"


def test_parse_tls12_ske():
    assert T.parse_negotiated_group(_ske_named(23)) == "secp256r1"


def test_parse_empty_or_junk():
    assert T.parse_negotiated_group(b"") is None
    assert T.parse_negotiated_group(b"\x00\x01\x02") is None
    # ServerHello without key_share
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x13\x01" + b"\x00"
    hs = bytes([2]) + len(body).to_bytes(3, "big") + body
    rec = bytes([22, 3, 3]) + len(hs).to_bytes(2, "big") + hs
    assert T.parse_negotiated_group(rec) is None


def _cert(key, hash_alg=hashes.SHA256()):
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t.example")])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hash_alg))


def test_public_key_algorithm_types():
    ec_cert = _cert(ec.generate_private_key(ec.SECP256R1()))
    rsa_cert = _cert(rsa.generate_private_key(65537, 2048))
    ed_key = ed25519.Ed25519PrivateKey.generate()
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t.example")])
    ed_cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(ed_key.public_key()).serial_number(1)
               .not_valid_before(now - dt.timedelta(days=1))
               .not_valid_after(now + dt.timedelta(days=30))
               .sign(ed_key, None))
    assert T.public_key_algorithm(ec_cert) == "EC secp256r1"
    assert T.public_key_algorithm(rsa_cert) == "RSA 2048"
    assert T.public_key_algorithm(ed_cert) == "Ed25519"
