"""从本次公开 443 探测中观察 TLS 版本、证书公钥算法与协商密钥交换组。

本模块只报告本次握手可见的事实，不做出合规或后量子结论。
若无法从记录中解析出协商组，调用方必须展示「本组不可观察」，不得留空或编造。
输出不含密钥或密钥交换份额全文。
"""
from __future__ import annotations

import socket
import ssl
import time

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

UNOBSERVABLE_GROUP = "本组不可观察"

# IANA TLS Supported Groups 中常见及已登记的混合/ML-KEM 条目（名称取自登记 Description，
# 其中 x25519/x448 按惯例写作 X25519/X448，便于与 OpenSSL s_client 对照）。
# 未列入的编号以 unnamed-0xHHHH 原样报告，不编造名称。
GROUP_NAMES = {
    19: "secp192r1",
    21: "secp224r1",
    23: "secp256r1",
    24: "secp384r1",
    25: "secp521r1",
    26: "brainpoolP256r1",
    27: "brainpoolP384r1",
    28: "brainpoolP512r1",
    29: "X25519",
    30: "X448",
    31: "brainpoolP256r1tls13",
    32: "brainpoolP384r1tls13",
    33: "brainpoolP512r1tls13",
    256: "ffdhe2048",
    257: "ffdhe3072",
    258: "ffdhe4096",
    259: "ffdhe6144",
    260: "ffdhe8192",
    512: "MLKEM512",
    513: "MLKEM768",
    514: "MLKEM1024",
    4585: "SecP256r1MLKEM512",
    4586: "MLKEM512X25519",
    4587: "SecP256r1MLKEM768",
    4588: "X25519MLKEM768",
    4589: "SecP384r1MLKEM1024",
    4590: "curveSM2MLKEM768",
    4591: "MLKEM1024X448",
    25497: "X25519Kyber768Draft00",
    25498: "SecP256r1Kyber768Draft00",
}

# TLS 1.3 HelloRetryRequest 的 ServerHello.random 固定值（RFC 8446）
_HRR_MAGIC = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
_HS_SERVER_HELLO = 2
_HS_SERVER_KEY_EXCHANGE = 12
_EXT_KEY_SHARE = 51
_RECORD_HANDSHAKE = 22
_NAMED_CURVE = 3


def group_display_name(group_id: int) -> str:
    name = GROUP_NAMES.get(group_id)
    if name:
        return name
    return f"unnamed-0x{group_id:04x}"


def _records(buf: bytes):
    i = 0
    n = len(buf)
    while i + 5 <= n:
        typ = buf[i]
        length = int.from_bytes(buf[i + 3 : i + 5], "big")
        end = i + 5 + length
        if end > n:
            break
        yield typ, buf[i + 5 : end]
        i = end


def _handshake_messages(records) -> list[tuple[int, bytes]]:
    raw = b"".join(frag for typ, frag in records if typ == _RECORD_HANDSHAKE)
    msgs: list[tuple[int, bytes]] = []
    i, n = 0, len(raw)
    while i + 4 <= n:
        mtype = raw[i]
        length = int.from_bytes(raw[i + 1 : i + 4], "big")
        end = i + 4 + length
        if end > n:
            break
        msgs.append((mtype, raw[i + 4 : end]))
        i = end
    return msgs


def _parse_server_hello(body: bytes):
    if len(body) < 38:
        return None
    i = 2 + 32
    sid_len = body[i]
    i += 1 + sid_len
    if i + 3 > len(body):
        return None
    i += 2  # cipher suite
    i += 1  # compression
    if i + 2 > len(body):
        return {"random": body[2:34], "key_share_group": None}
    ext_len = int.from_bytes(body[i : i + 2], "big")
    i += 2
    exts = body[i : i + ext_len]
    key_share_group = None
    j, m = 0, len(exts)
    while j + 4 <= m:
        et = int.from_bytes(exts[j : j + 2], "big")
        el = int.from_bytes(exts[j + 2 : j + 4], "big")
        ev = exts[j + 4 : j + 4 + el]
        j += 4 + el
        if et == _EXT_KEY_SHARE and len(ev) >= 2:
            # ServerHello / HRR: selected_group (2) ；其后若有 key_exchange 也不读取，以免接触密钥份额
            key_share_group = int.from_bytes(ev[0:2], "big")
    return {"random": body[2:34], "key_share_group": key_share_group}


def parse_negotiated_group(server_records: bytes) -> str | None:
    """从服务端 TLS 记录中解析本次协商组名称。无法观察时返回 None。"""
    if not server_records:
        return None
    try:
        msgs = _handshake_messages(_records(server_records))
    except Exception:
        return None
    final_id = None
    hrr_id = None
    ske_id = None
    for mtype, body in msgs:
        if mtype == _HS_SERVER_HELLO:
            parsed = _parse_server_hello(body)
            if not parsed:
                continue
            gid = parsed["key_share_group"]
            if gid is None:
                continue
            if parsed["random"] == _HRR_MAGIC:
                hrr_id = gid
            else:
                final_id = gid
        elif mtype == _HS_SERVER_KEY_EXCHANGE:
            # TLS 1.2 ECDHE：curve_type == named_curve(3) + NamedGroup
            if body and body[0] == _NAMED_CURVE and len(body) >= 3:
                ske_id = int.from_bytes(body[1:3], "big")
    gid = final_id if final_id is not None else (hrr_id if hrr_id is not None else ske_id)
    if gid is None:
        return None
    return group_display_name(gid)


def public_key_algorithm(cert: x509.Certificate) -> str:
    pk = cert.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        return f"RSA {pk.key_size}"
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return f"EC {pk.curve.name}"
    if isinstance(pk, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(pk, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(pk, dsa.DSAPublicKey):
        return f"DSA {pk.key_size}"
    return type(pk).__name__.removesuffix("PublicKey") or type(pk).__name__


def load_chain_certs(chain) -> list[x509.Certificate]:
    out = []
    for x in chain or []:
        if isinstance(x, str):
            der = ssl.PEM_cert_to_DER_cert(x)
        elif isinstance(x, (bytes, bytearray)):
            if bytes(x).startswith(b"-----"):
                der = ssl.PEM_cert_to_DER_cert(bytes(x).decode("ascii", "strict"))
            else:
                der = bytes(x)
        elif hasattr(x, "public_bytes"):
            der = x.public_bytes(ssl.ENCODING_DER)
        else:
            der = x
        out.append(x509.load_der_x509_certificate(der))
    return out


def handshake_and_observe(domain, port, timeout=8, target=None, ctx=None):
    """对 target 或 domain 的端口做一次 TLS 握手，返回 (证书链, TLS 版本, 协商组或 None)。"""
    if ctx is None:
        ctx = ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname=domain)
    rx = bytearray()
    deadline = time.monotonic() + timeout
    with socket.create_connection((target or domain, port), timeout=timeout) as sock:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("TLS 握手超时")
            sock.settimeout(max(remaining, 0.001))
            data = outgoing.read()
            if data:
                sock.sendall(data)
            try:
                obj.do_handshake()
                data = outgoing.read()
                if data:
                    sock.sendall(data)
                break
            except ssl.SSLWantReadError:
                data = outgoing.read()
                if data:
                    sock.sendall(data)
                chunk = sock.recv(16384)
                if not chunk:
                    raise OSError("连接在 TLS 握手过程中被关闭")
                rx.extend(chunk)
                incoming.write(chunk)
            except ssl.SSLWantWriteError:
                data = outgoing.read()
                if data:
                    sock.sendall(data)
        certs = load_chain_certs(obj.get_unverified_chain())
        ver = obj.version()
        group = parse_negotiated_group(bytes(rx))
    return certs, ver, group
