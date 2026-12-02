#!/usr/bin/env python3
"""使用独立 OpenSSL MD4 和 Python HMAC 验证 SMB NTLMv2 基础认证。"""

import hashlib
import hmac
import http.server
import json
import os
import runpy
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path

helpers = runpy.run_path(str(Path(__file__).with_name("probe-authentication.py")))
exact = helpers["exact"]
output = Path("target/smb-authentication-acceptance")
output.mkdir(parents=True, exist_ok=True)
events = []


class Callback(http.server.BaseHTTPRequestHandler):
    """收集仅含合成凭据的认证事件。"""

    def do_POST(self):
        if self.headers.get("Authorization") != "Bearer synthetic-test-token":
            self.send_error(401)
            return
        events.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


def header(command, session=0):
    """生成最小 SMB2 同步请求头。"""
    data = bytearray(64)
    data[:4] = b"\xfeSMB"
    struct.pack_into("<H", data, 4, 64)
    struct.pack_into("<H", data, 12, command)
    struct.pack_into("<Q", data, 40, session)
    return bytes(data)


def exchange(stream, packet):
    """发送及读取完整 NetBIOS 帧。"""
    stream.sendall(struct.pack(">I", len(packet)) + packet)
    return exact(stream, int.from_bytes(exact(stream, 4), "big"))


def setup(stream, token, session=0):
    """执行 SMB2 Session Setup。"""
    body = bytearray(24)
    struct.pack_into("<H", body, 0, 25)
    struct.pack_into("<HH", body, 12, 88, len(token))
    return exchange(stream, header(1, session) + body + token)


def authenticate(challenge, username="User", password="Password", domain="Domain"):
    """通过独立密码学实现生成 Type 3 消息。"""
    nt_hash = subprocess.run(
        ["openssl", "dgst", "-md4", "-provider", "legacy", "-binary"],
        input=password.encode("utf-16le"),
        capture_output=True,
        check=True,
    ).stdout
    key = hmac.digest(nt_hash, (username.upper() + domain).encode("utf-16le"), "md5")
    blob = b"\x01\x01" + bytes(6) + bytes(8) + os.urandom(8) + bytes(12)
    response = hmac.digest(key, challenge + blob, "md5") + blob
    fields = [
        b"",
        response,
        domain.encode("utf-16le"),
        username.encode("utf-16le"),
        b"",
        b"",
    ]
    message = bytearray(b"NTLMSSP\0" + struct.pack("<I", 3))
    offset = 64
    for value in fields:
        message.extend(struct.pack("<HHI", len(value), len(value), offset))
        offset += len(value)
    message.extend(struct.pack("<I", 0x008A0205))
    return bytes(message) + b"".join(fields)


def attempt(
    username="User", password="Password", domain="Domain", replay=None, session=1
):
    """执行新的连接与挑战；可注入旧响应验证重放拒绝。"""
    with socket.create_connection(("127.0.0.1", 445), timeout=4) as stream:
        body = bytearray(36)
        struct.pack_into("<HH", body, 0, 36, 1)
        reply = exchange(stream, header(0) + body + struct.pack("<H", 0x0210))
        assert reply[8:12] == bytes(4)
        reply = setup(stream, b"NTLMSSP\0" + struct.pack("<II", 1, 0x008A0205))
        assert int.from_bytes(reply[8:12], "little") == 0xC0000016
        offset = reply.index(b"NTLMSSP\0")
        challenge = reply[offset + 24 : offset + 32]
        token = (
            replay
            if replay is not None
            else authenticate(challenge, username, password, domain)
        )
        reply = setup(stream, token, session)
        return reply[8:12] == bytes(4), challenge, token


def session_security(tamper=None):
    """独立验证 RC4 密钥交换、MIC 与 SMB2 签名和重放拒绝。"""
    with socket.create_connection(("127.0.0.1", 445), timeout=4) as stream:
        body = bytearray(36)
        struct.pack_into("<HH", body, 0, 36, 1)
        exchange(stream, header(0) + body + struct.pack("<H", 0x0210))
        negotiate = b"NTLMSSP\0" + struct.pack("<II", 1, 0x408A0215)
        reply = setup(stream, negotiate)
        challenge_message = reply[reply.index(b"NTLMSSP\0") :]
        challenge = challenge_message[24:32]
        nt_hash = subprocess.run(
            ["openssl", "dgst", "-md4", "-provider", "legacy", "-binary"],
            input="Password".encode("utf-16le"),
            capture_output=True,
            check=True,
        ).stdout
        response_key = hmac.digest(nt_hash, "USERDomain".encode("utf-16le"), "md5")
        av = struct.pack("<HHI", 6, 4, 2) + bytes(4)
        blob = (
            b"\x01\x01" + bytes(6) + bytes(8) + os.urandom(8) + bytes(4) + av + bytes(4)
        )
        proof = hmac.digest(response_key, challenge + blob, "md5")
        base_key = hmac.digest(response_key, proof, "md5")
        exported = os.urandom(16)
        encrypted = subprocess.run(
            ["openssl", "enc", "-rc4", "-provider", "legacy", "-K", base_key.hex()],
            input=exported,
            capture_output=True,
            check=True,
        ).stdout
        fields = [
            b"",
            proof + blob,
            "Domain".encode("utf-16le"),
            "User".encode("utf-16le"),
            b"",
            encrypted,
        ]
        token = bytearray(b"NTLMSSP\0" + struct.pack("<I", 3))
        offset = 80
        for value in fields:
            token.extend(struct.pack("<HHI", len(value), len(value), offset))
            offset += len(value)
        token.extend(struct.pack("<I", 0x408A0215) + bytes(16))
        token.extend(b"".join(fields))
        token[64:80] = hmac.digest(
            exported, negotiate + challenge_message + token, "md5"
        )
        if tamper == "mic":
            token[64] ^= 1
        if tamper == "key":
            token[-1] ^= 1
        reply = setup(stream, token, 1)
        if tamper:
            assert reply[8:12] != bytes(4)
            return
        assert reply[8:12] == bytes(4)

        def verify(message):
            assert message[16] & 8
            supplied = message[48:64]
            zeroed = message[:48] + bytes(16) + message[64:]
            assert supplied == hmac.digest(exported, zeroed, "sha256")[:16]

        verify(reply)

        def echo(identifier, signed=True, tamper=False):
            message = bytearray(header(13, 1) + bytes([4, 0, 0, 0]))
            struct.pack_into("<Q", message, 24, identifier)
            if signed:
                message[16] |= 8
                message[48:64] = hmac.digest(exported, message, "sha256")[:16]
                if tamper:
                    message[48] ^= 1
            response = exchange(stream, message)
            verify(response)
            return response[8:12] == bytes(4)

        assert not echo(1, signed=False)
        assert echo(1)
        assert not echo(2, tamper=True)
        assert not echo(1)
        assert echo(2)
        logoff = bytearray(header(2, 1) + bytes([4, 0, 0, 0]))
        struct.pack_into("<Q", logoff, 24, 3)
        logoff[16] |= 8
        logoff[48:64] = hmac.digest(exported, logoff, "sha256")[:16]
        reply = exchange(stream, logoff)
        assert reply[8:12] == bytes(4)
        verify(reply)
        assert exchange(stream, header(13, 1) + bytes([4, 0, 0, 0]))[8:12] != bytes(4)


def main():
    """运行限定能力的引擎验收，不将其视为完整 SMB 客户端验收。"""
    callback = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Callback)
    threading.Thread(target=callback.serve_forever, daemon=True).start()
    binary = "target/debug/protocol-simulation-engine"
    config = dict(
        schemaVersion=1,
        protocol="smb",
        ruleId="smb-auth-test",
        ruleName="SMB authentication test",
        instanceId="smb-auth-test",
        callbackUrl=f"http://127.0.0.1:{callback.server_port}/events",
        callbackToken="synthetic-test-token",
        endpoints=[helpers["endpoint"]("main", 445)],
        behavior=dict(
            domain="Domain", credentials=[dict(username="User", password="Password")]
        ),
    )
    try:
        with helpers["engine"](binary, output, config):
            accepted, first, token = attempt()
            assert accepted
            assert not attempt(password="wrong")[0]
            assert not attempt(username="Unknown")[0]
            assert not attempt(domain="Other")[0]
            assert not attempt(session=2)[0]
            accepted, second, _ = attempt(replay=token)
            assert not accepted and first != second
            session_security()
            session_security("mic")
            session_security("key")
            deadline = time.monotonic() + 5
            while (
                time.monotonic() < deadline
                and sum(e["eventType"] == "auth_attempt" for e in events) < 9
            ):
                time.sleep(0.02)
            audits = [e for e in events if e["eventType"] == "auth_attempt"]
            assert len(audits) == 9
            assert (
                sum(
                    e["metadata"]["authentication"]["outcome"] == "accepted"
                    for e in audits
                )
                == 2
            )
            assert all(e["payloadHex"] is None for e in audits)
        (output / "events.json").write_text(json.dumps(events, indent=2))
        (output / "results.json").write_text(
            json.dumps(
                dict(
                    passed=True,
                    authenticationEvents=9,
                    engineSha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                    scope="NTLMv2 proof, MIC, session key exchange and SMB2 signing",
                ),
                indent=2,
            )
        )
        print(
            "PASS: SMB NTLMv2 proof, MIC, key exchange, signatures, replay rejection and logoff"
        )
    finally:
        callback.shutdown()
        callback.server_close()


if __name__ == "__main__":
    main()
