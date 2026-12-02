#!/usr/bin/env python3
"""对正式规则部署的映射端口执行原生协议与实际凭据验收。"""

import base64
import ftplib
import http.client
import imaplib
import os
import poplib
import smtplib
import socket
import ssl
import struct
import subprocess
import uuid


def exact(stream, size):
    """读取完整帧；截断立即失败。"""
    value = bytearray()
    while len(value) < size:
        chunk = stream.recv(size - len(value))
        assert chunk, "protocol response was truncated"
        value.extend(chunk)
    return bytes(value)


def until(stream, marker):
    """读取有界行协议提示。"""
    value = b""
    while not value.endswith(marker):
        value += exact(stream, 1)
        assert len(value) < 65536, "protocol prompt exceeded size limit"
    return value


def tlv(tag, value):
    """生成测试使用的有界 BER TLV。"""
    length = len(value)
    encoded = bytes([length]) if length < 128 else b"\x81" + bytes([length])
    return bytes([tag]) + encoded + value


def native_probe(protocol, behavior, endpoints, output, host="127.0.0.1"):
    """使用规则的实际配置执行成功和失败认证，返回验收范围。"""
    port = next(
        endpoint["hostPort"]
        for endpoint in endpoints
        if endpoint["endpointId"] != "tls"
    )
    tls_port = next(
        (
            endpoint["hostPort"]
            for endpoint in endpoints
            if endpoint["endpointId"] == "tls"
        ),
        None,
    )
    credential = (behavior.get("credentials") or [dict(username="", password="")])[0]
    user, password = credential["username"], credential["password"]
    context = ssl._create_unverified_context()
    if protocol == "http":
        for endpoint in [port] + ([tls_port] if tls_port else []):
            client = (
                http.client.HTTPSConnection(host, endpoint, context=context, timeout=5)
                if endpoint == tls_port
                else http.client.HTTPConnection(host, endpoint, timeout=5)
            )
            try:
                for supplied, expected in [("wrong-password", 401), (password, 200)]:
                    auth = base64.b64encode((user + ":" + supplied).encode()).decode()
                    client.request(
                        "GET", "/admin", headers={"Authorization": "Basic " + auth}
                    )
                    response = client.getresponse()
                    response.read()
                    assert response.status == expected
            finally:
                client.close()
    elif protocol == "smtp":
        with smtplib.SMTP(host, port, timeout=5) as client:
            client.starttls(context=context)
            try:
                client.login(user, "wrong-password")
            except smtplib.SMTPAuthenticationError:
                pass
            else:
                raise AssertionError("SMTP accepted incorrect password")
            assert client.login(user, password)[0] == 235
            assert client.noop()[0] == 250
    elif protocol == "pop3":
        client = poplib.POP3(host, port, timeout=5)
        try:
            client.stls(context=context)
            client.user(user)
            try:
                client.pass_("wrong-password")
            except poplib.error_proto:
                pass
            else:
                raise AssertionError("POP3 accepted incorrect password")
            client.user(user)
            client.pass_(password)
            client.stat()
            client.quit()
        finally:
            client.close()
    elif protocol == "imap":
        client = imaplib.IMAP4(host, port, timeout=5)
        client.starttls(ssl_context=context)
        try:
            client.login(user, "wrong-password")
        except imaplib.IMAP4.error:
            pass
        else:
            raise AssertionError("IMAP accepted incorrect password")
        assert client.login(user, password)[0] == "OK"
        assert client.select("INBOX")[0] == "OK"
        client.logout()
    elif protocol == "ftp":
        with ftplib.FTP_TLS(context=context, timeout=5) as client:
            client.connect(host, port)
            client.auth()
            try:
                client.login(user, "wrong-password")
            except ftplib.error_perm:
                pass
            else:
                raise AssertionError("FTP accepted incorrect password")
            assert client.login(user, password).startswith("230")
            assert client.pwd() == "/"
    elif protocol == "postgresql":
        import psycopg

        values = dict(
            host=host,
            port=port,
            user=user,
            dbname=(behavior.get("databases") or ["postgres"])[0],
            sslmode="require",
            connect_timeout=5,
        )
        try:
            psycopg.connect(**values, password="wrong-password")
        except psycopg.OperationalError:
            pass
        else:
            raise AssertionError("PostgreSQL accepted incorrect password")
        with psycopg.connect(**values, password=password, autocommit=True) as client:
            assert client.execute("SELECT version()").fetchone()[0]
    elif protocol == "mysql":
        import pymysql

        values = dict(
            host=host,
            port=port,
            user=user,
            ssl={"check_hostname": False},
            connect_timeout=5,
            autocommit=True,
        )
        try:
            pymysql.connect(**values, password="wrong-password")
        except pymysql.err.OperationalError:
            pass
        else:
            raise AssertionError("MySQL accepted incorrect password")
        client = pymysql.connect(**values, password=password)
        try:
            with client.cursor() as cursor:
                cursor.execute("SELECT VERSION()")
                assert cursor.fetchone()[0]
        finally:
            client.close()
    elif protocol == "mongodb":
        diagnostic = http.client.HTTPConnection(host, port, timeout=5)
        try:
            diagnostic.request("GET", "/")
            response = diagnostic.getresponse()
            assert response.status == 200 and b"MongoDB over HTTP" in response.read()
        finally:
            diagnostic.close()
        from pymongo import MongoClient
        from pymongo.errors import OperationFailure

        values = dict(
            host=host,
            port=tls_port or port,
            username=user,
            authSource=behavior.get("auth_database", "admin"),
            authMechanism="SCRAM-SHA-256",
            directConnection=True,
            serverSelectionTimeoutMS=5000,
        )
        if tls_port:
            values.update(tls=True, tlsAllowInvalidCertificates=True)
        with MongoClient(**values, password="wrong-password") as client:
            try:
                client.admin.command("ping")
            except OperationFailure:
                pass
            else:
                raise AssertionError("MongoDB accepted incorrect password")
        with MongoClient(**values, password=password) as client:
            assert client.admin.command("ping")["ok"] == 1
            assert client.inventory.services.find_one({}) is not None
    elif protocol == "smb":
        from smbprotocol.connection import Connection, Dialects
        from smbprotocol.exceptions import SMBAuthenticationError, SMBResponseException
        from smbprotocol.open import Open
        from smbprotocol.session import Session
        from smbprotocol.tree import TreeConnect

        for supplied, accepted in [("wrong-password", False), (password, True)]:
            connection = Connection(uuid.uuid4(), host, port=port, require_signing=True)
            try:
                connection.connect(dialect=Dialects.SMB_2_1_0, timeout=5)
                session = Session(
                    connection,
                    username=behavior.get("domain", "LAB") + "\\" + user,
                    password=supplied,
                    require_encryption=False,
                )
                try:
                    session.connect()
                except (SMBResponseException, SMBAuthenticationError):
                    assert not accepted
                    continue
                assert accepted and session.signing_required
                tree = TreeConnect(session, "\\\\" + host + "\\Public")
                tree.connect()
                handle = Open(tree, "README.txt")
                handle.create(2, 0x120089, 0x80, 7, 1, 0x40)
                assert b"Service status: healthy" in handle.read(0, 65536)
                handle.close()
                tree.disconnect()
                session.disconnect()
            finally:
                connection.disconnect()
    elif protocol == "ssh":
        askpass = output / "ssh-askpass.sh"
        askpass.write_text('#!/bin/sh\nprintf "%s\\n" "$PROBE_SSH_PASSWORD"\n')
        askpass.chmod(0o700)
        for supplied, accepted in [("wrong-password", False), (password, True)]:
            result = subprocess.run(
                [
                    "ssh",
                    "-F",
                    "/dev/null",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "PreferredAuthentications=password",
                    "-o",
                    "PubkeyAuthentication=no",
                    "-o",
                    "NumberOfPasswordPrompts=1",
                    "-o",
                    "ConnectTimeout=5",
                    "-p",
                    str(port),
                    user + "@" + host,
                    "id",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=15,
                start_new_session=True,
                env={
                    **os.environ,
                    "SSH_ASKPASS": str(askpass.resolve()),
                    "SSH_ASKPASS_REQUIRE": "force",
                    "DISPLAY": ":0",
                    "PROBE_SSH_PASSWORD": supplied,
                },
            )
            assert (result.returncode == 0) == accepted
            if accepted:
                assert result.stdout
    elif protocol == "telnet":
        for supplied, accepted in [("wrong-password", False), (password, True)]:
            with socket.create_connection((host, port), timeout=5) as stream:
                until(stream, b"login: ")
                stream.sendall(user.encode() + b"\r\n")
                until(stream, b"Password: ")
                stream.sendall(supplied.encode() + b"\r\n")
                until(
                    stream,
                    (
                        behavior.get("prompt", "$ ").encode()
                        if accepted
                        else b"Login incorrect\r\n"
                    ),
                )
                if accepted:
                    stream.sendall(b"exit\r\n")
                    until(stream, b"logout\r\n")
    elif protocol == "redis":
        with socket.create_connection((host, port), timeout=5) as stream:
            reader = stream.makefile("rb")
            stream.sendall(b"AUTH wrong-password\r\n")
            assert reader.readline().startswith(b"-")
            if behavior.get("require_auth"):
                stream.sendall(
                    b"AUTH " + behavior.get("password", "redis").encode() + b"\r\n"
                )
                assert reader.readline() == b"+OK\r\n"
            stream.sendall(b"PING\r\n")
            assert reader.readline() == b"+PONG\r\n"
            reader.close()
    elif protocol == "mqtt":
        for supplied, accepted in [("wrong-password", False), (password, True)]:
            with socket.create_connection((host, tls_port or port), timeout=5) as raw:
                stream = (
                    context.wrap_socket(raw, server_hostname="localhost")
                    if tls_port
                    else raw
                )
                try:
                    pair = lambda value: struct.pack(">H", len(value)) + value
                    anonymous = (
                        accepted
                        and not behavior.get("credentials")
                        and behavior.get("allow_anonymous", True)
                    )
                    payload = (
                        b"\0\x04MQTT\x04"
                        + bytes([2 if anonymous else 0xC2])
                        + b"\0\x1e"
                        + pair(b"platform-test")
                    )
                    if not anonymous:
                        payload += pair(user.encode()) + pair(supplied.encode())
                    assert len(payload) < 128
                    stream.sendall(bytes([0x10, len(payload)]) + payload)
                    assert exact(stream, 4) == bytes([0x20, 2, 0, 0 if accepted else 5])
                    if accepted:
                        stream.sendall(b"\xc0\0")
                        assert exact(stream, 2) == b"\xd0\0"
                finally:
                    if stream is not raw:
                        stream.close()
    elif protocol == "vnc":
        for supplied, accepted in [
            (b"wrong", False),
            (behavior["password"].encode(), True),
        ]:
            with socket.create_connection((host, port), timeout=5) as stream:
                assert exact(stream, 12) == b"RFB 003.008\n"
                stream.sendall(b"RFB 003.008\n")
                assert exact(stream, 2) == b"\x01\x02"
                stream.sendall(b"\x02")
                challenge = exact(stream, 16)
                key = bytes(
                    int(f"{value:08b}"[::-1], 2)
                    for value in supplied.ljust(8, b"\0")[:8]
                )
                response = subprocess.run(
                    [
                        "openssl",
                        "enc",
                        "-des-ecb",
                        "-provider",
                        "legacy",
                        "-K",
                        key.hex(),
                        "-nopad",
                    ],
                    input=challenge,
                    capture_output=True,
                    check=True,
                ).stdout
                stream.sendall(response)
                assert int.from_bytes(exact(stream, 4), "big") == (0 if accepted else 1)
                if accepted:
                    stream.sendall(b"\x01")
                    initial = exact(stream, 24)
                    exact(stream, int.from_bytes(initial[20:24], "big"))
    elif protocol == "ldap":
        with socket.create_connection((host, port), timeout=5) as raw:
            packet = lambda operation: tlv(0x30, tlv(2, b"\x01") + operation)

            def reply(stream):
                header = exact(stream, 2)
                assert header[0] == 0x30 and header[1] < 128
                return exact(stream, header[1])

            raw.sendall(packet(tlv(0x77, tlv(0x80, b"1.3.6.1.4.1.1466.20037"))))
            assert b"\x0a\x01\x00" in reply(raw)
            with context.wrap_socket(raw, server_hostname="localhost") as stream:
                for supplied, code in [("wrong-password", 49), (password, 0)]:
                    stream.sendall(
                        packet(
                            tlv(
                                0x60,
                                tlv(2, b"\x03")
                                + tlv(4, user.encode())
                                + tlv(0x80, supplied.encode()),
                            )
                        )
                    )
                    assert bytes([10, 1, code]) in reply(stream)
    elif protocol == "memcached":
        with socket.create_connection((host, port), timeout=5) as stream:
            stream.sendall(b"version\r\n")
            assert until(stream, b"\r\n").startswith(b"VERSION ")
    elif protocol == "dns":
        query = (
            struct.pack(">HHHHHH", 0x1221, 0x0100, 1, 0, 0, 0)
            + b"\x07version\x04bind\0"
            + struct.pack(">HH", 16, 3)
        )
        for endpoint in endpoints:
            port = endpoint["hostPort"]
            udp = endpoint["transport"] == "udp"
            with socket.socket(
                type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
            ) as stream:
                stream.settimeout(5)
                stream.connect((host, port))
                if udp:
                    stream.send(query)
                    response = stream.recv(4096)
                else:
                    stream.sendall(struct.pack(">H", len(query)) + query)
                    response = exact(stream, int.from_bytes(exact(stream, 2), "big"))
                assert (
                    response[:2] == query[:2]
                    and behavior["server_version"].encode() in response
                )
    elif protocol == "snmp":
        binding = tlv(0x30, tlv(6, bytes.fromhex("2b06010201010100")) + tlv(5, b""))
        packet = tlv(
            0x30,
            tlv(2, b"\x01")
            + tlv(4, behavior.get("community", "public").encode())
            + tlv(0xA0, tlv(2, b"\x01") + tlv(2, b"\0") * 2 + tlv(0x30, binding)),
        )
        with socket.socket(type=socket.SOCK_DGRAM) as stream:
            stream.settimeout(5)
            stream.sendto(packet, (host, port))
            response = stream.recv(8192)
            assert behavior["system_description"].encode() in response
    elif protocol == "rdp":
        request = bytes.fromhex("030000130ee000000000000100080000000000")
        for selected, expected in [
            (0, bytes.fromhex("0200080000000000")),
            (3, bytes.fromhex("0300080002000000")),
        ]:
            with socket.create_connection((host, port), timeout=5) as stream:
                message = bytearray(request)
                message[-4:] = struct.pack("<I", selected)
                stream.sendall(message[:2])
                stream.sendall(message[2:])
                response = exact(stream, 19)
                assert response[5] == 0xD0 and response[11:] == expected
    else:
        raise AssertionError("unsupported protocol acceptance: " + protocol)
    return dict(protocol=protocol, passed=True, tlsEndpoint=tls_port is not None)
