#!/usr/bin/env python3
"""使用 Psycopg 和 PyMySQL 验证数据库认证、TLS 与完整审计。"""

import argparse
import hashlib
import http.server
import json
import runpy
import ssl
import subprocess
import threading
import time
from pathlib import Path

import psycopg
import pymongo
import pymysql


def run(args):
    """逐个启动合成数据库实例，不连接任何真实数据库。"""
    helpers = runpy.run_path(str(Path(__file__).with_name("probe-authentication.py")))
    engine = helpers["engine"]
    endpoint = helpers["endpoint"]
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    certificate = output / "certificate.pem"
    key = output / "private-key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
        ],
        capture_output=True,
        check=True,
    )
    key.chmod(0o600)
    events, checks = [], []

    class Callback(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            if self.headers.get("Authorization") != "Bearer synthetic-test-token":
                self.send_error(401)
                return
            events.append(
                json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            )
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    callback = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Callback)
    thread = threading.Thread(target=callback.serve_forever, daemon=True)
    thread.start()
    try:
        for protocol, port, methods in [
            ("postgresql", 5432, ["password", "scram-sha-256"]),
            ("mysql", 3306, ["mysql_native_password", "caching_sha2_password"]),
        ]:
            for method in methods:
                for encrypted in [False, True]:
                    name = f"{protocol}-{method}-{'tls' if encrypted else 'plain'}"
                    profile = output / name
                    profile.mkdir(exist_ok=True)
                    version = (
                        "16.2-veydeck" if protocol == "postgresql" else "8.0.36-veydeck"
                    )
                    config = dict(
                        schemaVersion=1,
                        protocol=protocol,
                        ruleId="database-acceptance",
                        ruleName="Database acceptance",
                        instanceId=name,
                        callbackUrl=f"http://127.0.0.1:{callback.server_port}/events",
                        callbackToken="synthetic-test-token",
                        endpoints=[endpoint("main", port)],
                        behavior=dict(
                            authentication_method=method,
                            server_version=version,
                            credentials=[dict(username="user", password="secret")],
                            databases=["inventory"],
                        ),
                        tlsIdentity=dict(
                            certificatePem=certificate.read_text(),
                            privateKeyPem=key.read_text(),
                        )
                        if encrypted
                        else None,
                    )
                    with engine(args.engine, profile, config):
                        for username, password, accepted in [
                            ("user", "secret", True),
                            ("user", "wrong", False),
                            ("missing", "secret", False),
                        ]:
                            try:
                                if protocol == "postgresql":
                                    connection = psycopg.connect(
                                        host="127.0.0.1",
                                        port=port,
                                        user=username,
                                        password=password,
                                        dbname="inventory",
                                        connect_timeout=4,
                                        sslmode="verify-full"
                                        if encrypted
                                        else "disable",
                                        sslrootcert=str(certificate),
                                        gssencmode="disable",
                                        autocommit=True,
                                        cursor_factory=psycopg.ClientCursor,
                                    )
                                    try:
                                        assert accepted, (
                                            "unexpected PostgreSQL authentication success"
                                        )
                                        assert (
                                            bool(connection.pgconn.ssl_in_use)
                                            == encrypted
                                        )
                                        assert (
                                            connection.execute(
                                                "SHOW server_version"
                                            ).fetchone()[0]
                                            == version
                                        )
                                    finally:
                                        connection.close()
                                else:
                                    context = (
                                        ssl.create_default_context(
                                            cafile=str(certificate)
                                        )
                                        if encrypted
                                        else None
                                    )
                                    connection = pymysql.connect(
                                        host="127.0.0.1",
                                        port=port,
                                        user=username,
                                        password=password,
                                        database="inventory",
                                        connect_timeout=4,
                                        read_timeout=4,
                                        write_timeout=4,
                                        ssl=context,
                                        autocommit=True,
                                    )
                                    try:
                                        assert accepted, (
                                            "unexpected MySQL authentication success"
                                        )
                                        assert (
                                            isinstance(connection._sock, ssl.SSLSocket)
                                            == encrypted
                                        )
                                        with connection.cursor() as cursor:
                                            cursor.execute("SELECT VERSION()")
                                            assert cursor.fetchone()[0] == version
                                    finally:
                                        connection.close()
                            except psycopg.OperationalError as error:
                                assert protocol == "postgresql" and not accepted
                                assert "password authentication failed" in str(error)
                            except pymysql.err.OperationalError as error:
                                assert (
                                    protocol == "mysql"
                                    and not accepted
                                    and error.args[0] == 1045
                                )
                        for _ in range(100):
                            auth = [
                                event
                                for event in events
                                if event["instanceId"] == name
                                and event["eventType"] == "auth_attempt"
                            ]
                            if len(auth) == 3:
                                break
                            time.sleep(0.02)
                        assert len(auth) == 3, (
                            f"{name}: authentication audit is incomplete"
                        )
                        outcomes = [
                            event["metadata"]["authentication"]["outcome"]
                            for event in auth
                        ]
                        assert sorted(outcomes) == ["accepted", "rejected", "rejected"]
                        for event in auth:
                            audit = event["metadata"]["authentication"]
                            material = audit["material"]
                            if protocol == "postgresql" and method == "scram-sha-256":
                                assert material["kind"] == "scram_transcript"
                                assert all(
                                    material[field]
                                    for field in [
                                        "client_first",
                                        "server_first",
                                        "client_final",
                                    ]
                                )
                                assert "p=" in material["client_final"]
                            elif protocol == "postgresql" or (
                                method == "caching_sha2_password" and encrypted
                            ):
                                assert material["kind"] == "password"
                                assert material["password_hex"] in {
                                    "736563726574",
                                    "77726f6e67",
                                }
                            else:
                                assert material["kind"] == "challenge_response"
                                assert len(material["challenge_hex"]) == 40
                        assert (
                            len(
                                {
                                    event["metadata"]["authentication"]["sessionId"]
                                    for event in auth
                                }
                            )
                            == 3
                        )
                        checks.append(dict(profile=name, passed=True))
        for encrypted in [False, True]:
            name = "mongodb-scram-" + ("tls" if encrypted else "plain")
            profile = output / name
            profile.mkdir(exist_ok=True)
            config = dict(
                schemaVersion=1,
                protocol="mongodb",
                ruleId="database-acceptance",
                ruleName="Database acceptance",
                instanceId=name,
                callbackUrl=f"http://127.0.0.1:{callback.server_port}/events",
                callbackToken="synthetic-test-token",
                endpoints=[endpoint("main", 27017)]
                + ([endpoint("tls", 27018)] if encrypted else []),
                behavior=dict(
                    server_version="7.0.14-veydeck",
                    require_auth=True,
                    auth_database="admin",
                    credentials=[dict(username="user", password="secret")],
                ),
                tlsIdentity=dict(
                    certificatePem=certificate.read_text(),
                    privateKeyPem=key.read_text(),
                )
                if encrypted
                else None,
            )
            options = dict(
                host="127.0.0.1",
                port=27018 if encrypted else 27017,
                directConnection=True,
                maxPoolSize=1,
                serverSelectionTimeoutMS=4000,
                connectTimeoutMS=3000,
                socketTimeoutMS=3000,
            )
            if encrypted:
                options.update(tls=True, tlsCAFile=str(certificate))
            with engine(args.engine, profile, config):
                for username, password, accepted in [
                    ("user", "secret", True),
                    ("user", "wrong", False),
                    ("missing", "secret", False),
                ]:
                    with pymongo.MongoClient(
                        **options,
                        username=username,
                        password=password,
                        authSource="admin",
                        authMechanism="SCRAM-SHA-256",
                    ) as client:
                        try:
                            client.admin.command("ping")
                            assert accepted, "unexpected MongoDB authentication success"
                            assert client.server_info()["version"] == "7.0.14-veydeck"
                            assert "inventory" in client.list_database_names()
                            assert (
                                client.inventory.services.find_one({})["name"]
                                == "internal-service"
                            )
                        except pymongo.errors.OperationFailure as error:
                            assert not accepted and error.code == 18
                with pymongo.MongoClient(**options) as anonymous:
                    assert anonymous.server_info()["version"] == "7.0.14-veydeck"
                    try:
                        anonymous.admin.command("serverStatus")
                    except pymongo.errors.OperationFailure as error:
                        assert error.code == 13
                    else:
                        raise AssertionError("anonymous MongoDB query was accepted")
                for _ in range(100):
                    auth = [
                        event
                        for event in events
                        if event["instanceId"] == name
                        and event["eventType"] == "auth_attempt"
                    ]
                    if len(auth) >= 3:
                        break
                    time.sleep(0.02)
                assert len(auth) == 3, f"{name}: authentication audit is incomplete"
                assert sorted(
                    event["metadata"]["authentication"]["outcome"] for event in auth
                ) == ["accepted", "rejected", "rejected"]
                assert all(
                    event["metadata"]["authentication"]["material"]["kind"]
                    == "scram_transcript"
                    for event in auth
                )
                assert all(
                    event["endpointId"] == ("tls" if encrypted else "main")
                    for event in auth
                )
                checks.append(dict(profile=name, passed=True))
        (output / "events.json").write_text(json.dumps(events, indent=2))
        (output / "results.json").write_text(json.dumps(checks, indent=2))
        (output / "environment.json").write_text(
            json.dumps(
                dict(
                    engineSha256=hashlib.sha256(
                        Path(args.engine).read_bytes()
                    ).hexdigest(),
                    psycopgVersion=psycopg.__version__,
                    pymysqlVersion=pymysql.VERSION_STRING,
                    pymongoVersion=pymongo.version,
                ),
                indent=2,
            )
        )
        print(
            f"PASS: {len(checks)} native database profiles, TLS, queries and complete authentication audit"
        )
    finally:
        callback.shutdown()
        callback.server_close()
        thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", default="target/debug/protocol-simulation-engine")
    parser.add_argument("--output", default="target/database-authentication-acceptance")
    run(parser.parse_args())
