
"""
CODE HUNTER PHANTOM
Localhost-only SSH Authentication Honeypot.

Features:
- Captures SSH authentication attempts.
- Rejects all login attempts.
- Never stores submitted passwords.
- Never opens a shell.
- Never executes client commands.
- Saves SSH host key permanently.
"""

import socket
import threading
import logging
from pathlib import Path

import paramiko

from backend.database import add_event

log = logging.getLogger("phantom.ssh")


class RejectingServer(paramiko.ServerInterface):

    def __init__(self, client_ip):
        self.client_ip = client_ip

    def check_auth_password(self, username, password):

        try:
            add_event(
                "ssh_honeypot_login",
                "SSH login attempt captured. Password not stored.",
                self.client_ip,
                "ssh_honeypot",
                "high",
                {
                    "username": username[:80],
                    "result": "rejected"
                }
            )

        except Exception:
            log.exception("Failed to record SSH password attempt")

        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):

        try:
            add_event(
                "ssh_honeypot_key",
                "SSH public-key login attempt captured.",
                self.client_ip,
                "ssh_honeypot",
                "medium",
                {
                    "username": username[:80],
                    "key_type": key.get_name(),
                    "result": "rejected"
                }
            )

        except Exception:
            log.exception("Failed to record SSH public-key attempt")

        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,publickey"


class SSHHoneypot:

    def __init__(self, host="127.0.0.1", port=2222):

        if host not in ("127.0.0.1", "localhost"):
            raise ValueError(
                "SSH honeypot must bind to localhost only."
            )

        self.host = host
        self.port = port

        self.thread = None
        self.running = False

        # Permanent SSH host key storage
        key_dir = Path(__file__).resolve().parent.parent / "data"
        key_dir.mkdir(parents=True, exist_ok=True)

        key_path = key_dir / "phantom_ssh_host_key"

        if key_path.exists():

            self.host_key = paramiko.RSAKey.from_private_key_file(
                str(key_path)
            )

            log.info("Existing permanent SSH host key loaded.")

        else:

            self.host_key = paramiko.RSAKey.generate(2048)

            self.host_key.write_private_key_file(
                str(key_path)
            )

            log.info("New permanent SSH host key generated.")

    def start(self):

        if self.running:
            return

        self.running = True

        self.thread = threading.Thread(
            target=self._serve,
            daemon=True
        )

        self.thread.start()

    def stop(self):

        self.running = False

        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=3)

    def _serve(self):

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        try:

            sock.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_REUSEADDR,
                1
            )

            sock.bind((self.host, self.port))
            sock.listen(10)
            sock.settimeout(1)

            log.info(
                "PHANTOM SSH honeypot listening on %s:%s",
                self.host,
                self.port
            )

            while self.running:

                try:
                    client, addr = sock.accept()

                except socket.timeout:
                    continue

                except OSError:
                    break

                worker = threading.Thread(
                    target=self._handle,
                    args=(client, addr[0]),
                    daemon=True
                )

                worker.start()

        except OSError as exc:

            log.exception("SSH honeypot server error")

            try:
                add_event(
                    "ssh_honeypot_error",
                    f"SSH honeypot could not bind: {exc}",
                    self.host,
                    "ssh_honeypot",
                    "medium",
                    {}
                )

            except Exception:
                log.exception("Failed to record SSH server error")

            self.running = False

        finally:
            sock.close()

    def _handle(self, client, ip):

        transport = None

        try:

            transport = paramiko.Transport(client)

            transport.add_server_key(self.host_key)

            transport.start_server(
                server=RejectingServer(ip)
            )

            # Keep connection alive until client disconnects.
            # No shell or command execution is enabled.
            transport.join()

        except Exception as exc:

            log.warning(
                "SSH client %s disconnected: %s",
                ip,
                exc
            )

        finally:

            try:

                if transport:
                    transport.close()

                client.close()

            except Exception:
                pass
