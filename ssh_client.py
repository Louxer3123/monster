"""SSH connection manager for VPS Monitor."""

import json
import os
import paramiko
import threading
from pathlib import Path
from typing import Optional

CONFIG_PATH = Path(__file__).parent / "config.json"


def load_config() -> dict:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


class SSHClient:
    def __init__(self):
        self._client: Optional[paramiko.SSHClient] = None
        self._lock = threading.Lock()
        self.config = load_config()

    def _connect(self) -> paramiko.SSHClient:
        cfg = self.config
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        connect_kwargs = {
            "hostname": cfg["host"],
            "port": cfg.get("port", 22),
            "username": cfg["username"],
            "timeout": 10,
        }

        key_path = cfg.get("key_path")
        password = cfg.get("password")

        if key_path:
            expanded = os.path.expanduser(key_path)
            if os.path.exists(expanded):
                connect_kwargs["key_filename"] = expanded
            elif password:
                connect_kwargs["password"] = password
        elif password:
            connect_kwargs["password"] = password

        client.connect(**connect_kwargs)
        return client

    def get_client(self) -> paramiko.SSHClient:
        with self._lock:
            if self._client is None or not self._is_alive():
                self._client = self._connect()
            return self._client

    def _is_alive(self) -> bool:
        try:
            transport = self._client.get_transport()
            return transport is not None and transport.is_active()
        except Exception:
            return False

    def exec(self, command: str, timeout: int = 15) -> str:
        client = self.get_client()
        _, stdout, stderr = client.exec_command(command, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
        return out if out else err

    def exec_lines(self, command: str, timeout: int = 15) -> list[str]:
        result = self.exec(command, timeout)
        return [line for line in result.splitlines() if line.strip()]

    def close(self):
        with self._lock:
            if self._client:
                self._client.close()
                self._client = None


# Singleton
ssh = SSHClient()
