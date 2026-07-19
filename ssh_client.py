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


def save_config(cfg: dict) -> None:
    """Перезаписывает config.json (настройки бэкапов и т.п.)."""
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)


class SSHClient:
    def __init__(self):
        self._client: Optional[paramiko.SSHClient] = None
        self._sftp: Optional[paramiko.SFTPClient] = None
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

    def sftp_call(self, fn, *args, **kwargs):
        """Выполняет fn(sftp, ...) с переподключением при обрыве соединения.

        Ошибки уровня файлов (404/403/isdir) пробрасываются сразу,
        без повторной попытки — это не сбои соединения.
        """
        with self._lock:
            last_err = None
            for _ in range(2):
                try:
                    if self._client is None or not self._is_alive():
                        self._client = self._connect()
                        self._sftp = None
                    if self._sftp is None:
                        self._sftp = self._client.open_sftp()
                    return fn(self._sftp, *args, **kwargs)
                except (FileNotFoundError, PermissionError, IsADirectoryError):
                    raise
                except (EOFError, OSError, paramiko.SSHException) as e:
                    last_err = e
                    self._drop()
            raise last_err

    def _drop(self):
        """Сбрасывает соединение и SFTP-клиент (вызывать под self._lock)."""
        if self._sftp:
            try:
                self._sftp.close()
            except Exception:
                pass
            self._sftp = None
        if self._client:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def close(self):
        with self._lock:
            self._drop()


# Singleton
ssh = SSHClient()
