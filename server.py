"""VPS Monitor — FastAPI backend."""

import asyncio
import base64
import json
import posixpath
import re
import shlex
import stat as stat_mod
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from ssh_client import ssh, load_config, save_config

app = FastAPI(title="VPS Monster Monitor")

STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ─── Log Parsing ──────────────────────────────────────────────────────────────

# Standard nginx combined format + optional extra fields ($request_body / $body_bytes_sent)
_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)'
    r' - (?P<user>\S+)'
    r' \[(?P<time>[^\]]+)\]'
    r' "(?P<method>\S+) (?P<url>\S+)[^"]*"'
    r' (?P<status>\d+)'
    r' (?P<bytes>\d+)'
    r' "(?P<referer>[^"]*)"'
    r' "(?P<ua>[^"]*)"'
    r'(?:\s+"(?P<req_body>[^"]*)")?'
    r'(?:\s+"(?P<res_body>[^"]*)")?'
)

_ERROR_RE = re.compile(
    r'^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})'
    r' \[(?P<level>\w+)\]'
    r' (?P<pid>\d+#\d+): '
    r'(?:\*\d+ )?'
    r'(?P<msg>.+)$'
)


def parse_access_line(line: str) -> dict:
    m = _ACCESS_RE.match(line)
    if not m:
        return {"raw": line, "parse_error": True}
    d = m.groupdict()
    return {
        "ip": d["ip"],
        "time": d["time"],
        "method": d["method"],
        "url": d["url"],
        "status": int(d["status"]),
        "bytes": int(d["bytes"]) if d["bytes"] else 0,
        "referer": d["referer"] if d["referer"] != "-" else None,
        "ua": d["ua"],
        "req_body": d.get("req_body") or None,
        "res_body": d.get("res_body") or None,
        "raw": line,
    }


def parse_error_line(line: str) -> dict:
    m = _ERROR_RE.match(line)
    if not m:
        return {"raw": line, "parse_error": True}
    d = m.groupdict()
    return {
        "time": d["time"],
        "level": d["level"],
        "pid": d["pid"],
        "msg": d["msg"],
        "raw": line,
    }


# ─── Log Tailer ───────────────────────────────────────────────────────────────

class LogTailer:
    """Tracks byte offset in a remote log file and returns only new lines."""

    def __init__(self, log_path: str):
        self.log_path = log_path
        self.offset: Optional[int] = None

    def get_new_lines(self) -> list[str]:
        size_raw = safe_exec(f"wc -c < '{self.log_path}' 2>/dev/null")
        try:
            size = int(size_raw.strip())
        except Exception:
            return []

        if self.offset is None:
            raw = safe_exec(f"tail -n 50 '{self.log_path}' 2>/dev/null")
            self.offset = size
        elif size < self.offset:
            # log was rotated
            raw = safe_exec(f"tail -n 50 '{self.log_path}' 2>/dev/null")
            self.offset = size
        elif size == self.offset:
            return []
        else:
            raw = safe_exec(f"tail -c +{self.offset + 1} '{self.log_path}' 2>/dev/null")
            self.offset = size

        return [l for l in raw.splitlines() if l.strip()]


# ─── Helpers ──────────────────────────────────────────────────────────────────

def safe_exec(cmd: str, default: str = "") -> str:
    try:
        return ssh.exec(cmd)
    except Exception:
        return default


def parse_df(output: str) -> list[dict]:
    result = []
    for line in output.strip().splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 6:
            result.append({
                "filesystem": parts[0],
                "size": parts[1],
                "used": parts[2],
                "avail": parts[3],
                "use_pct": int(parts[4].replace("%", "")),
                "mount": parts[5],
            })
    return result


def get_stats() -> dict[str, Any]:
    # CPU
    cpu_raw = safe_exec("top -bn1 | grep 'Cpu(s)' | awk '{print $2}'")
    try:
        cpu = float(cpu_raw.replace(",", "."))
    except Exception:
        try:
            cpu = float(safe_exec("vmstat 1 2 | tail -1 | awk '{print 100-$15}'"))
        except Exception:
            cpu = 0.0

    # RAM
    mem_raw = safe_exec("free -b | grep Mem:")
    ram = {"total": 0, "used": 0, "free": 0, "pct": 0}
    if mem_raw:
        parts = mem_raw.split()
        try:
            total = int(parts[1])
            used = int(parts[2])
            ram = {"total": total, "used": used, "free": total - used,
                   "pct": round(used / total * 100, 1) if total else 0}
        except Exception:
            pass

    # Disk
    df_raw = safe_exec("df -h --output=source,size,used,avail,pcent,target -x tmpfs -x devtmpfs")
    if not df_raw:
        df_raw = safe_exec("df -h")
    disks = parse_df(df_raw)

    # Nginx
    cfg = load_config()
    log_path = cfg.get("nginx_log", "/var/log/nginx/access.log")
    req_count_raw = safe_exec(f"tail -n 500 '{log_path}' 2>/dev/null | wc -l")
    try:
        req_count = int(req_count_raw)
    except Exception:
        req_count = 0

    top_ips_raw = safe_exec(
        f"tail -n 1000 '{log_path}' 2>/dev/null | awk '{{print $1}}' | sort | uniq -c | sort -rn | head -5"
    )
    top_ips = []
    for line in top_ips_raw.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            top_ips.append({"count": int(parts[0]), "ip": parts[1]})

    # Top процессы по RAM (RSS, КБ)
    ps_raw = safe_exec("ps -eo pid,rss,comm 2>/dev/null | sort -k2 -rn | head -11")
    top_procs = []
    for line in ps_raw.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[1].isdigit():
            top_procs.append({"pid": int(parts[0]), "rss_kb": int(parts[1]), "name": parts[2]})

    return {
        "timestamp": datetime.utcnow().isoformat(),
        "cpu": round(cpu, 1),
        "ram": ram,
        "disks": disks,
        "nginx": {"recent_requests": req_count, "top_ips": top_ips},
        "top_procs": top_procs,
    }


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def root():
    return (STATIC_DIR / "index.html").read_text(encoding="utf-8")


@app.get("/api/stats")
async def api_stats():
    return await asyncio.to_thread(get_stats)


# ── Docker ────────────────────────────────────────────────────────────────────

@app.get("/api/docker")
async def api_docker():
    raw = safe_exec(
        "docker ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}'"
    )
    containers = []
    for line in raw.splitlines():
        parts = line.split("|")
        if len(parts) >= 4:
            containers.append({
                "id": parts[0],
                "name": parts[1],
                "image": parts[2],
                "status": parts[3],
                "ports": parts[4] if len(parts) > 4 else "",
                "running": parts[3].startswith("Up"),
            })
    return containers


@app.get("/api/docker/resource-stats")
async def api_docker_resource_stats():
    raw = await asyncio.to_thread(
        safe_exec,
        "docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}' 2>/dev/null"
    )
    result = []
    for line in raw.splitlines():
        parts = line.split("|")
        if len(parts) >= 6:
            mem_pct_str = parts[3].replace("%", "").strip()
            try:
                mem_pct = float(mem_pct_str)
            except Exception:
                mem_pct = 0.0
            cpu_pct_str = parts[1].replace("%", "").strip()
            try:
                cpu_pct = float(cpu_pct_str)
            except Exception:
                cpu_pct = 0.0
            result.append({
                "name": parts[0],
                "cpu_pct": cpu_pct,
                "cpu_str": parts[1],
                "mem_usage": parts[2],
                "mem_pct": mem_pct,
                "mem_pct_str": parts[3],
                "net_io": parts[4],
                "block_io": parts[5],
            })
    return result


@app.get("/api/docker/{name}/logs")
async def api_docker_logs(name: str, lines: int = 80):
    if not re.match(r'^[\w\-\.]+$', name):
        raise HTTPException(400, "Invalid container name")
    raw = await asyncio.to_thread(
        safe_exec,
        f"docker logs --tail {min(lines, 300)} --timestamps {name} 2>&1"
    )
    return {"lines": raw.splitlines()}


@app.post("/api/docker/{name}/restart")
async def docker_restart(name: str):
    if not re.match(r'^[\w\-\.]+$', name):
        raise HTTPException(400, "Invalid container name")
    out = await asyncio.to_thread(safe_exec, f"docker restart {name} 2>&1")
    return {"ok": True, "output": out}


@app.post("/api/docker/{name}/stop")
async def docker_stop(name: str):
    if not re.match(r'^[\w\-\.]+$', name):
        raise HTTPException(400, "Invalid container name")
    out = await asyncio.to_thread(safe_exec, f"docker stop {name} 2>&1")
    return {"ok": True, "output": out}


@app.post("/api/docker/{name}/start")
async def docker_start(name: str):
    if not re.match(r'^[\w\-\.]+$', name):
        raise HTTPException(400, "Invalid container name")
    out = await asyncio.to_thread(safe_exec, f"docker start {name} 2>&1")
    return {"ok": True, "output": out}


# ── Services ──────────────────────────────────────────────────────────────────

@app.post("/api/service/{name}/restart")
async def service_restart(name: str):
    cfg = load_config()
    allowed = cfg.get("services", [])
    if name not in allowed:
        raise HTTPException(403, f"Service '{name}' not in allowed list")
    out = await asyncio.to_thread(safe_exec, f"systemctl restart {name} 2>&1")
    return {"ok": True, "output": out}


@app.post("/api/nginx/reload")
async def nginx_reload():
    out = await asyncio.to_thread(safe_exec, "nginx -t 2>&1 && systemctl reload nginx 2>&1")
    return {"ok": True, "output": out}


@app.post("/api/cleanup/logs")
async def cleanup_logs():
    cfg = load_config()
    log_dirs = cfg.get("log_dirs", ["/var/log", "/tmp"])
    cmds = []
    for d in log_dirs:
        cmds.append(f"find {d} -maxdepth 3 -name '*.log' -mtime +7 -delete 2>/dev/null")
        cmds.append(f"find {d} -maxdepth 3 -name '*.gz' -mtime +7 -delete 2>/dev/null")
    cmds.append("journalctl --vacuum-time=7d 2>/dev/null || true")
    out = await asyncio.to_thread(safe_exec, " && ".join(cmds))
    freed = await asyncio.to_thread(safe_exec, "df -h / | tail -1 | awk '{print $4}'")
    return {"ok": True, "freed_available": freed, "output": out or "Done"}


# ── Nginx logs & stats ────────────────────────────────────────────────────────

@app.get("/api/nginx/logs")
async def nginx_logs(lines: int = 100):
    cfg = load_config()
    log_path = cfg.get("nginx_log", "/var/log/nginx/access.log")
    raw = await asyncio.to_thread(safe_exec, f"tail -n {min(lines, 500)} '{log_path}' 2>/dev/null")
    return {"lines": [parse_access_line(l) for l in raw.splitlines() if l.strip()]}


@app.get("/api/nginx/errors")
async def nginx_errors(lines: int = 100):
    cfg = load_config()
    log_path = cfg.get("nginx_error_log", "/var/log/nginx/error.log")
    raw = await asyncio.to_thread(safe_exec, f"tail -n {min(lines, 500)} '{log_path}' 2>/dev/null")
    return {"lines": [parse_error_line(l) for l in raw.splitlines() if l.strip()]}


@app.get("/api/nginx/stats")
async def nginx_stats():
    cfg = load_config()
    log_path = cfg.get("nginx_log", "/var/log/nginx/access.log")

    status_raw = safe_exec(
        f"tail -n 5000 '{log_path}' 2>/dev/null | awk '{{print $9}}' | sort | uniq -c | sort -rn"
    )
    statuses = []
    for line in status_raw.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[1].isdigit():
            statuses.append({"status": int(parts[1]), "count": int(parts[0])})

    urls_raw = safe_exec(
        f"tail -n 5000 '{log_path}' 2>/dev/null | awk '{{print $7}}' | sort | uniq -c | sort -rn | head -15"
    )
    top_urls = []
    for line in urls_raw.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            top_urls.append({"count": int(parts[0]), "url": parts[1]})

    ips_raw = safe_exec(
        f"tail -n 5000 '{log_path}' 2>/dev/null | awk '{{print $1}}' | sort | uniq -c | sort -rn | head -15"
    )
    top_ips = []
    for line in ips_raw.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            top_ips.append({"count": int(parts[0]), "ip": parts[1]})

    return {"status_distribution": statuses, "top_urls": top_urls, "top_ips": top_ips}


# ── Disk details ──────────────────────────────────────────────────────────────

@app.get("/api/disk/details")
async def disk_details():
    dirs_raw = await asyncio.to_thread(
        safe_exec,
        "du -sh /var/* /home/* /opt/* /srv/* /root/* /tmp 2>/dev/null | sort -rh | head -20"
    )
    top_dirs = []
    for line in dirs_raw.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            top_dirs.append({"size": parts[0], "path": parts[1]})

    inode_raw = await asyncio.to_thread(
        safe_exec,
        "df -i -x tmpfs -x devtmpfs | tail -n +2"
    )
    inodes = []
    for line in inode_raw.splitlines():
        parts = line.split()
        if len(parts) >= 6:
            try:
                inodes.append({
                    "filesystem": parts[0],
                    "inodes": parts[1],
                    "iused": parts[2],
                    "ifree": parts[3],
                    "iuse_pct": parts[4],
                    "mount": parts[5],
                })
            except Exception:
                pass

    return {"top_dirs": top_dirs, "inodes": inodes}


# ── Services status ───────────────────────────────────────────────────────────

@app.get("/api/services/status")
async def services_status():
    cfg = load_config()
    names = [n for n in cfg.get("services", []) if re.match(r'^[\w\-\.@]+$', n)]

    def _collect():
        out = []
        for n in names:
            st = safe_exec(f"systemctl is-active {n} 2>/dev/null")
            out.append({"name": n, "status": st.strip() or "unknown"})
        return out

    return await asyncio.to_thread(_collect)


# ── File system (SFTP) ────────────────────────────────────────────────────────

MAX_FS_READ = 1024 * 1024        # читаем максимум 1 МБ
MAX_FS_WRITE = 4 * 1024 * 1024   # пишем максимум 4 МБ

# Корневые директории, которые нельзя удалять/переименовывать через UI
_FS_PROTECTED = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64",
    "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var",
}


class FsWriteReq(BaseModel):
    path: str
    content: str = ""


class FsPathReq(BaseModel):
    path: str
    is_dir: bool = False


class FsRenameReq(BaseModel):
    old_path: str
    new_path: str


def _fs_err(e: Exception) -> HTTPException:
    """Преобразует SFTP-ошибку в HTTPException с понятным сообщением."""
    if isinstance(e, HTTPException):
        return e
    if isinstance(e, FileNotFoundError):
        return HTTPException(404, "Путь не найден")
    if isinstance(e, PermissionError):
        return HTTPException(403, "Нет доступа (проверь права на сервере)")
    if isinstance(e, IsADirectoryError):
        return HTTPException(400, "Это директория, а не файл")
    return HTTPException(500, str(e) or e.__class__.__name__)


def _fs_list(path: str) -> dict:
    path = posixpath.normpath(path or "/")

    def _op(sftp):
        items = []
        for e in sftp.listdir_attr(path):
            is_dir = stat_mod.S_ISDIR(e.st_mode)
            items.append({
                "name": e.filename,
                "is_dir": is_dir,
                "size": 0 if is_dir else e.st_size,
                "mtime": datetime.fromtimestamp(e.st_mtime).strftime("%d.%m.%Y %H:%M") if e.st_mtime else "",
                "perms": stat_mod.filemode(e.st_mode),
            })
        items.sort(key=lambda x: (not x["is_dir"], x["name"].lower()))
        return items

    items = ssh.sftp_call(_op)
    parent = posixpath.dirname(path)
    return {"path": path, "parent": parent if parent != path else None, "items": items}


@app.get("/api/fs/list")
async def fs_list(path: str = "/"):
    try:
        return await asyncio.to_thread(_fs_list, path)
    except Exception as e:
        raise _fs_err(e)


@app.get("/api/fs/read")
async def fs_read(path: str):
    def _op(sftp):
        st = sftp.stat(path)
        if stat_mod.S_ISDIR(st.st_mode):
            raise IsADirectoryError(path)
        size = st.st_size
        truncated = size > MAX_FS_READ
        with sftp.open(path, "rb") as f:
            raw = f.read(min(size, MAX_FS_READ))
        binary = b"\x00" in raw[:8192]
        return {
            "path": path,
            "size": size,
            "content": raw.decode("utf-8", errors="replace"),
            "truncated": truncated,
            "binary": binary,
        }

    try:
        return await asyncio.to_thread(ssh.sftp_call, _op)
    except Exception as e:
        raise _fs_err(e)


def _fs_write_shell(path: str, data: bytes) -> None:
    """Запасной вариант записи: base64-чанки через shell.

    Нужен для VPS, где SFTP-запись (SSH_FXP_WRITE) запрещена настройкой
    sftp-server. Ошибки редиректа (квоты, прав) ловим через subshell.
    """
    b64 = base64.b64encode(data).decode("ascii")
    qpath = shlex.quote(path)
    chunk = 200_000
    parts = [b64[i:i + chunk] for i in range(0, len(b64), chunk)] or [""]
    for i, part in enumerate(parts):
        redir = ">" if i == 0 else ">>"
        out = ssh.exec(
            f"{{ printf '%s' {shlex.quote(part)} | base64 -d {redir} {qpath}; }} 2>&1"
            " || echo __FSWRITE_FAIL__"
        )
        if "__FSWRITE_FAIL__" in out:
            msg = out.replace("__FSWRITE_FAIL__", "").strip()
            raise OSError(msg[:300] or "write failed")


@app.post("/api/fs/write")
async def fs_write(req: FsWriteReq):
    data = req.content.encode("utf-8")
    if len(data) > MAX_FS_WRITE:
        raise HTTPException(413, f"Файл слишком большой ({len(data)} байт, максимум {MAX_FS_WRITE})")

    def _op(sftp):
        with sftp.open(req.path, "wb") as f:
            f.write(data)

    try:
        await asyncio.to_thread(ssh.sftp_call, _op)
    except Exception:
        # SFTP-запись запрещена на сервере — пишем через shell
        try:
            await asyncio.to_thread(_fs_write_shell, req.path, data)
        except Exception as e2:
            raise _fs_err(e2)
    return {"ok": True, "size": len(data)}


@app.post("/api/fs/mkdir")
async def fs_mkdir(req: FsPathReq):
    try:
        await asyncio.to_thread(ssh.sftp_call, lambda sftp: sftp.mkdir(req.path))
        return {"ok": True}
    except Exception as e:
        raise _fs_err(e)


@app.post("/api/fs/delete")
async def fs_delete(req: FsPathReq):
    norm = posixpath.normpath(req.path)
    if norm in _FS_PROTECTED:
        raise HTTPException(403, f"Путь {norm} защищён от удаления")
    try:
        if req.is_dir:
            # SFTP rmdir удаляет только пустые папки, поэтому через shell
            out = await asyncio.to_thread(ssh.exec, f"rm -rf -- {shlex.quote(norm)} 2>&1")
            if out.strip():
                raise HTTPException(500, out.strip()[:300])
        else:
            await asyncio.to_thread(ssh.sftp_call, lambda sftp: sftp.remove(norm))
        return {"ok": True}
    except Exception as e:
        raise _fs_err(e)


@app.post("/api/fs/rename")
async def fs_rename(req: FsRenameReq):
    old_n = posixpath.normpath(req.old_path)
    new_n = posixpath.normpath(req.new_path)
    if old_n in _FS_PROTECTED:
        raise HTTPException(403, f"Путь {old_n} защищён от переименования")
    try:
        await asyncio.to_thread(ssh.sftp_call, lambda sftp: sftp.rename(old_n, new_n))
        return {"ok": True}
    except Exception as e:
        raise _fs_err(e)


# ── Backup (резервное копирование) ────────────────────────────────────────────

_DEFAULT_BACKUP_CFG = {"dest_dir": "/root/backups", "items": []}

_BACKUP_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_\-\.]{0,59}$')
_CONTAINER_RE = re.compile(r'^[\w\-\.]+$')
_DB_RE = re.compile(r'^[\w\-]+$')
_FILENAME_RE = re.compile(r'^[A-Za-z0-9_\-\.]+$')


class BackupDestReq(BaseModel):
    dest_dir: str


class BackupItemReq(BaseModel):
    type: str                      # "folder" | "postgres"
    name: str
    path: Optional[str] = None     # folder
    container: Optional[str] = None
    db: Optional[str] = None
    db_user: Optional[str] = None


class BackupNameReq(BaseModel):
    name: str                      # имя задачи, или "all"


class BackupFileReq(BaseModel):
    name: str                      # имя файла в dest_dir


def _backup_cfg(cfg: dict) -> dict:
    """Секция backup из конфига с дефолтами."""
    bk = cfg.get("backup") or {}
    return {
        "dest_dir": bk.get("dest_dir") or _DEFAULT_BACKUP_CFG["dest_dir"],
        "items": bk.get("items") or [],
    }


def _save_backup_cfg(bk: dict) -> None:
    cfg = load_config()
    cfg["backup"] = bk
    save_config(cfg)


def _validate_item(req: BackupItemReq, existing: list) -> dict:
    """Проверяет и нормализует задачу бэкапа. Бросает HTTPException."""
    if req.type not in ("folder", "postgres"):
        raise HTTPException(400, "Тип должен быть folder или postgres")
    if not _BACKUP_NAME_RE.match(req.name):
        raise HTTPException(400, "Название: латиница/цифры/_-., до 60 символов, начинать с буквы или цифры")
    if any(i["name"] == req.name for i in existing):
        raise HTTPException(409, f"Задача с именем «{req.name}» уже есть")

    if req.type == "folder":
        path = (req.path or "").strip()
        if not path.startswith("/") or "\n" in path or len(path) > 300:
            raise HTTPException(400, "Некорректный путь")
        return {"type": "folder", "name": req.name, "path": path.rstrip("/") or "/"}

    container = (req.container or "").strip()
    db = (req.db or "").strip()
    db_user = (req.db_user or "").strip() or "postgres"
    if not _CONTAINER_RE.match(container):
        raise HTTPException(400, "Некорректное имя контейнера")
    if not _DB_RE.match(db):
        raise HTTPException(400, "Некорректное имя базы")
    if not _DB_RE.match(db_user):
        raise HTTPException(400, "Некорректное имя пользователя БД")
    return {"type": "postgres", "name": req.name, "container": container, "db": db, "db_user": db_user}


@app.get("/api/backup/config")
async def backup_config():
    return _backup_cfg(load_config())


@app.post("/api/backup/dest")
async def backup_set_dest(req: BackupDestReq):
    dest = req.dest_dir.strip()
    if not dest.startswith("/") or "\n" in dest or len(dest) > 200:
        raise HTTPException(400, "Некорректный путь назначения")
    bk = _backup_cfg(load_config())
    bk["dest_dir"] = dest.rstrip("/") or "/"
    _save_backup_cfg(bk)
    # создаём директорию сразу, чтобы список файлов не падал
    await asyncio.to_thread(safe_exec, f"mkdir -p {shlex.quote(bk['dest_dir'])}")
    return {"ok": True, "dest_dir": bk["dest_dir"]}


@app.post("/api/backup/items/add")
async def backup_add_item(req: BackupItemReq):
    bk = _backup_cfg(load_config())
    item = _validate_item(req, bk["items"])
    bk["items"].append(item)
    _save_backup_cfg(bk)
    return {"ok": True, "item": item}


@app.post("/api/backup/items/delete")
async def backup_delete_item(req: BackupNameReq):
    bk = _backup_cfg(load_config())
    before = len(bk["items"])
    bk["items"] = [i for i in bk["items"] if i["name"] != req.name]
    if len(bk["items"]) == before:
        raise HTTPException(404, "Задача не найдена")
    _save_backup_cfg(bk)
    return {"ok": True}


def _parse_shell_result(out: str) -> tuple[Optional[int], Optional[str], str]:
    """Достаёт RC= и FILE= из вывода backup-команды. Возвращает (rc, file, остаток)."""
    rc, fname, rest = None, None, []
    for line in out.splitlines():
        if line.startswith("RC="):
            try:
                rc = int(line[3:].strip())
            except ValueError:
                pass
        elif line.startswith("FILE="):
            fname = line[5:].strip()
        else:
            rest.append(line)
    return rc, fname, "\n".join(rest).strip()


def _run_backup_item(item: dict, dest: str) -> dict:
    """Выполняет одну задачу бэкапа на VPS. Возвращает dict с результатом."""
    name = item["name"]
    qdest = shlex.quote(dest)

    if item["type"] == "folder":
        path = item["path"]
        parent = posixpath.dirname(path) or "/"
        base = posixpath.basename(path)
        cmd = (
            "TS=$(date +%Y%m%d_%H%M%S); "
            f"F={qdest}/{name}_$TS.tar.gz; "
            f"mkdir -p {qdest} && tar -czf \"$F\" -C {shlex.quote(parent)} {shlex.quote(base)} 2>&1; "
            "rc=$?; echo RC=$rc; echo FILE=$F"
        )
        out = ssh.exec(cmd, timeout=600)
        rc, fname, rest = _parse_shell_result(out)
        # tar: 0 = ок, 1 = предупреждения (файл изменился при чтении), 2 = фатально
        ok = rc is not None and rc < 2 and fname is not None
    else:  # postgres
        errf = f"{qdest}/.bk_err_$TS"
        cmd = (
            "TS=$(date +%Y%m%d_%H%M%S); "
            f"F={qdest}/{name}_$TS.sql; "
            f"mkdir -p {qdest}; "
            f"docker exec {shlex.quote(item['container'])} pg_dump "
            f"-U {shlex.quote(item.get('db_user') or 'postgres')} {shlex.quote(item['db'])} "
            f"> \"$F\" 2>{errf}; "
            "rc=$?; "
            "if [ $rc -eq 0 ]; then gzip -f \"$F\" && F=$F.gz; "
            "else head -5 " + errf + "; rm -f \"$F\"; fi; "
            f"rm -f {errf}; "
            "echo RC=$rc; echo FILE=$F"
        )
        out = ssh.exec(cmd, timeout=900)
        rc, fname, rest = _parse_shell_result(out)
        ok = rc == 0 and fname is not None

    result = {"name": name, "ok": bool(ok)}
    if ok:
        size_raw = safe_exec(f"wc -c < {shlex.quote(fname)} 2>/dev/null")
        try:
            result["size"] = int(size_raw.strip())
        except ValueError:
            result["size"] = None
        result["file"] = fname
        if rest:
            result["warning"] = rest[:500]
    else:
        result["error"] = rest[:500] or f"код выхода {rc}"
    return result


@app.post("/api/backup/run")
async def backup_run(req: BackupNameReq):
    bk = _backup_cfg(load_config())
    if req.name == "all":
        items = bk["items"]
    else:
        items = [i for i in bk["items"] if i["name"] == req.name]
        if not items:
            raise HTTPException(404, "Задача не найдена")
    if not items:
        raise HTTPException(400, "Нет задач для бэкапа")

    def _run_all():
        return [_run_backup_item(i, bk["dest_dir"]) for i in items]

    results = await asyncio.to_thread(_run_all)
    return {"results": results}


@app.get("/api/backup/files")
async def backup_files():
    bk = _backup_cfg(load_config())
    dest = bk["dest_dir"]

    def _op(sftp):
        try:
            entries = sftp.listdir_attr(dest)
        except FileNotFoundError:
            return []
        files = []
        for e in entries:
            if stat_mod.S_ISDIR(e.st_mode) or e.filename.startswith("."):
                continue
            files.append({
                "name": e.filename,
                "size": e.st_size,
                "mtime": datetime.fromtimestamp(e.st_mtime).strftime("%d.%m.%Y %H:%M") if e.st_mtime else "",
                "_ts": e.st_mtime or 0,
            })
        files.sort(key=lambda x: -x["_ts"])
        for f in files:
            f.pop("_ts")
        return files

    try:
        files = await asyncio.to_thread(ssh.sftp_call, _op)
    except Exception as e:
        raise _fs_err(e)
    return {"dest": dest, "files": files}


@app.post("/api/backup/files/delete")
async def backup_delete_file(req: BackupFileReq):
    if not _FILENAME_RE.match(req.name) or req.name.startswith("."):
        raise HTTPException(400, "Некорректное имя файла")
    bk = _backup_cfg(load_config())
    path = posixpath.join(bk["dest_dir"], req.name)
    try:
        await asyncio.to_thread(ssh.sftp_call, lambda sftp: sftp.remove(path))
        return {"ok": True}
    except Exception as e:
        raise _fs_err(e)


@app.get("/api/config")
async def api_config():
    cfg = load_config()
    return {k: v for k, v in cfg.items() if k not in ("password", "key_path")}


# ─── WebSocket: system stats ──────────────────────────────────────────────────

@app.websocket("/ws")
async def ws_stats(ws: WebSocket):
    await ws.accept()
    try:
        while True:
            data = await asyncio.to_thread(get_stats)
            await ws.send_text(json.dumps(data))
            await asyncio.sleep(3)
    except (WebSocketDisconnect, Exception):
        pass


# ─── WebSocket: real-time HTTP log ────────────────────────────────────────────

@app.websocket("/ws/http-log")
async def ws_http_log(ws: WebSocket):
    await ws.accept()
    cfg = load_config()
    tailer = LogTailer(cfg.get("nginx_log", "/var/log/nginx/access.log"))
    try:
        while True:
            lines = await asyncio.to_thread(tailer.get_new_lines)
            if lines:
                parsed = [parse_access_line(l) for l in lines]
                await ws.send_text(json.dumps({"type": "lines", "data": parsed}))
            await asyncio.sleep(2)
    except (WebSocketDisconnect, Exception):
        pass


# ─── Run ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("🖥️  VPS Monster Monitor — http://localhost:8000")
    print("   Edit config.json to set your VPS credentials")
    uvicorn.run("server:app", host="0.0.0.0", port=8000, reload=False)
