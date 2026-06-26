"""VPS Monitor — FastAPI backend."""

import asyncio
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from ssh_client import ssh, load_config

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

    return {
        "timestamp": datetime.utcnow().isoformat(),
        "cpu": round(cpu, 1),
        "ram": ram,
        "disks": disks,
        "nginx": {"recent_requests": req_count, "top_ips": top_ips},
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
