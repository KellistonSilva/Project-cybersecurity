
"""
blue_team.py
Implementação mínima viável de um collector + rule engine + alerting em Python.
Funcionalidades:
 - Syslog server (UDP/TCP)
 - File tail (para logs de aplicação ou /var/log)
 - (Opcional) Leitura de Windows Event Log, se pywin32 estiver instalado
 - Motor de regras em YAML (match regex, count thresholds, time windows)
 - Alerting por SMTP ou webhook (HTTP POST)
Run:
    python blue_team.py --config rules.yml
"""

import argparse
import asyncio
import datetime
import email.utils
import json
import os
import re
import smtplib
import ssl
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from http.client import HTTPConnection
from typing import Any, Dict, List, Optional

# Optional Windows Event Log support
try:
    import win32evtlog  # type: ignore
    WIN32_AVAILABLE = True
except Exception:
    WIN32_AVAILABLE = False

import fractions
import socket

# -------------------------
# Utilities & dataclasses
# -------------------------


@dataclass
class Event:
    timestamp: datetime.datetime
    host: str
    source: str
    message: str
    raw: str
    extras: Dict[str, Any] = None

# -------------------------
# Alerting (SMTP + webhook)
# -------------------------


class AlertSender:
    def __init__(self, config: Dict[str, Any]):
        self.smtp_conf = config.get("smtp")
        self.webhook_conf = config.get("webhook")

    def send_email(self, subject: str, body: str, to_addrs: List[str]):
        if not self.smtp_conf:
            print("[AlertSender] SMTP not configured, skipping email.")
            return
        msg = f"From: {self.smtp_conf.get('from')}\r\nTo: {', '.join(to_addrs)}\r\nSubject: {subject}\r\nDate: {email.utils.formatdate()}\r\n\r\n{body}"
        context = ssl.create_default_context()
        try:
            with smtplib.SMTP(self.smtp_conf["host"], self.smtp_conf.get("port", 25), timeout=10) as smtp:
                if self.smtp_conf.get("starttls", False):
                    smtp.starttls(context=context)
                if self.smtp_conf.get("username"):
                    smtp.login(self.smtp_conf["username"],
                               self.smtp_conf["password"])
                smtp.sendmail(self.smtp_conf.get("from"), to_addrs, msg)
            print(f"[AlertSender] Email sent to {to_addrs}")
        except Exception as e:
            print(f"[AlertSender] Failed to send email: {e}")

    def send_webhook(self, payload: Dict[str, Any]):
        if not self.webhook_conf:
            print("[AlertSender] Webhook not configured, skipping webhook.")
            return
        try:
            import requests  # type: ignore # requests may be available; otherwise fallback
            resp = requests.post(
                self.webhook_conf["url"], json=payload, timeout=5)
            print(f"[AlertSender] Webhook status: {resp.status_code}")
        except Exception:
            # fallback to minimal HTTP POST without requests
            try:
                url = self.webhook_conf["url"]
                # very basic parsing
                if url.startswith("http://") or url.startswith("https://"):
                    proto, rest = url.split("://", 1)
                    host_path = rest.split("/", 1)
                    host = host_path[0]
                    path = "/" + host_path[1] if len(host_path) > 1 else "/"
                    conn = HTTPConnection(host, timeout=5)
                    headers = {"Content-Type": "application/json"}
                    conn.request("POST", path, body=json.dumps(
                        payload), headers=headers)
                    res = conn.getresponse()
                    print(
                        f"[AlertSender] Webhook fallback status: {res.status}")
                    conn.close()
            except Exception as e:
                print(f"[AlertSender] Webhook failed: {e}")

    def alert(self, title: str, message: str, event: Optional[Event] = None):
        payload = {"title": title, "message": message, "event": event.__dict__ if event else None,
                   "time": datetime.datetime.utcnow().isoformat()}
        # Send via configured channels
        if self.smtp_conf and "recipients" in self.smtp_conf:
            self.send_email(title, message + ("\n\nEvent:\n" + json.dumps(
                payload["event"], default=str) if event else ""), self.smtp_conf["recipients"])
        if self.webhook_conf:
            self.send_webhook(payload)

# -------------------------
# Rule engine
# -------------------------


class RuleEngine:
    def __init__(self, rules: List[Dict[str, Any]], alert_sender: AlertSender):
        self.rules = rules
        self.alert_sender = alert_sender
        # state for counting rules: rule_id -> deque of timestamps
        self.counters: Dict[str, deque] = defaultdict(deque)

    def process(self, event: Event):
        for rule in self.rules:
            rule_id = rule.get("id", rule.get("name", "unnamed"))
            # 1) simple regex match
            pattern = rule.get("match")
            if pattern:
                if not re.search(pattern, event.message, flags=re.IGNORECASE):
                    continue  # not matched
            # 2) optional source/host filter
            hosts = rule.get("hosts")
            if hosts and event.host not in hosts:
                continue
            sources = rule.get("sources")
            if sources and event.source not in sources:
                continue
            # 3) threshold counting in time window
            threshold = rule.get("threshold")  # e.g., 5
            window = rule.get("window")  # seconds, e.g., 60
            if threshold and window:
                dq = self.counters[rule_id]
                now_ts = time.time()
                dq.append(now_ts)
                # trim
                while dq and dq[0] < now_ts - window:
                    dq.popleft()
                if len(dq) >= threshold:
                    title = f"[ALERT] {rule.get('name', rule_id)}"
                    message = rule.get(
                        "message") or f"{len(dq)} occurrences of pattern '{pattern}' in last {window}s"
                    print(
                        f"[RuleEngine] Alert triggered: {title} - {message} - host={event.host}")
                    self.alert_sender.alert(title, message, event)
                    dq.clear()  # reset after alert (or keep depending policy)
            else:
                # Immediate alert rule
                title = f"[ALERT] {rule.get('name', rule_id)}"
                message = rule.get("message") or f"Pattern '{pattern}' matched"
                print(
                    f"[RuleEngine] Immediate alert: {title} - host={event.host}")
                self.alert_sender.alert(title, message, event)

# -------------------------
# Collectors
# -------------------------


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, handler):
        super().__init__()
        self.handler = handler

    def datagram_received(self, data, addr):
        text = data.decode(errors="replace").strip()
        host, port = addr
        ev = Event(timestamp=datetime.datetime.utcnow(), host=host,
                   source="syslog_udp", message=text, raw=text)
        asyncio.create_task(self.handler(ev))


async def start_syslog_udp(host: str, port: int, handler):
    print(f"[Collector] Starting UDP syslog on {host}:{port}")
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(lambda: SyslogUDPProtocol(handler), local_addr=(host, port))
    return transport, proto


async def start_syslog_tcp(host: str, port: int, handler):
    print(f"[Collector] Starting TCP syslog on {host}:{port}")

    async def handle(reader, writer):
        addr = writer.get_extra_info('peername')
        host_peer = addr[0] if addr else "unknown"
        data = await reader.read(65536)
        text = data.decode(errors="replace").strip()
        ev = Event(timestamp=datetime.datetime.utcnow(),
                   host=host_peer, source="syslog_tcp", message=text, raw=text)
        await handler(ev)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    server = await asyncio.start_server(handle, host=host, port=port)
    return server


def tail_file(path: str, handler, poll_interval=0.5):
    """Blocking tail -F using a thread. Calls handler(event) synchronously (can be async-aware)."""
    print(f"[Collector] Tailing file {path}")

    def _tail():
        with open(path, "r", errors="replace") as f:
            # seek end
            f.seek(0, os.SEEK_END)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(poll_interval)
                    continue
                ev = Event(timestamp=datetime.datetime.utcnow(), host=socket.gethostname(
                ), source=f"file:{path}", message=line.strip(), raw=line)
                res = handler(ev)
                if asyncio.iscoroutine(res):
                    # schedule coroutine in running loop
                    try:
                        asyncio.get_event_loop().call_soon_threadsafe(asyncio.create_task, res)
                    except Exception:
                        pass
    t = threading.Thread(target=_tail, daemon=True)
    t.start()
    return t


def windows_event_collector(handler, interval=5):
    """Poll Windows Event Log. Requires pywin32 (win32evtlog)."""
    if not WIN32_AVAILABLE:
        print(
            "[Collector] win32evtlog not available; skipping Windows Event Log collector.")
        return None
    print("[Collector] Starting Windows Event Log poller")
    stop_flag = threading.Event()

    def _poll():
        server = "localhost"
        log_types = ["System", "Application", "Security"]
        while not stop_flag.is_set():
            for logtype in log_types:
                try:
                    hand = win32evtlog.OpenEventLog(server, logtype)
                    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
                    events = True
                    while events:
                        events = win32evtlog.ReadEventLog(hand, flags, 0)
                        if events:
                            for ev in events:
                                msg = ev.StringInserts or []
                                full = " ".join(
                                    msg) if msg else ev.SourceName or ""
                                event = Event(timestamp=datetime.datetime.utcfromtimestamp(
                                    ev.TimeGenerated), host=socket.gethostname(), source=f"Windows/{logtype}", message=full, raw=str(ev))
                                res = handler(event)
                                if asyncio.iscoroutine(res):
                                    asyncio.get_event_loop().call_soon_threadsafe(asyncio.create_task, res)
                except Exception as e:
                    # ignore and continue
                    # print(f"[WindowsCollector] {e}")
                    pass
            time.sleep(interval)
    t = threading.Thread(target=_poll, daemon=True)
    t.start()
    return t

# -------------------------
# Main runner & async handler
# -------------------------


class BlueTeamDaemon:
    def __init__(self, cfg):
        self.cfg = cfg
        self.alert_sender = AlertSender(cfg.get("alerting", {}))
        self.rule_engine = RuleEngine(cfg.get("rules", []), self.alert_sender)

    async def handle_event(self, event: Event):
        # Basic normalization: try to parse RFC3164 header host/time if present (not fully implemented)
        # For now, simply pass to rule engine
        print(f"[Event] {event.source} {event.host} | {event.message[:120]}")
        self.rule_engine.process(event)

    async def run(self):
        collectors = []
        # start syslog servers if configured
        syslog_cfg = self.cfg.get("syslog", {})
        if syslog_cfg.get("udp", {}).get("enabled", True):
            host = syslog_cfg.get("udp", {}).get("host", "0.0.0.0")
            port = syslog_cfg.get("udp", {}).get("port", 514)
            transport, proto = await start_syslog_udp(host, port, self.handle_event)
            collectors.append(("udp", transport))
        if syslog_cfg.get("tcp", {}).get("enabled", False):
            host = syslog_cfg.get("tcp", {}).get("host", "0.0.0.0")
            port = syslog_cfg.get("tcp", {}).get("port", 514)
            server = await start_syslog_tcp(host, port, self.handle_event)
            collectors.append(("tcp", server))

        # file tails
        for path in self.cfg.get("file_tails", []):
            tail_file(path, self.handle_event)

        # windows event
        if self.cfg.get("windows_event", {}).get("enabled", False):
            windows_event_collector(self.handle_event)

        # Keep running
        try:
            while True:
                await asyncio.sleep(3600)
        except asyncio.CancelledError:
            pass


# -------------------------
# Example config & CLI
# -------------------------
EXAMPLE_RULES = """
# rules.yml - exemplo
rules:
  - id: suspicious_powershell
    name: Execucao suspeita PowerShell
    match: "powershell(?:\\.exe)? .*EncodedCommand|Invoke-Expression|IEX|DownloadFile"
    message: Execução suspeita de PowerShell detectada
    # immediate alert (no threshold)

  - id: brute_ssh
    name: Possivel brute-force SSH
    match: "Failed password|authentication failure|Invalid user"
    message: Muitas tentativas de login falhas - possível brute-force
    threshold: 5
    window: 60  # segundos

syslog:
  udp:
    enabled: true
    host: 0.0.0.0
    port: 5514  # porta não privilegiada por padrão para testes
  tcp:
    enabled: false

file_tails:
  - /var/log/auth.log   # exemplo (Linux)
  - /var/log/nginx/access.log

windows_event:
  enabled: false

alerting:
  smtp:
    host: "smtp.example.com"
    port: 587
    starttls: true
    username: "user@example.com"
    password: "secret"
    from: "blue-team@example.com"
    recipients: ["secops@example.com"]
  webhook:
    url: "http://localhost:9000/webhook"
"""


def load_config(path: Optional[str]) -> Dict[str, Any]:
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return fractions.safe_load(f)
    else:
        # return example
        return fractions.safe_load(EXAMPLE_RULES)


def main():
    parser = argparse.ArgumentParser(description="Blue Team minimal daemon")
    parser.add_argument(
        "--config", "-c", help="YAML rules/config file", default=None)
    args = parser.parse_args()

    cfg = load_config(args.config)
    daemon = BlueTeamDaemon(cfg)
    try:
        asyncio.run(daemon.run())
    except KeyboardInterrupt:
        print("Exiting...")
