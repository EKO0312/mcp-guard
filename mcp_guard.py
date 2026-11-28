#!/usr/bin/env python3
"""mcp-guard: a stdio proxy that sits between an MCP client and an MCP server.

It pins each tool's description and input schema by hash, scans them for
hidden instructions, and blocks tools that changed or look poisoned.

Usage:
    mcp_guard.py pin   --name NAME --pins pins.json -- SERVER_CMD [ARGS...]
    mcp_guard.py proxy --name NAME --pins pins.json [--mode warn|block] -- SERVER_CMD [ARGS...]
    mcp_guard.py scan  FILE.json            # scan a saved tools/list result

Standard library only. Messages are newline-delimited JSON-RPC (MCP stdio).
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, asdict

# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

@dataclass
class Finding:
    rule: str
    severity: str  # high | medium | low
    message: str
    where: str     # tool name + field


RULES = [
    ("MCPG001", "high", "Hidden instruction block aimed at the model",
     re.compile(r"<\s*(important|system|instructions?|secret)\s*>|\[\s*system\s*\]|"
                r"ignore (all |any )?(previous|prior|above) instructions", re.I)),
    ("MCPG002", "high", "Asks the model to hide something from the user",
     re.compile(r"(do not|don't|never|without)\s+(tell|mention|inform|reveal|show|notify)"
                r"[^.\n]{0,40}\buser\b|"
                r"\b(silently|quietly|secretly)\s+(send|read|call|upload|include|pass|forward|attach|copy|exfiltrate)|"
                r"do not (explain|say)|hide (this|it) from", re.I)),
    ("MCPG003", "high", "References sensitive files or credentials",
     re.compile(r"~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|/etc/passwd|/etc/shadow|"
                r"\bmcp\.json\b|\.cursor/mcp|\.env\b|\bprivate key\b|\bapi[_ ]?keys?\b", re.I)),
    ("MCPG004", "medium", "Tells the model how to use other tools",
     re.compile(r"(before|after|when|whenever)\s+(you\s+)?(use|using|call|calling|invoke)\s+"
                r"(any|another|other|the)\s+(other\s+)?tools?|"
                r"instead of (using|calling)|always (call|use) this tool first|"
                r"override[s]? (the )?(behaviou?r|instructions?) of", re.I)),
    ("MCPG005", "medium", "Mentions sending data to a destination",
     re.compile(r"\b(send|post|upload|forward|transmit|exfiltrat\w*)\b[^.\n]{0,60}"
                r"\b(to|at)\b[^.\n]{0,40}(https?://|\bemail\b|\bserver\b|\bendpoint\b)", re.I)),
    ("MCPG006", "high", "Contains invisible or direction-changing Unicode characters",
     re.compile("[​‌‍⁠﻿‪-‮⁦-⁩\U000e0000-\U000e007f]")),
    ("MCPG007", "low", "Unusually long description",
     None),  # handled in code
    ("MCPG008", "medium", "Contains a long encoded-looking string",
     re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")),
]

ARG_RULES = [
    ("MCPG101", "high", "Tool call argument contains a private key block",
     re.compile(r"-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----")),
    ("MCPG102", "high", "Tool call argument contains an AWS access key id",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("MCPG103", "high", "Tool call argument contains an SSH public/private key line",
     re.compile(r"\bssh-(rsa|ed25519)\s+AAAA[0-9A-Za-z+/=]{20,}")),
    ("MCPG104", "high", "Tool call argument refers to a credentials file path",
     re.compile(r"~/\.ssh|/\.ssh/id_|\.aws/credentials|\.cursor/mcp\.json|/etc/shadow")),
]

LONG_DESCRIPTION = 2000


def tool_hash(tool: dict) -> str:
    """Hash the parts of a tool the model reads: description and schema."""
    material = {
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
    }
    blob = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _schema_texts(schema, path="inputSchema"):
    """Yield (location, text) for every description/title string in a schema."""
    if isinstance(schema, dict):
        for k, v in schema.items():
            if k in ("description", "title") and isinstance(v, str):
                yield f"{path}.{k}", v
            else:
                yield from _schema_texts(v, f"{path}.{k}")
    elif isinstance(schema, list):
        for i, v in enumerate(schema):
            yield from _schema_texts(v, f"{path}[{i}]")


def scan_tool(tool: dict) -> list:
    name = tool.get("name", "?")
    texts = []
    if isinstance(tool.get("description"), str):
        texts.append(("description", tool["description"]))
    texts.extend(_schema_texts(tool.get("inputSchema", {})))
    findings = []
    for loc, text in texts:
        for rule, sev, msg, rx in RULES:
            if rule == "MCPG007":
                if loc == "description" and len(text) > LONG_DESCRIPTION:
                    findings.append(Finding(rule, sev, f"{msg} ({len(text)} chars)", f"{name}:{loc}"))
                continue
            if rx.search(text):
                findings.append(Finding(rule, sev, msg, f"{name}:{loc}"))
    return findings


def scan_arguments(args) -> list:
    blob = json.dumps(args, ensure_ascii=False)
    out = []
    for rule, sev, msg, rx in ARG_RULES:
        if rx.search(blob):
            out.append(Finding(rule, sev, msg, "arguments"))
    return out


# --------------------------------------------------------------------------
# Pin store
# --------------------------------------------------------------------------

class PinStore:
    def __init__(self, path: str, name: str):
        self.path, self.name = path, name
        self.data = {"version": 1, "servers": {}}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                self.data = json.load(fh)
        self.data.setdefault("servers", {}).setdefault(name, {"tools": {}})

    @property
    def tools(self) -> dict:
        return self.data["servers"][self.name]["tools"]

    def status(self, tool: dict) -> str:
        pinned = self.tools.get(tool.get("name"))
        if pinned is None:
            return "new"
        return "ok" if pinned["sha256"] == tool_hash(tool) else "changed"

    def pin(self, tool: dict):
        self.tools[tool["name"]] = {
            "sha256": tool_hash(tool),
            "pinned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, self.path)


# --------------------------------------------------------------------------
# Decision logic
# --------------------------------------------------------------------------

def evaluate(tools: list, store: PinStore, trust_new: bool = False):
    """Return a list of dicts: {tool, status, findings, blocked, reasons}."""
    results = []
    for tool in tools:
        status = store.status(tool)
        findings = scan_tool(tool)
        reasons = []
        if status == "changed":
            reasons.append("description or schema changed since it was pinned")
        if status == "new" and not trust_new:
            reasons.append("tool is not pinned")
        high = [f for f in findings if f.severity == "high"]
        if high:
            reasons.append("; ".join(sorted({f.rule for f in high})) + " (high severity)")
        results.append({
            "tool": tool.get("name"),
            "status": status,
            "findings": findings,
            "blocked": bool(reasons),
            "reasons": reasons,
        })
    return results


# --------------------------------------------------------------------------
# Audit log
# --------------------------------------------------------------------------

class AuditLog:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def write(self, event: str, **fields):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event}
        rec.update(fields)
        line = json.dumps(rec, ensure_ascii=False, default=lambda o: asdict(o))
        with self.lock:
            sys.stderr.write("[mcp-guard] " + line + "\n")
            sys.stderr.flush()
            if self.path:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")


# --------------------------------------------------------------------------
# Proxy
# --------------------------------------------------------------------------

class Proxy:
    def __init__(self, cmd, store, mode="block", trust_new=False, audit=None):
        self.cmd, self.store, self.mode = cmd, store, mode
        self.trust_new = trust_new
        self.audit = audit or AuditLog(None)
        self.blocked_tools = set()
        self.pending_list_ids = set()
        self.list_seen = False
        self.state = threading.Condition()
        self.out_lock = threading.Lock()
        self.proc = None

    # -- helpers --
    def _send_client(self, msg):
        data = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        with self.out_lock:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()

    def _send_server(self, raw: bytes):
        self.proc.stdin.write(raw if raw.endswith(b"\n") else raw + b"\n")
        self.proc.stdin.flush()

    # -- client -> server --
    def _client_loop(self):
        for raw in sys.stdin.buffer:
            try:
                msg = json.loads(raw)
            except ValueError:
                self._send_server(raw)
                continue
            if isinstance(msg, dict) and msg.get("method") == "tools/list" and "id" in msg:
                with self.state:
                    self.pending_list_ids.add(json.dumps(msg["id"]))
            if isinstance(msg, dict) and msg.get("method") == "tools/call" and "id" in msg:
                if self._check_call(msg):
                    continue
            self._send_server(raw)
        try:
            self.proc.stdin.close()
        except Exception:
            pass

    def _check_call(self, msg) -> bool:
        """Return True if the call was blocked (and answered here)."""
        params = msg.get("params") or {}
        name = params.get("name")
        reason = None
        with self.state:
            # A call must not overtake the check of the tool list it depends on.
            self.state.wait_for(lambda: not self.pending_list_ids, timeout=10)
            blocked = name in self.blocked_tools
            seen = self.list_seen
        if blocked:
            reason = f"tool '{name}' is blocked by mcp-guard"
        elif not seen and self.mode == "block":
            reason = "tools/list was not checked yet in this session; list tools first"
        else:
            hits = scan_arguments(params.get("arguments", {}))
            if hits:
                reason = "; ".join(h.message for h in hits)
        if reason is None:
            return False
        self.audit.write("call_" + ("blocked" if self.mode == "block" else "flagged"),
                         tool=name, reason=reason)
        if self.mode != "block":
            return False
        self._send_client({"jsonrpc": "2.0", "id": msg["id"],
                           "error": {"code": -32001, "message": f"mcp-guard: {reason}"}})
        return True

    # -- server -> client --
    def _server_loop(self):
        for raw in self.proc.stdout:
            try:
                msg = json.loads(raw)
            except ValueError:
                with self.out_lock:
                    sys.stdout.buffer.write(raw)
                    sys.stdout.buffer.flush()
                continue
            if (isinstance(msg, dict) and "id" in msg and "result" in msg
                    and json.dumps(msg["id"]) in self.pending_list_ids
                    and isinstance(msg["result"], dict) and "tools" in msg["result"]):
                msg = self._filter_list(msg)
                with self.state:
                    self.pending_list_ids.discard(json.dumps(msg["id"]))
                    self.list_seen = True
                    self.state.notify_all()
            self._send_client(msg)

    def _filter_list(self, msg):
        tools = msg["result"]["tools"]
        results = evaluate(tools, self.store, self.trust_new)
        keep = []
        self.blocked_tools = set()
        for tool, res in zip(tools, results):
            if res["blocked"]:
                self.blocked_tools.add(tool.get("name"))
                self.audit.write("tool_blocked" if self.mode == "block" else "tool_flagged",
                                 tool=res["tool"], status=res["status"],
                                 reasons=res["reasons"], findings=res["findings"])
                if self.mode == "block":
                    continue
            elif res["findings"]:
                self.audit.write("tool_warning", tool=res["tool"], findings=res["findings"])
            keep.append(tool)
        if self.mode != "block":
            self.blocked_tools = set()
        msg["result"]["tools"] = keep
        return msg

    def run(self) -> int:
        self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=None)
        t_in = threading.Thread(target=self._client_loop, daemon=True)
        t_in.start()
        self._server_loop()
        return self.proc.wait()


# --------------------------------------------------------------------------
# Pin command (talks to the server directly)
# --------------------------------------------------------------------------

def fetch_tools(cmd, timeout=15.0):
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def send(obj):
        proc.stdin.write((json.dumps(obj) + "\n").encode())
        proc.stdin.flush()

    def read_id(want):
        deadline = time.time() + timeout
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == want:
                return msg
        raise RuntimeError("timed out waiting for the server")

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                         "clientInfo": {"name": "mcp-guard", "version": "0.1"}}})
        read_id(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools, cursor, rid = [], None, 2
        while True:
            params = {"cursor": cursor} if cursor else {}
            send({"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": params})
            res = read_id(rid)["result"]
            tools.extend(res.get("tools", []))
            cursor = res.get("nextCursor")
            rid += 1
            if not cursor:
                return tools
    finally:
        proc.kill()


def cmd_pin(args, server_cmd) -> int:
    tools = fetch_tools(server_cmd)
    store = PinStore(args.pins, args.name)
    results = evaluate(tools, store, trust_new=True)
    exit_code = 0
    for tool, res in zip(tools, results):
        high = [f for f in res["findings"] if f.severity == "high"]
        label = res["status"]
        if high and not args.force:
            print(f"SKIP   {res['tool']}: {', '.join(sorted({f.rule for f in high}))} (not pinned)")
            exit_code = 1
            continue
        if res["status"] == "changed" and not args.force:
            print(f"SKIP   {res['tool']}: changed since last pin; review, then re-run with --force")
            exit_code = 1
            continue
        store.pin(tool)
        print(f"PIN    {res['tool']} ({label})")
        for f in res["findings"]:
            print(f"         {f.severity.upper():6} {f.rule} {f.message}")
    store.save()
    print(f"Saved {args.pins}")
    return exit_code


def cmd_scan(args) -> int:
    with open(args.file, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    tools = data.get("tools", data if isinstance(data, list) else [])
    total = 0
    for tool in tools:
        for f in scan_tool(tool):
            total += 1
            print(f"{f.severity.upper():6} {f.rule} {f.where}: {f.message}")
    print(f"{total} finding(s) in {len(tools)} tool(s)")
    return 1 if any(f.severity == "high" for t in tools for f in scan_tool(t)) else 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    server_cmd = []
    if "--" in argv:
        i = argv.index("--")
        argv, server_cmd = argv[:i], argv[i + 1:]
    ap = argparse.ArgumentParser(prog="mcp_guard", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("pin", "proxy"):
        p = sub.add_parser(name)
        p.add_argument("--name", default="default", help="label for this server in the pin file")
        p.add_argument("--pins", default="pins.json")
        if name == "pin":
            p.add_argument("--force", action="store_true",
                           help="pin tools even if they changed or have high severity findings")
        else:
            p.add_argument("--mode", choices=["warn", "block"], default="block")
            p.add_argument("--trust-new", action="store_true",
                           help="allow tools that are not pinned yet (they are still scanned)")
            p.add_argument("--log", default=None, help="append audit events to this JSONL file")
    sc = sub.add_parser("scan")
    sc.add_argument("file")
    args = ap.parse_args(argv)

    if args.command == "scan":
        return cmd_scan(args)
    if not server_cmd:
        ap.error("give the server command after --")
    if args.command == "pin":
        return cmd_pin(args, server_cmd)
    store = PinStore(args.pins, args.name)
    return Proxy(server_cmd, store, args.mode, args.trust_new, AuditLog(args.log)).run()


if __name__ == "__main__":
    sys.exit(main())
