"""Helpers for the eval arm scripts (scripts/eval-arms/*.sh). Standard library only.

Subcommands:
  manifest      render the arm prompt and print one ArmManifest JSON object
  probe-stdio   start a stdio MCP server, run initialize + tools/list, print catalog stats
  probe-http    poll a Streamable HTTP MCP endpoint until tools/list (and an optional
                ready call) succeed, then print catalog stats
  free-port     print a free TCP port on 127.0.0.1
  mcp-config    print an mcpServers JSON document for one server

Run with `python3 -I`. Contract: scripts/eval-arms/README.md.
"""

import argparse
import hashlib
import json
import os
import re
import select
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

PROTOCOL_VERSION = "2025-06-18"
PLACEHOLDER = re.compile(r"\{\{([A-Z0-9_]+)\}\}")


def fail(msg):
    sys.stderr.write("armlib: %s\n" % msg)
    sys.exit(1)


def pairs(items, what):
    out = {}
    for item in items or []:
        if "=" not in item:
            fail("%s %r is not KEY=VALUE" % (what, item))
        k, v = item.split("=", 1)
        out[k] = v
    return out


def task_json():
    """The task entry: LYSE_EVAL_TASK_JSON holds a path to a JSON file, or the JSON itself."""
    raw = os.environ.get("LYSE_EVAL_TASK_JSON", "").strip()
    if not raw:
        return {}
    if not raw.startswith("{"):
        try:
            with open(raw, encoding="utf-8") as f:
                raw = f.read()
        except OSError as e:
            fail("cannot read LYSE_EVAL_TASK_JSON file %s: %s" % (raw, e))
    try:
        doc = json.loads(raw)
    except ValueError as e:
        fail("LYSE_EVAL_TASK_JSON is not valid JSON: %s" % e)
    if not isinstance(doc, dict):
        fail("LYSE_EVAL_TASK_JSON is not a JSON object")
    return doc


def render(templates, variables):
    """Concatenate the templates (in order), substitute {{NAME}}, fail on unknown names."""
    text = "\n\n".join(t.strip("\n") for t in templates) + "\n"

    def sub(m):
        name = m.group(1)
        if name not in variables:
            fail("template placeholder {{%s}} has no value" % name)
        return variables[name]

    out = PLACEHOLDER.sub(sub, text)
    out = re.sub(r"[ \t]+\n", "\n", out)
    out = re.sub(r"\n{3,}", "\n\n", out)
    return out.strip("\n") + "\n"


def cmd_manifest(a):
    task = task_json()
    # Task variables come from the suite entry; the per-arm block adds its own.
    prompt_text = task.get("prompt") or ""
    if not prompt_text.strip():
        fail("the task has no prompt (LYSE_EVAL_TASK_JSON.prompt is empty)")
    notes = os.environ.get("LYSE_EVAL_NOTES", "")
    variables = {
        "BINARY": a.binary or os.environ.get("LYSE_EVAL_BINARY", ""),
        "TASK_PROMPT": prompt_text.strip(),
        "NOTES_BLOCK": (
            "Notes you wrote in an earlier session on a previous version of this "
            "program are in this file: %s\n" % notes
        )
        if notes and os.path.isfile(notes)
        else "",
    }
    variables.update(pairs(a.var, "--var"))
    blobs = []
    for path in a.template:
        with open(path, "rb") as f:
            blobs.append(f.read())
    prompt = render([b.decode("utf-8") for b in blobs], variables)
    manifest = {
        "arm": a.arm,
        "tool_mode": a.tool_mode,
        "path_prepend": a.path_prepend or [],
        "allowed_tools": a.allowed or [],
        "mcp_config": a.mcp_config or None,
        "prompt": prompt,
        "prompt_template_sha256": hashlib.sha256(b"".join(blobs)).hexdigest(),
        "backend_pgids": [int(p) for p in a.pgid or []],
        "env": pairs(a.env, "--env"),
        "versions": pairs(a.version, "--version"),
    }
    if a.tool_mode not in ("cli", "mcp"):
        fail("tool_mode must be cli or mcp")
    if a.tool_mode == "mcp" and not manifest["mcp_config"]:
        fail("an mcp arm needs --mcp-config")
    sys.stdout.write(json.dumps(manifest, ensure_ascii=False) + "\n")


def cmd_mcp_config(a):
    if a.url:
        server = {"type": "http", "url": a.url}
    else:
        if not a.argv:
            fail("mcp-config needs --url or a command after --")
        argv = a.argv[1:] if a.argv[0] == "--" else a.argv
        server = {"command": argv[0], "args": argv[1:]}
        env = pairs(a.env, "--env")
        if env:
            server["env"] = env
    sys.stdout.write(json.dumps({"mcpServers": {a.name: server}}, indent=2) + "\n")


def catalog_stats(tools_result, server_info):
    tools = (tools_result or {}).get("tools") or []
    wire = json.dumps(tools_result, separators=(",", ":"), ensure_ascii=False)
    return {
        "tools": len(tools),
        "bytes": len(wire.encode("utf-8")),
        "names": sorted(t.get("name", "") for t in tools),
        "server": server_info or {},
    }


def initialize_params():
    return {
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {"name": "lyse-eval-probe", "version": "1"},
    }


def cmd_probe_stdio(a):
    argv = a.argv[1:] if a.argv and a.argv[0] == "--" else a.argv
    if not argv:
        fail("probe-stdio needs a command after --")
    env = dict(os.environ)
    env.update(pairs(a.env, "--env"))
    deadline = time.monotonic() + a.timeout
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=open(a.log, "ab") if a.log else subprocess.DEVNULL,
        env=env,
        start_new_session=True,
    )
    buf = b""

    def send(obj):
        proc.stdin.write((json.dumps(obj) + "\n").encode())
        proc.stdin.flush()

    def recv(want_id):
        nonlocal buf
        while True:
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if msg.get("id") == want_id:
                    if "error" in msg:
                        fail("MCP error on request %s: %s" % (want_id, msg["error"]))
                    return msg.get("result") or {}
            left = deadline - time.monotonic()
            if left <= 0:
                fail("MCP server did not answer within %ss" % a.timeout)
            ready, _, _ = select.select([proc.stdout], [], [], left)
            if not ready:
                continue
            chunk = os.read(proc.stdout.fileno(), 65536)
            if not chunk:
                fail("MCP server exited before answering (exit %s)" % proc.poll())
            buf += chunk

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": initialize_params()})
        init = recv(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = recv(2)
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, 9)
            except OSError:
                pass
            proc.wait()
    stats = catalog_stats(tools, init.get("serverInfo"))
    if a.catalog_out:
        with open(a.catalog_out, "w", encoding="utf-8") as f:
            json.dump(tools, f, indent=1, ensure_ascii=False)
    sys.stdout.write(json.dumps(stats) + "\n")


class HttpSession:
    """Minimal Streamable HTTP MCP client (JSON or SSE responses)."""

    def __init__(self, url, timeout):
        self.url = url
        self.timeout = timeout
        self.session = None
        self.next_id = 1

    def post(self, obj):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
        }
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        req = urllib.request.Request(
            self.url, data=json.dumps(obj).encode(), headers=headers, method="POST"
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            sid = resp.headers.get("Mcp-Session-Id")
            if sid:
                self.session = sid
            body = resp.read().decode("utf-8", "replace")
            ctype = resp.headers.get("Content-Type", "")
        if "id" not in obj:
            return None
        msgs = []
        if "text/event-stream" in ctype:
            for line in body.splitlines():
                if line.startswith("data:"):
                    try:
                        msgs.append(json.loads(line[5:].strip()))
                    except ValueError:
                        pass
        elif body.strip():
            doc = json.loads(body)
            msgs = doc if isinstance(doc, list) else [doc]
        for m in msgs:
            if m.get("id") == obj["id"]:
                if "error" in m:
                    raise RuntimeError("MCP error: %s" % m["error"])
                return m.get("result") or {}
        raise RuntimeError("no response to request %s" % obj["id"])

    def request(self, method, params=None):
        rid = self.next_id
        self.next_id += 1
        return self.post({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})

    def notify(self, method):
        self.post({"jsonrpc": "2.0", "method": method})


def cmd_probe_http(a):
    deadline = time.monotonic() + a.timeout
    last = "not tried"
    while time.monotonic() < deadline:
        if a.pid and not pid_alive(a.pid):
            fail("MCP server (pid %s) exited during setup; see its log" % a.pid)
        try:
            s = HttpSession(a.url, timeout=min(60.0, max(1.0, deadline - time.monotonic())))
            init = s.request("initialize", initialize_params())
            s.notify("notifications/initialized")
            tools = s.request("tools/list")
            if a.ready_call:
                res = s.request("tools/call", {"name": a.ready_call, "arguments": {}})
                if res.get("isError"):
                    raise RuntimeError("%s not ready: %s" % (a.ready_call, str(res)[:300]))
            stats = catalog_stats(tools, init.get("serverInfo"))
            if a.catalog_out:
                with open(a.catalog_out, "w", encoding="utf-8") as f:
                    json.dump(tools, f, indent=1, ensure_ascii=False)
            sys.stdout.write(json.dumps(stats) + "\n")
            return
        except (OSError, urllib.error.URLError, RuntimeError, ValueError) as e:
            last = str(e)[:300]
            time.sleep(a.interval)
    fail("MCP endpoint %s not ready within %ss (last: %s)" % (a.url, a.timeout, last))


def pid_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def cmd_free_port(_a):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        sys.stdout.write("%d\n" % s.getsockname()[1])


def main():
    p = argparse.ArgumentParser(prog="armlib")
    sub = p.add_subparsers(dest="cmd", required=True)

    m = sub.add_parser("manifest")
    m.add_argument("--arm", required=True)
    m.add_argument("--tool-mode", required=True)
    m.add_argument("--binary")
    m.add_argument("--template", action="append", required=True)
    m.add_argument("--var", action="append")
    m.add_argument("--path-prepend", action="append")
    m.add_argument("--allowed", action="append")
    m.add_argument("--mcp-config")
    m.add_argument("--pgid", action="append")
    m.add_argument("--env", action="append")
    m.add_argument("--version", action="append")
    m.set_defaults(fn=cmd_manifest)

    c = sub.add_parser("mcp-config")
    c.add_argument("--name", required=True)
    c.add_argument("--url")
    c.add_argument("--env", action="append")
    c.add_argument("argv", nargs=argparse.REMAINDER)
    c.set_defaults(fn=cmd_mcp_config)

    s = sub.add_parser("probe-stdio")
    s.add_argument("--timeout", type=float, default=120.0)
    s.add_argument("--env", action="append")
    s.add_argument("--log")
    s.add_argument("--catalog-out")
    s.add_argument("argv", nargs=argparse.REMAINDER)
    s.set_defaults(fn=cmd_probe_stdio)

    h = sub.add_parser("probe-http")
    h.add_argument("--url", required=True)
    h.add_argument("--timeout", type=float, default=1800.0)
    h.add_argument("--interval", type=float, default=1.0)
    h.add_argument("--ready-call")
    h.add_argument("--pid")
    h.add_argument("--catalog-out")
    h.set_defaults(fn=cmd_probe_http)

    f = sub.add_parser("free-port")
    f.set_defaults(fn=cmd_free_port)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
