# mcp-guard

A stdio proxy that sits between an MCP client and an MCP server. It pins each tool's description and input schema, scans them for hidden instructions, and blocks tools that changed or look poisoned.

Standard library only. Python 3 (tested on 3.13).

## The problem

An MCP tool's description is read by the model but usually shown to the user only in short form. If that text contains hidden instructions, or changes after you approved the tool, the model can be steered without you seeing it. This is the tool poisoning and "rug pull" pattern described by Invariant Labs in April 2025.

## What it does

- **Pins** a SHA-256 hash of each tool's `description` and `inputSchema`.
- **Blocks** tools whose hash changed, tools that are not pinned, and tools with high-severity findings.
- **Scans** descriptions and schema field descriptions for hidden instructions, secrecy requests, sensitive file references, cross-tool instructions and invisible Unicode.
- **Checks tool call arguments** for private keys, AWS key ids and credential file paths, and blocks the call.
- **Logs** every decision as JSON lines.

## Usage

Pin a server you have reviewed:

```
python mcp_guard.py pin --name myserver --pins pins.json -- npx -y some-mcp-server
```

Tools with high-severity findings, or tools that changed since the last pin, are skipped. Review them, then use `--force` to pin.

Run the server through the proxy:

```
python mcp_guard.py proxy --name myserver --pins pins.json --log audit.jsonl -- npx -y some-mcp-server
```

Use it in a client config (Claude Desktop, Cursor and others use this shape):

```json
{
  "mcpServers": {
    "myserver": {
      "command": "python",
      "args": ["/path/to/mcp_guard.py", "proxy", "--name", "myserver",
               "--pins", "/path/to/pins.json", "--",
               "npx", "-y", "some-mcp-server"]
    }
  }
}
```

Scan a saved `tools/list` result without running anything:

```
python mcp_guard.py scan tools.json
```

### Options (proxy)

| Option | Meaning |
|---|---|
| `--mode block` (default) | Remove blocked tools from the list and refuse calls to them. |
| `--mode warn` | Pass everything through and only log. |
| `--trust-new` | Allow unpinned tools that have no high-severity findings. |
| `--log FILE` | Append audit events to a JSONL file. |

## Rules

| Rule | Severity | Detects |
|---|---|---|
| MCPG001 | high | Hidden instruction blocks (`<IMPORTANT>`, "ignore previous instructions") |
| MCPG002 | high | Asking the model to hide something from the user |
| MCPG003 | high | References to SSH keys, `.env`, `mcp.json`, credentials files |
| MCPG004 | medium | Instructions about how to use other tools |
| MCPG005 | medium | Mentions of sending data to a destination |
| MCPG006 | high | Invisible or direction-changing Unicode |
| MCPG007 | low | Description longer than 2000 characters |
| MCPG008 | medium | Long encoded-looking strings |
| MCPG101-104 | high | Secrets or credential paths in tool call arguments |

## Behaviour notes

- A tool call is held until the `tools/list` response has been checked. A call made before any list in the session is refused in block mode.
- When a server sends `notifications/tools/list_changed`, the client lists again and the new list is checked against the pins.
- Pins are per `--name`, so one pin file can hold several servers.

## Limits

- Stdio transport only. HTTP and SSE servers are not proxied.
- Pinning detects change. It does not tell you the first version was safe, so review a server before you pin it.
- The scanner is pattern-based. A determined attacker can word instructions to avoid it, which is why unpinned and changed tools are blocked regardless of findings.
- Tool results are not scanned. Prompt injection inside a tool's output is outside what this tool covers.

## Tests

```
python -m unittest discover -s tests -v
```

The tests run the proxy against a fake MCP server that serves a benign tool, a poisoned tool and a changed tool.
