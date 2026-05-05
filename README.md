# Demo MCP Server

A minimal [Model Context Protocol](https://modelcontextprotocol.io) server built with `FastMCP`.

## Tools

| Tool | Description |
|------|-------------|
| `add(a, b)` | Returns the sum of two integers |
| `echo(message)` | Echoes the message back |

## Resources

| URI | Description |
|-----|-------------|
| `info://server` | Basic server info string |

## Running

```bash
pip install -e .
python server.py
```

Or with the MCP CLI (stdio transport):

```bash
mcp run server.py
```

## Connecting to Claude Desktop

Add this to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "demo": {
      "command": "python",
      "args": ["/path/to/server.py"]
    }
  }
}
```
