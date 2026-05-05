from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo-server")


@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


@mcp.tool()
def echo(message: str) -> str:
    """Echo a message back."""
    return message


@mcp.resource("info://server")
def server_info() -> str:
    """Return basic server info."""
    return "MCP Demo Server — tools: add, echo"


if __name__ == "__main__":
    mcp.run()
