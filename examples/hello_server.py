"""The smallest useful MCP server: one tool, stdio transport.

Try it:  python examples/hello_server.py   (an MCP client launches it for you)
"""
from datetime import datetime
from zoneinfo import ZoneInfo, available_timezones

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

mcp = MCPServer("clock")


@mcp.tool(description="Current local time in an IANA time zone, e.g. 'Asia/Kolkata'.")
def current_time(timezone: str) -> str:
    if timezone not in available_timezones():
        # ToolError text is shown to the model; any other exception is masked
        raise ToolError(f"unknown time zone {timezone!r}; use an IANA name like 'Europe/Berlin'")
    return datetime.now(ZoneInfo(timezone)).strftime("%Y-%m-%d %H:%M %Z")


if __name__ == "__main__":
    mcp.run(transport="stdio")
