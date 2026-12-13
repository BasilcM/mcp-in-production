"""What NOT to ship: the 'just give the model SQL' server.

It works in a demo and is a gift to anyone who can get text in front of the model.
Part 2 of the series takes it apart; opsdesk/server.py is the fixed version.
"""
import sqlite3
import sys

from mcp.server.mcpserver import MCPServer

DB = sys.argv[1] if len(sys.argv) > 1 else "tickets.db"
mcp = MCPServer("naive-opsdesk")


@mcp.tool(description="Run any SQL against the tickets database.")
def run_sql(query: str) -> list[dict]:
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute(query)]
    conn.commit()
    return rows


if __name__ == "__main__":
    mcp.run(transport="stdio")
