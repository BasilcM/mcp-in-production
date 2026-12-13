"""Pin a server's tool definitions; refuse to continue if they change ('rug pull').

    python scripts/pin_tools.py --lock tools.lock.json -- python -m opsdesk.server

First run writes the lock file after you review the tools. Later runs exit 1 and
list what changed if any tool's description, schema or annotations differ.
"""
import argparse, asyncio, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters
from opsdesk.security import tool_fingerprint


async def fingerprints(target) -> dict[str, str]:
    async with Client(target) as c:
        tools = (await c.list_tools()).tools
    return tool_fingerprint([t.model_dump(by_alias=True, exclude_none=True) for t in tools])


def diff(old: dict[str, str], new: dict[str, str]) -> list[str]:
    out = [f"removed: {n}" for n in old.keys() - new.keys()]
    out += [f"added: {n}" for n in new.keys() - old.keys()]
    out += [f"changed: {n}" for n in old.keys() & new.keys() if old[n] != new[n]]
    return sorted(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", default="tools.lock.json")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = [x for x in a.cmd if x != "--"]
    fp = asyncio.run(fingerprints(StdioServerParameters(command=cmd[0], args=cmd[1:])))
    lock = Path(a.lock)
    if not lock.exists():
        lock.write_text(json.dumps(fp, indent=2, sort_keys=True))
        print(f"pinned {len(fp)} tools -> {lock}")
        return
    changes = diff(json.loads(lock.read_text()), fp)
    if changes:
        print("TOOL DEFINITIONS CHANGED -- re-review before trusting this server:")
        print("\n".join("  " + c for c in changes))
        sys.exit(1)
    print(f"ok: {len(fp)} tools match {lock}")


if __name__ == "__main__":
    main()
