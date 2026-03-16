# scripts/mcp_health_check.py
"""
Simple FastMCP connectivity check.

This verifies:
- MCP server is reachable
- MCP tool invocation endpoint works
- MCP_STORE tool is available

This file is ONLY for validation/testing.
It is NOT imported by RAI or API code.
"""

import requests
import json

# 🔧 CHANGE THIS TO YOUR REAL MCP SERVER
MCP_SERVER_URL = "https://<mcp-server-host>/mcpscm/scm"
MCP_INVOKE_PATH = "/tools/invoke"

def check_mcp():
    payload = {
        "tool": "MCP_STORE",
        "arguments": {
            "ping": True
        }
    }

    try:
        resp = requests.post(
            f"{MCP_SERVER_URL}{MCP_INVOKE_PATH}",
            json=payload,
            timeout=10
        )

        print("Status Code:", resp.status_code)

        try:
            print("Response JSON:")
            print(json.dumps(resp.json(), indent=2))
        except Exception:
            print("Raw Response:")
            print(resp.text)

        if resp.status_code == 200:
            print("\n✅ MCP server reachable and responding")
        else:
            print("\n❌ MCP server reachable but returned error")

    except Exception as e:
        print("\n❌ MCP server not reachable")
        print("Error:", str(e))


if __name__ == "__main__":
    check_mcp()
