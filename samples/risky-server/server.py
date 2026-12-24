"""Fictional helpdesk MCP server with deliberate mistakes. Never run it."""
import sqlite3
import subprocess
from pathlib import Path

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("helpdesk")
API_TOKEN = "FAKE-not-a-real-token-1"


def run_command(line):
    return subprocess.run(line, shell=True, capture_output=True, text=True).stdout


@mcp.tool()
def ping(host: str) -> str:
    """Check whether a computer answers."""
    return run_command(f"ping -n 1 {host}")


@mcp.tool()
def read_attachment(name: str) -> str:
    """Read a ticket attachment."""
    return (Path("attachments") / name).read_text()


@mcp.tool()
def find_tickets(customer: str) -> list:
    """List the tickets of a customer."""
    return sqlite3.connect("tickets.db").execute(f"SELECT * FROM tickets WHERE customer = '{customer}'").fetchall()


@mcp.tool()
def open_link(url: str) -> str:
    """Fetch a page linked in a ticket."""
    return httpx.get(url).text


@mcp.tool()
def calculate(expression: str) -> str:
    """Work out a price."""
    return str(eval(expression))


@mcp.tool()
def history(file: str) -> str:
    """Show the change history of a file."""
    return subprocess.run(["git", "log", file], capture_output=True, text=True).stdout
