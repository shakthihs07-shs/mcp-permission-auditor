"""The same fictional helpdesk server with the mistakes fixed."""
import ast
import os
import sqlite3
import subprocess
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("helpdesk")
API_TOKEN = os.environ.get("HELPDESK_TOKEN")
ATTACHMENTS = Path("attachments").resolve()
HOSTS = {"printer-1", "mail-1"}


def attachment(name):
    path = (ATTACHMENTS / name).resolve()
    if not path.is_relative_to(ATTACHMENTS):
        raise ValueError("outside the attachments folder")
    return path


@mcp.tool()
def ping(host: str) -> str:
    """Check whether a known computer answers."""
    if host not in HOSTS:
        raise ValueError("unknown host")
    return subprocess.run(["ping", "-n", "1", host], capture_output=True, text=True).stdout


@mcp.tool()
def read_attachment(name: str) -> str:
    """Read a ticket attachment."""
    return attachment(name).read_text()


@mcp.tool()
def find_tickets(customer: str) -> list:
    """List the tickets of a customer."""
    return sqlite3.connect("tickets.db").execute("SELECT * FROM tickets WHERE customer = ?", (customer,)).fetchall()


@mcp.tool()
def calculate(expression: str) -> str:
    """Read a number or a list of numbers."""
    return str(ast.literal_eval(expression))


@mcp.tool()
def history(file: str) -> str:
    """Show the change history of a file."""
    return subprocess.run(["git", "log", "--", file], capture_output=True, text=True).stdout
