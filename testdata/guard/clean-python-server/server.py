"""Shipwise Guard test fixture: a realistic, clean Python MCP server (false-positive test).

Unit conversions only: no files, no network, no subprocesses.
"""

from mcp.server import MCPServer

mcp = MCPServer("unit-converter")

_LENGTH_IN_METERS = {"mm": 0.001, "cm": 0.01, "m": 1.0, "km": 1000.0, "in": 0.0254, "ft": 0.3048, "mi": 1609.344}


@mcp.tool()
def convert_length(value: float, from_unit: str, to_unit: str) -> str:
    """Converts a length between mm, cm, m, km, in, ft and mi."""
    try:
        meters = value * _LENGTH_IN_METERS[from_unit]
        return f"{meters / _LENGTH_IN_METERS[to_unit]:.6g} {to_unit}"
    except KeyError as missing:
        return f"unknown unit {missing}; use one of {', '.join(_LENGTH_IN_METERS)}"


@mcp.tool()
def celsius_to_fahrenheit(celsius: float) -> float:
    """Converts a temperature from degrees Celsius to degrees Fahrenheit."""
    return celsius * 9 / 5 + 32


if __name__ == "__main__":
    mcp.run()
