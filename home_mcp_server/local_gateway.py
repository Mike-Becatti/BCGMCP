"""Deprecated entry point: YNAB now runs in the Home MCP process."""


def main() -> None:
    import sys
    from .server import main as serve
    print("The standalone gateway is retired; starting Home MCP over stdio.", file=sys.stderr)
    serve()


if __name__ == "__main__":
    main()
