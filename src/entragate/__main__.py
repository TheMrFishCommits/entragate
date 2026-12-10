"""Allow running via `python -m entragate`."""

from entragate.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
