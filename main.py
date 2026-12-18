import sys


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in {"server", "client"}:
        from src.interface.terminal_chat import main

        main(sys.argv[1:])
    else:
        from src.interface.gui import run

        raise SystemExit(run())
