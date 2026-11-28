"""Điểm vào CLI và agent của package poirot."""

import sys

from . import __version__


def main():
    if sys.argv[1:] == ["--version"]:
        print(f"poirot {__version__}")
        return
    from . import engine

    engine.main()


def agent_main():
    from . import agent

    agent.main()


if __name__ == "__main__":
    main()
