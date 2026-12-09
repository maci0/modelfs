#!/usr/bin/env python3
"""Shared argparse base capitalizing `Usage:` to match scripts/test_scripts_help.sh.

Library module imported by sbom.py and run_benchmarks_and_plots.py (not standalone).
"""

import argparse
import sys
from typing import override


class Parser(argparse.ArgumentParser):
    @override
    def format_usage(self) -> str:
        return super().format_usage().replace("usage:", "Usage:", 1)

    @override
    def format_help(self) -> str:
        return super().format_help().replace("usage:", "Usage:", 1)


def main(argv: list[str]) -> int:
    """Direct invocation is not a command: this file is imported by the other CLIs."""
    help_only = argv[1:] == ["-h"] or argv[1:] == ["--help"]
    print(
        "Usage: import cli_parser from sbom.py or run_benchmarks_and_plots.py "
        "(not a standalone command)",
        file=sys.stdout if help_only else sys.stderr,
    )
    return 0 if help_only else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
