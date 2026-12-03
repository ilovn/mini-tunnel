#!/usr/bin/env python3
"""Run curl without exposing a GitHub token in its process arguments."""

from __future__ import annotations

import os
import re
import subprocess
import sys


def run_curl(arguments: list[str], token: str | None) -> subprocess.CompletedProcess[bytes]:
    command = ["curl", *arguments]
    input_config = None
    child_environment = os.environ.copy()

    if token:
        if not re.fullmatch(r"[A-Za-z0-9_]+", token):
            raise ValueError("GITHUB_TOKEN contains unsupported characters")
        command[1:1] = ["--config", "-"]
        input_config = f'header = "Authorization: Bearer {token}"\n'.encode()
        child_environment.pop("GITHUB_TOKEN", None)

    return subprocess.run(
        command,
        input=input_config,
        env=child_environment,
        check=False,
    )


def main() -> int:
    try:
        result = run_curl(sys.argv[1:], os.environ.get("GITHUB_TOKEN"))
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
