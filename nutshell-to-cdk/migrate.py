#!/usr/bin/env python3
"""Convenience CLI entry point for running Nutshell -> CDK v0.18.0 migration."""

from __future__ import annotations

import pathlib
import sys

_ROOT = str(pathlib.Path(__file__).resolve().parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from nutshell_to_cdk.cli import cli  # noqa: E402

if __name__ == "__main__":
    cli()
