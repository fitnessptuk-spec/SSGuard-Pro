"""Lets you run SSGuard Pro with: python3 -m ssguard_pro"""
import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
