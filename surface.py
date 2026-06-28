#!/usr/bin/env python3
"""SURFACE — backward-compatible entry point. Run: python surface.py domain example.com"""
import asyncio
from surface.cli import main

if __name__ == "__main__":
    asyncio.run(main())
