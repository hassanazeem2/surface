"""Allow running as: python -m surface"""
import asyncio
from surface.cli import main

asyncio.run(main())
