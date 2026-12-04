"""Start the full witness unchanged on Mac or Windows; retain --phase1 demo mode."""

import argparse
from pathlib import Path
import uvicorn

from securetrace.config import load_settings
from securetrace.witness.app import create_witness_app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--phase1", action="store_true")
    args = parser.parse_args()
    settings = load_settings(args.config)
    if args.phase1:
        from securetrace.phase1.services import create_witness_app
    uvicorn.run(create_witness_app(settings), host=settings.host, port=settings.port, log_level="info")
