"""Start the case server from an explicit config; credentials stay private.

The custodian OS account must own the private root and key. An analyst receives
a scoped bearer token and talks to the server, not the custodian filesystem.
"""
import argparse
import json
from pathlib import Path

import uvicorn

from securetrace.crypto import load_private
from securetrace.privacy.server import create_privacy_app


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    args=parser.parse_args()
    config=json.loads(args.config.read_text())
    def path(name):
        value=Path(config[name])
        return value if value.is_absolute() else args.config.resolve().parent/value
    app=create_privacy_app(path('private_root'),json.loads(path('credentials_path').read_text()),load_private(path('custodian_key_path')))
    uvicorn.run(app,host=config.get('host','127.0.0.1'),port=config.get('port',9400),log_level='warning')


if __name__=='__main__':
    main()
