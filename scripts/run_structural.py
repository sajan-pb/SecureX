"""Start Phase 3 Stage A only; requires caffeinate ownership and fresh paths.

Uses in-process structural scenarios with real signing, stores and verification.
Live attack and healthy-traffic experiments are intentionally unavailable here.
"""

from securetrace.experiments.matrix import main


if __name__ == '__main__':
    main()
