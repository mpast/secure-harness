import os
import sys

if not sys.flags.isolated:
    sys.exit("Refused: start with scripts/secure-review")
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from secure_review.cli import main  # noqa: E402

sys.exit(main())
