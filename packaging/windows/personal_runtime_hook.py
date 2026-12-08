"""Runtime hook for the CI packaging frozen target."""

import os

os.environ["ANTI_AI_HACKER_PERSONAL"] = "1"
os.environ.pop("ANTI_AI_HACKER_DEMO", None)
