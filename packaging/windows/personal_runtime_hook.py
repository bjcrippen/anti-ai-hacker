"""Runtime hook for the CI packaging frozen target.

Forces personal flavor and clears any demo env so the private EXE never
inherits the public demo 7-day trial gate.
"""

import os

os.environ["ANTI_AI_HACKER_PERSONAL"] = "1"
os.environ.pop("ANTI_AI_HACKER_DEMO", None)
