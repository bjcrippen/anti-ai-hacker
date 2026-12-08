"""Force personal mode for the AntiAIHacker-Personal frozen build (no demo/trial)."""

import os

os.environ["ANTI_AI_HACKER_PERSONAL"] = "1"
os.environ.pop("ANTI_AI_HACKER_DEMO", None)
