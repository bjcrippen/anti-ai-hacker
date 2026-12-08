# Trusted apps, publishers, and allow-on-prompt

Both the **demo** (7-day trial) and **personal** (machine-locked) Windows builds share the same trust layer.

## What was missing

Earlier builds had **no** automatic whitelist of trusted apps, no vendor-publisher bypass, and no tray editor.

## What is included now

### 1. Default trusted apps
Windows system / shell processes and common legitimate apps (`explorer.exe`, `svchost.exe`, browsers, Office, etc.), stored in `%LOCALAPPDATA%\AntiAIHacker\trusted_apps.json`.

### 2. Trusted publishers (auto-authorize)
Authenticode / CompanyName **substring patterns** for vendors such as Microsoft, Google, Adobe, Apple, Mozilla, Valve, and other common publishers. Matching metadata bypasses the classifier and quarantine buffer.

**Sources (name patterns, not thumbprints):** Microsoft Authenticode / Windows catalog Subject strings; Google LLC, Adobe Inc., Mozilla Corporation, Valve, and Apple Inc. installer Authenticode subjects; common Organization names from public WDAC / enterprise allow-list examples. See `anti_ai_hacker/defender/publishers.py`.

### 3. Steam + installed games
Default Steam client/helper exes are always listed. On Windows, libraries from `libraryfolders.vdf` and `steamapps/common` are scanned for `.exe` basenames (capped) so gamers are not flooded with false positives. Tray editor has **Rescan Steam games**.

### 4. Tray editor
Menu: **Trusted Apps Whitelist…** — view/add/remove apps and publisher patterns, rescan Steam, reset defaults.

### 5. Allow-on-prompt
When the classifier would **block** an unknown (non-whitelisted) program that has process metadata, a popup shows **name + publisher** with:

| Choice | Effect |
|--------|--------|
| **Allow** | Session-only allow |
| **Block** | Deny (quarantine) |
| **Always Allow** | Permanent personal whitelist (+ publisher pattern) |

Headless / disabled UI fails closed (**Block**).

## App updates

Both builds check GitHub `bjcrippen/anti-ai-hacker` once per day (startup + scheduled; always on). Demo downloads `AntiAIHacker-Demo.exe`; personal looks for `AntiAIHacker-Personal.exe` (skipped if absent). Tray keeps **Check for updates now** and optional silent install. Prompt to install+restart unless silent install is on.

## Disclaimers

Status window shows a synthetic-testing disclaimer beside the detection label. Tray **About / Disclaimers…** and first-run dialog cover: synthetic-only / unproven; no affiliation; may block legitimate software (whitelist first); not a replacement for AV/firewall; no liability; educational/experimental.

## Improvement telemetry

Local JSONL (`%LOCALAPPDATA%\AntiAIHacker\logs\improvement.jsonl`) records anonymized eval counts (blocked/slipped/FP/by-pattern) and allow-prompt choices (hashed process/publisher tokens only). Daily upload to GitHub `bjcrippen/anti-ai-hacker` Issues (or `ANTI_AI_HACKER_TELEMETRY_URL`) when a token is available; offline/auth failures fail silently and keep logs. Tray: **View last improvement upload…** and **Pause improvement upload**.
