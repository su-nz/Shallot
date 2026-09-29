# Shallot: Tor Consensus Health Watcher for Discord

Shallot is a lightweight Discord bot that watches the Tor consensus health page and tells you, in plain language, when something changes or goes wrong.

It polls the page on a schedule (default: every 10 minutes), compares the result with the previous snapshot, and posts a colour-coded alert only when there is something worth reading.

## Why this project

- Alerts explain what changed, what it means, and link to the relevant section
- Watches more than known-flags: signatures, votes, bandwidth scanners, key expiry, clock skew, relay count, versions and consensus parameters
- Ongoing problems are reported once when they start and once when they recover, with the duration
- Slash commands to check the current state on demand
- Track individual relays and get notified when they go offline or lose flags
- Survives restarts: the baseline is saved to disk, so changes during downtime are still reported
- Designed for simple self-hosting on Ubuntu servers

## How it works

1. Fetches the summary part of the page from consensus-health.torproject.org. The page is about 16 MB, but everything Shallot needs is in the first 100 KB, so the download stops there. If the page has not changed since the last check, nothing is downloaded at all.
2. Parses each section into a snapshot.
3. Compares the snapshot with the previous one and checks it against the alert thresholds.
4. Sends a Discord alert for every change, new problem, or recovery.
5. Saves the snapshot to `shallot_state.json`.

## What you get notified about

| Category | Alert | Severity |
| --- | --- | --- |
| `flags` | An authority or the consensus changed its known-flags | Info, or warning if the consensus itself changed |
| `freshness` | No new consensus for 2 hours / for `STALE_CONSENSUS_HOURS` | Warning / critical |
| `signatures` | An authority did not sign the consensus; signatures close to the minimum | Warning / critical |
| `votes` | An authority's vote is missing | Warning |
| `bwauth` | An authority has no bandwidth measurements; fewer than 3 sources left | Warning / critical |
| `keys` | An authority signing key is about to expire, or was renewed | Warning, critical within 3 days |
| `clock` | An authority clock is off by more than `CLOCK_SKEW_WARN_SECONDS` | Warning |
| `relays` | Running relay count changed by more than `RELAY_CHANGE_WARN_PERCENT` | Warning |
| `versions` | Recommended versions, authority versions or consensus method changed | Info |
| `params` | Consensus parameters changed | Info |
| `watch` | A tracked relay went offline, came back, or changed flags | Critical / recovery / warning |

Use `ALERT_CATEGORIES` to enable only the ones you care about.

## Commands

| Command | Description |
| --- | --- |
| `/status` | Overview of the current consensus and any ongoing problems |
| `/authorities` | Signature, bandwidth scanner, clock, key expiry and version of each authority |
| `/flags` | Known flags with explanations, and how each authority differs from the consensus |
| `/history` | The most recent alerts |
| `/check` | Run a check now instead of waiting for the next one |
| `/relay <query>` | Look up a relay by nickname, fingerprint or IP address |
| `/watch add <query>` | Track a relay (up to 25) |
| `/watch remove <query>` | Stop tracking a relay |
| `/watch list` | Show tracked relays |

`/watch` is limited to members with the Manage Server permission by default. You can change this in Server Settings → Integrations.

Relay data comes from [Onionoo](https://metrics.torproject.org/onionoo.html), which is updated about once an hour.

## Requirements

- Ubuntu Server 24.04 LTS
- Python 3.10+
- A Discord bot token
- A Discord channel ID where the bot can post

## Discord Bot Setup

Follow these steps to create a bot and add it to your Discord server.

### 1. Create a Bot on Discord Developer Portal

1. Go to [Discord Developer Portal](https://discord.com/developers/applications).
2. Click "New Application", give it a name (e.g., "Shallot").
3. Go to the "Bot" tab on the left.
4. Click "Add Bot".
5. Under TOKEN, click "Copy" to copy your bot token.
6. Save this token in a safe place (you'll need it for .env).

### 2. Set Bot Permissions

Still in the Developer Portal, under your bot:

1. Go to "OAuth2" → "URL Generator".
2. Under "SCOPES", select:
   - `bot`
   - `applications.commands`
3. Under "PERMISSIONS", select:
   - `Send Messages`
   - `View Channels`
   - `Embed Links`
4. Copy the generated URL at the bottom.

### 3. Invite Bot to Your Server

1. Paste the URL you just copied into your browser.
2. Select the Discord server where you want to add the bot.
3. Click "Authorize".
4. Complete the CAPTCHA.

The bot should now appear in your server's member list (offline until you start it).

### 4. Get Your Channel ID

1. Enable Developer Mode in Discord (User Settings → Advanced → Developer Mode).
2. Right-click the channel where you want alerts → "Copy Channel ID".
3. Save this ID for .env setup.

## Quick Start (Ubuntu 24.04)

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip tmux

git clone https://github.com/su-nz/Shallot
cd Shallot

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

Create environment file:

```bash
cp .env.example .env
nano .env
```

Set values in .env:

- DISCORD_TOKEN: your bot token
- DISCORD_CHANNEL_ID: target channel ID (integer)
- CHECK_INTERVAL_MINUTES: polling interval, default 10
- REQUEST_TIMEOUT_SECONDS: HTTP timeout, default 30

Everything else is optional, see [Configuration Reference](#configuration-reference).

## Discord Permissions

Make sure the bot has at least:

- View Channel
- Send Messages
- Embed Links (without it, alerts fall back to plain text)

## Run the Bot

```bash
source .venv/bin/activate
python bot.py
```

On startup, the bot checks the page once and posts a single message with the current state. After that it only posts when something changes.

### Verify the Bot is Working

After starting the bot, you should see one message in your Discord channel titled "🧅 Shallot 監控已啟動" (meaning: "Shallot monitor started"). It shows:

- the current consensus time, signature count and relay count
- any problems that already exist ("目前異常")
- the enabled alert categories and the available commands

Then type `/status` in the channel. If the bot replies, commands are working too.

**Common issues on startup:**

| Issue | Solution |
| --- | --- |
| Bot appears offline in Discord | Check DISCORD_TOKEN is correct and enabled in Developer Portal |
| No messages in channel | Verify DISCORD_CHANNEL_ID is correct (must be integer) and bot has Send Messages permission |
| Timeout errors in logs | Check network connectivity and REQUEST_TIMEOUT_SECONDS value |
| Slash commands do not show up | Re-invite the bot with the `applications.commands` scope, then restart it |
| Alerts are plain text instead of cards | Give the bot the Embed Links permission in the channel |
| Want to start over with a fresh baseline | Stop the bot and delete `shallot_state.json` |

## tmux Deployment Guide (Recommended)

tmux keeps the bot running after you disconnect from SSH.

Create a tmux session:

```bash
tmux new -s shallot
```

Inside tmux, start the bot:

```bash
cd ~/Shallot
source .venv/bin/activate
python bot.py
```

Detach from tmux (bot keeps running):

```bash
Ctrl+b then d
```

List sessions:

```bash
tmux ls
```

Re-attach:

```bash
tmux attach -t shallot
```

Stop the bot:

1. Re-attach to session.
2. Press Ctrl+c in the bot process.
3. Exit shell or close the session.

Kill session directly (if needed):

```bash
tmux kill-session -t shallot
```

## Operations Interface (Cheat Sheet)

Use this minimal operator workflow in production.

| Action | Command |
| --- | --- |
| Install dependencies | sudo apt install -y python3 python3-venv python3-pip tmux |
| Activate virtualenv | source .venv/bin/activate |
| Run bot foreground | python bot.py |
| Run bot in tmux | tmux new -s shallot |
| Detach from tmux | Ctrl+b then d |
| Reconnect to tmux | tmux attach -t shallot |
| List tmux sessions | tmux ls |
| Stop tmux session | tmux kill-session -t shallot |

## Configuration Reference

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| DISCORD_TOKEN | Yes | - | Discord bot token |
| DISCORD_CHANNEL_ID | Yes | - | Channel ID to send alerts |
| CHECK_INTERVAL_MINUTES | No | 10 | Polling interval in minutes |
| REQUEST_TIMEOUT_SECONDS | No | 30 | HTTP timeout per check |
| STATE_FILE | No | shallot_state.json | Where the baseline, watch list and alert history are saved |
| ALERT_CATEGORIES | No | all | Comma-separated categories to enable, see the table above |
| MENTION_ROLE_ID | No | - | Role to mention on critical alerts |
| DAILY_SUMMARY_UTC_HOUR | No | - | Post a daily summary at this hour (0-23, UTC) |
| STALE_CONSENSUS_HOURS | No | 3 | Consensus age that counts as expired |
| KEY_EXPIRY_WARN_DAYS | No | 14,7,3,1 | Days before key expiry to send a reminder |
| CLOCK_SKEW_WARN_SECONDS | No | 5 | Clock skew that triggers an alert |
| RELAY_CHANGE_WARN_PERCENT | No | 5 | Relay count change between two consensuses that triggers an alert |

## Running the Tests

```bash
python -m unittest discover -s tests
```
