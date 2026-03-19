# Shallot: Tor Consensus Flag Watcher for Discord

Shallot is a lightweight Discord bot that monitors Tor consensus health data and sends alerts when any known-flags value changes.

It polls the Tor consensus page on a schedule (default: every 10 minutes), compares the latest snapshot against the previous baseline, and posts a message only when there is a real change.

## Why this project

- Detects known-flags changes automatically
- Avoids noisy messages by alerting only on diffs
- Designed for simple self-hosting on Ubuntu servers
- Open-source friendly structure and configuration

## How it works

1. Fetches the HTML page from consensus-health.torproject.org.
2. Parses the Known flags table.
3. Builds a snapshot of authority -> flags.
4. Compares with the previous snapshot.
5. Sends a Discord alert when any authority or flag set changes.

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
3. Under "PERMISSIONS", select:
   - `Send Messages`
   - `View Channels`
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

## Discord Permissions

Make sure the bot has at least:

- View Channel
- Send Messages

## Run the Bot

```bash
source .venv/bin/activate
python bot.py
```

On startup, the bot announces monitor activation, initializes a baseline snapshot, then sends alerts only when known-flags data changes.

### Verify the Bot is Working

After starting the bot, you should see in your Discord channel:

1. **First message**: "監控已啟動，將每 10 分鐘檢查 Tor consensus known-flags。"  
   (Meaning: "Monitor activated, will check every 10 minutes...")
2. **Second message**: "已建立初始 baseline，後續若有 known-flags 變更會通知。"  
   (Meaning: "Initial baseline established, alerts will follow on any changes.")

If you see these messages, the bot is running correctly.

**Common issues on startup:**

| Issue | Solution |
| --- | --- |
| Bot appears offline in Discord | Check DISCORD_TOKEN is correct and enabled in Developer Portal |
| No messages in channel | Verify DISCORD_CHANNEL_ID is correct (must be integer) and bot has Send Messages permission |
| Timeout errors in logs | Check network connectivity and REQUEST_TIMEOUT_SECONDS value |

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
