import asyncio
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Set, Tuple

import aiohttp
import discord
from bs4 import BeautifulSoup
from dotenv import load_dotenv


URL = "https://consensus-health.torproject.org/consensus-health.html"

# Keep key request headers from SPEC.md to mimic browser behavior.
HTTP_HEADERS = {
    "Accept": "*/*",
    "Accept-Encoding": "identity",
    "Accept-Language": "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "Pragma": "no-cache",
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
    "User-Agent": (
        "Mozilla/5.0 (Linux; Android 6.0; Nexus 5 Build/MRA58N) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/146.0.0.0 Mobile Safari/537.36"
    ),
    "X-Requested-With": "XMLHttpRequest",
    "sec-ch-ua": '"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"',
    "sec-ch-ua-mobile": "?1",
    "sec-ch-ua-platform": '"Android"',
}


@dataclass
class Config:
    discord_token: str
    discord_channel_id: int
    interval_minutes: int = 10
    request_timeout_seconds: int = 30


def load_config() -> Config:
    load_dotenv()

    token = os.getenv("DISCORD_TOKEN", "").strip()
    channel_id_raw = os.getenv("DISCORD_CHANNEL_ID", "").strip()
    interval_raw = os.getenv("CHECK_INTERVAL_MINUTES", "10").strip()
    timeout_raw = os.getenv("REQUEST_TIMEOUT_SECONDS", "30").strip()

    if not token:
        raise ValueError("Missing DISCORD_TOKEN in environment.")

    if not channel_id_raw:
        raise ValueError("Missing DISCORD_CHANNEL_ID in environment.")

    try:
        channel_id = int(channel_id_raw)
    except ValueError as exc:
        raise ValueError("DISCORD_CHANNEL_ID must be an integer.") from exc

    try:
        interval_minutes = int(interval_raw)
        if interval_minutes <= 0:
            raise ValueError
    except ValueError as exc:
        raise ValueError("CHECK_INTERVAL_MINUTES must be a positive integer.") from exc

    try:
        request_timeout_seconds = int(timeout_raw)
        if request_timeout_seconds <= 0:
            raise ValueError
    except ValueError as exc:
        raise ValueError("REQUEST_TIMEOUT_SECONDS must be a positive integer.") from exc

    return Config(
        discord_token=token,
        discord_channel_id=channel_id,
        interval_minutes=interval_minutes,
        request_timeout_seconds=request_timeout_seconds,
    )


def parse_known_flags(html: str) -> Dict[str, Set[str]]:
    soup = BeautifulSoup(html, "html.parser")
    anchor = soup.find("a", attrs={"name": "knownflags"})
    if anchor is None:
        raise ValueError("Could not find knownflags anchor in HTML.")

    table = anchor.find_next("table")
    if table is None:
        raise ValueError("Could not find knownflags table in HTML.")

    snapshot: Dict[str, Set[str]] = {}
    rows = table.find_all("tr")

    for row in rows:
        cells = row.find_all("td")
        if len(cells) < 2:
            continue

        authority = cells[0].get_text(" ", strip=True)
        flags_text = cells[1].get_text(" ", strip=True)
        if not authority or not flags_text.startswith("known-flags"):
            continue

        tokens = [token for token in flags_text.split() if token != "known-flags"]
        snapshot[authority] = set(tokens)

    if not snapshot:
        raise ValueError("Parsed knownflags table but found no authority rows.")

    return snapshot


def diff_snapshots(
    old: Dict[str, Set[str]],
    new: Dict[str, Set[str]],
) -> Tuple[List[str], List[str], List[str]]:
    authority_added = sorted(set(new.keys()) - set(old.keys()))
    authority_removed = sorted(set(old.keys()) - set(new.keys()))

    changed_details: List[str] = []
    for authority in sorted(set(old.keys()) & set(new.keys())):
        added_flags = sorted(new[authority] - old[authority])
        removed_flags = sorted(old[authority] - new[authority])
        if not added_flags and not removed_flags:
            continue

        parts: List[str] = []
        if added_flags:
            parts.append(f"+{' '.join(added_flags)}")
        if removed_flags:
            parts.append(f"-{' '.join(removed_flags)}")

        changed_details.append(f"{authority}: {' | '.join(parts)}")

    return authority_added, authority_removed, changed_details


def build_alert_messages(
    authority_added: List[str],
    authority_removed: List[str],
    changed_details: List[str],
) -> List[str]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        f"[Tor Consensus Flag Alert] {now}",
        "known-flags 有變更：",
    ]

    if authority_added:
        lines.append("新增 authority: " + ", ".join(authority_added))
    if authority_removed:
        lines.append("移除 authority: " + ", ".join(authority_removed))
    for detail in changed_details:
        lines.append(detail)

    # Discord message length limit is 2000 characters.
    messages: List[str] = []
    current = ""
    for line in lines:
        candidate = f"{current}\n{line}".strip()
        if len(candidate) <= 2000:
            current = candidate
        else:
            if current:
                messages.append(current)
            current = line
    if current:
        messages.append(current)

    return messages


class ConsensusFlagMonitor(discord.Client):
    def __init__(self, config: Config) -> None:
        intents = discord.Intents.none()
        intents.guilds = True  # Required to access channels in servers
        super().__init__(intents=intents)
        self.config = config
        self.channel: discord.abc.Messageable | None = None
        self.previous_snapshot: Dict[str, Set[str]] | None = None
        self.monitor_task: asyncio.Task[None] | None = None
        self.last_error_message: str | None = None

    async def setup_hook(self) -> None:
        self.monitor_task = asyncio.create_task(self.monitor_loop())

    async def on_ready(self) -> None:
        logging.info("Logged in as %s (%s)", self.user, self.user.id if self.user else "unknown")

    async def get_target_channel(self) -> discord.abc.Messageable:
        if self.channel is not None:
            return self.channel

        channel = self.get_channel(self.config.discord_channel_id)
        if channel is None:
            channel = await self.fetch_channel(self.config.discord_channel_id)

        self.channel = channel
        return channel

    async def fetch_snapshot(self) -> Dict[str, Set[str]]:
        timeout = aiohttp.ClientTimeout(total=self.config.request_timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(URL, headers=HTTP_HEADERS) as response:
                response.raise_for_status()
                html = await response.text()
        return parse_known_flags(html)

    async def monitor_loop(self) -> None:
        await self.wait_until_ready()
        channel = await self.get_target_channel()
        await channel.send(
            f"監控已啟動，將每 {self.config.interval_minutes} 分鐘檢查 Tor consensus known-flags。"
        )

        while not self.is_closed():
            try:
                current_snapshot = await self.fetch_snapshot()

                if self.previous_snapshot is None:
                    self.previous_snapshot = current_snapshot
                    await channel.send("已建立初始 baseline，後續若有 known-flags 變更會通知。")
                else:
                    authority_added, authority_removed, changed_details = diff_snapshots(
                        self.previous_snapshot,
                        current_snapshot,
                    )
                    if authority_added or authority_removed or changed_details:
                        messages = build_alert_messages(
                            authority_added,
                            authority_removed,
                            changed_details,
                        )
                        for message in messages:
                            await channel.send(message)
                        self.previous_snapshot = current_snapshot

                if self.last_error_message is not None:
                    await channel.send("資料抓取已恢復正常。")
                    self.last_error_message = None

            except Exception as exc:  # noqa: BLE001
                error_text = f"監控發生錯誤: {exc}"
                logging.exception("Monitoring error")
                if error_text != self.last_error_message:
                    await channel.send(error_text)
                    self.last_error_message = error_text

            await asyncio.sleep(self.config.interval_minutes * 60)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    config = load_config()
    bot = ConsensusFlagMonitor(config)
    bot.run(config.discord_token)


if __name__ == "__main__":
    main()