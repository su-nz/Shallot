# 非同步框架
import asyncio
# 日誌記錄模組
import logging
# 操作系統和環境變數
import os
import re
from dataclasses import dataclass, field
# 日期時間處理
from datetime import datetime, timedelta, timezone
# 型別提示
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# 非同步 HTTP 客戶端庫
import aiohttp
# Discord 機器人庫
import discord
from discord import app_commands
# 環境變數載入
from dotenv import load_dotenv

from consensus import Snapshot, fetch_page_head, parse_snapshot
from embeds import (
    COLORS,
    authorities_embed,
    batch_embeds,
    embed_to_text,
    event_embed,
    flags_embed,
    history_embed,
    relay_embed,
    status_embed,
)
from events import (
    CATEGORIES,
    CRITICAL,
    INFO,
    RECOVERY,
    WARNING,
    Event,
    Issue,
    Thresholds,
    diff_snapshots,
    find_issues,
    update_issues,
)
from relays import MAX_WATCHED, diff_relay, lookup_relay, search_relays, watch_record
from state import MAX_HISTORY, State, load_state, save_state


# 追蹤的 relay 多久查詢一次（Onionoo 每小時才更新）
WATCH_INTERVAL = timedelta(minutes=30)
# 連續失敗幾次才發出錯誤通知，避免偶發的連線逾時洗版
ERROR_NOTIFY_AFTER = 2
# 完整的 relay fingerprint 格式
FINGERPRINT_PATTERN = re.compile(r"^\$?([0-9A-Fa-f]{40})$")
# relay 查詢字串的長度上限
MAX_QUERY_LENGTH = 80


# 設定資料類別 - 儲存應用程式配置
@dataclass
class Config:
    discord_token: str  # Discord 機器人 token
    discord_channel_id: int  # 目標 Discord 頻道 ID
    interval_minutes: int = 10  # 檢查間隔（分鐘）
    request_timeout_seconds: int = 30  # HTTP 請求超時時間（秒）
    state_file: str = "shallot_state.json"  # 狀態檔路徑
    categories: Set[str] = field(default_factory=lambda: set(CATEGORIES))  # 啟用的通知類別
    mention_role_id: Optional[int] = None  # 發生嚴重事件時要標記的身分組
    daily_summary_hour: Optional[int] = None  # 每日摘要的發送時間（UTC 小時）
    thresholds: Thresholds = field(default_factory=Thresholds)  # 各項檢查的門檻值


# 讀取正整數的環境變數
def read_positive_int(name: str, default: int) -> int:
    """讀取並驗證必須為正整數的環境變數。"""
    raw = os.getenv(name, "").strip() or str(default)
    try:
        value = int(raw)
        if value <= 0:
            raise ValueError
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer.") from exc
    return value


# 讀取正數的環境變數
def read_positive_float(name: str, default: float) -> float:
    """讀取並驗證必須為正數的環境變數。"""
    raw = os.getenv(name, "").strip() or str(default)
    try:
        value = float(raw)
        if value <= 0:
            raise ValueError
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive number.") from exc
    return value


# 從環境變數載入設定
def load_config() -> Config:
    """從 .env 檔案或系統環境變數中讀取配置，並進行驗證。"""
    load_dotenv()

    # 從環境變數中讀取各項設定
    token = os.getenv("DISCORD_TOKEN", "").strip()
    channel_id_raw = os.getenv("DISCORD_CHANNEL_ID", "").strip()

    # 驗證必要的環境變數
    if not token:
        raise ValueError("Missing DISCORD_TOKEN in environment.")

    if not channel_id_raw:
        raise ValueError("Missing DISCORD_CHANNEL_ID in environment.")

    # 驗證並轉換頻道 ID 為整數
    try:
        channel_id = int(channel_id_raw)
    except ValueError as exc:
        raise ValueError("DISCORD_CHANNEL_ID must be an integer.") from exc

    # 啟用的通知類別，未設定時全部啟用
    categories_raw = os.getenv("ALERT_CATEGORIES", "").strip()
    categories = set(CATEGORIES)
    if categories_raw and categories_raw.lower() != "all":
        categories = {name.strip().lower() for name in categories_raw.split(",") if name.strip()}
        unknown = categories - set(CATEGORIES)
        if unknown:
            raise ValueError(
                f"Unknown ALERT_CATEGORIES: {', '.join(sorted(unknown))}. "
                f"Available: {', '.join(CATEGORIES)}."
            )

    # 要標記的身分組（選填）
    mention_role_raw = os.getenv("MENTION_ROLE_ID", "").strip()
    try:
        mention_role_id = int(mention_role_raw) if mention_role_raw else None
    except ValueError as exc:
        raise ValueError("MENTION_ROLE_ID must be an integer.") from exc

    # 每日摘要的發送時間（選填）
    summary_raw = os.getenv("DAILY_SUMMARY_UTC_HOUR", "").strip()
    try:
        daily_summary_hour = int(summary_raw) if summary_raw else None
        if daily_summary_hour is not None and not 0 <= daily_summary_hour <= 23:
            raise ValueError
    except ValueError as exc:
        raise ValueError("DAILY_SUMMARY_UTC_HOUR must be an integer between 0 and 23.") from exc

    # 金鑰到期前幾天提醒，可設定多個門檻
    key_days_raw = os.getenv("KEY_EXPIRY_WARN_DAYS", "").strip() or "14,7,3,1"
    try:
        key_days = [int(days) for days in key_days_raw.split(",") if days.strip()]
        if not key_days or any(days <= 0 for days in key_days):
            raise ValueError
    except ValueError as exc:
        raise ValueError("KEY_EXPIRY_WARN_DAYS must be positive integers separated by commas.") from exc

    # 返回驗證無誤的設定物件
    return Config(
        discord_token=token,
        discord_channel_id=channel_id,
        interval_minutes=read_positive_int("CHECK_INTERVAL_MINUTES", 10),
        request_timeout_seconds=read_positive_int("REQUEST_TIMEOUT_SECONDS", 30),
        state_file=os.getenv("STATE_FILE", "").strip() or "shallot_state.json",
        categories=categories,
        mention_role_id=mention_role_id,
        daily_summary_hour=daily_summary_hour,
        thresholds=Thresholds(
            stale_consensus_hours=read_positive_int("STALE_CONSENSUS_HOURS", 3),
            key_expiry_warn_days=key_days,
            clock_skew_warn_seconds=read_positive_float("CLOCK_SKEW_WARN_SECONDS", 5.0),
            relay_change_warn_percent=read_positive_float("RELAY_CHANGE_WARN_PERCENT", 5.0),
        ),
    )


# 把例外轉成看得懂的說明
def describe_error(exc: BaseException) -> str:
    """把抓取或解析時的例外轉成使用者看得懂的說明。"""
    if isinstance(exc, asyncio.TimeoutError):
        return "連線逾時，伺服器沒有在時限內回應。"
    if isinstance(exc, aiohttp.ClientResponseError):
        return f"伺服器回應 HTTP {exc.status}。"
    if isinstance(exc, aiohttp.ClientError):
        return f"無法連線到伺服器：{exc}"
    if isinstance(exc, ValueError):
        return f"頁面格式無法解析，網站可能改版了：{exc}"
    return f"{type(exc).__name__}: {exc}"


# Tor Consensus 監控機器人類別
class ConsensusMonitor(discord.Client):
    """Discord 機器人，用於監控 Tor consensus 的健康狀態。"""

    def __init__(self, config: Config) -> None:
        """初始化機器人，設定必要的意圖和屬性。"""
        # 設定最小權限意圖
        intents = discord.Intents.none()
        intents.guilds = True  # 允許訪問伺服器中的頻道
        super().__init__(intents=intents)
        self.config = config
        self.tree = app_commands.CommandTree(self)  # 斜線指令
        self.state: State = load_state(config.state_file)  # 跨重啟保存的狀態
        self.session: aiohttp.ClientSession | None = None  # 共用的 HTTP session
        self.channel: discord.abc.Messageable | None = None  # 目標頻道
        self.monitor_task: asyncio.Task[None] | None = None  # 監控任務
        self.check_lock = asyncio.Lock()  # 避免排程與 /check 同時執行
        self.commands_synced = False  # 斜線指令是否註冊成功
        self.last_check: datetime | None = None  # 上次成功檢查的時間
        self.next_check: datetime | None = None  # 下次排程檢查的時間
        self.last_watch_check: datetime | None = None  # 上次查詢追蹤 relay 的時間
        self.failure_count = 0  # 連續失敗次數
        self.last_error_message: str | None = None  # 最後的錯誤訊息（用於去重）

    async def setup_hook(self) -> None:
        """機器人啟動時的初始化鉤子。"""
        self.session = aiohttp.ClientSession()
        register_commands(self)
        # 啟動監控任務
        self.monitor_task = asyncio.create_task(self.monitor_loop())

    async def close(self) -> None:
        """關閉機器人時一併釋放資源。"""
        if self.monitor_task is not None:
            self.monitor_task.cancel()
        if self.session is not None:
            await self.session.close()
        await super().close()

    async def on_ready(self) -> None:
        """當機器人成功登入時調用。"""
        logging.info("Logged in as %s (%s)", self.user, self.user.id if self.user else "unknown")

    async def get_target_channel(self) -> discord.abc.Messageable:
        """取得目標 Discord 頻道。"""
        # 如果已經快取，直接返回
        if self.channel is not None:
            return self.channel

        # 嘗試從緩存中獲取，若無則從 API 取得
        channel = self.get_channel(self.config.discord_channel_id)
        if channel is None:
            channel = await self.fetch_channel(self.config.discord_channel_id)

        # 緩存頻道物件
        self.channel = channel
        return channel

    async def sync_commands(self) -> None:
        """向 Discord 註冊斜線指令。"""
        channel = await self.get_target_channel()
        guild = getattr(channel, "guild", None)
        try:
            if guild is not None:
                # 註冊到頻道所在的伺服器，指令會立即生效
                self.tree.copy_global_to(guild=guild)
                await self.tree.sync(guild=guild)
            else:
                await self.tree.sync()
            self.commands_synced = True
        except discord.HTTPException:
            logging.exception("Could not sync slash commands")

    # ------------------------------------------------------------------
    # 發送訊息
    # ------------------------------------------------------------------

    def can_embed(self) -> bool:
        """機器人在目標頻道是否有「嵌入連結」權限。"""
        guild = getattr(self.channel, "guild", None)
        if guild is None or guild.me is None:
            return True
        return self.channel.permissions_for(guild.me).embed_links

    async def send_embeds(self, embeds: Sequence[discord.Embed], mention: bool = False) -> None:
        """把 embed 發送到目標頻道，沒有嵌入權限時改用純文字。"""
        if not embeds:
            return
        channel = await self.get_target_channel()

        content = None
        if mention and self.config.mention_role_id is not None:
            content = f"<@&{self.config.mention_role_id}>"
        allowed_mentions = discord.AllowedMentions(roles=True, everyone=False, users=False)

        if self.can_embed():
            for index, batch in enumerate(batch_embeds(embeds)):
                await channel.send(
                    content=content if index == 0 else None,
                    embeds=batch,
                    allowed_mentions=allowed_mentions,
                )
            return

        for index, embed in enumerate(embeds):
            text = embed_to_text(embed)
            if content and index == 0:
                text = f"{content}\n{text}"[:2000]
            await channel.send(text, allowed_mentions=allowed_mentions)

    async def notify(self, events: Sequence[Event]) -> None:
        """發送事件通知。"""
        embeds = [event_embed(event, self.state.snapshot) for event in events]
        mention = any(event.severity == CRITICAL for event in events)
        await self.send_embeds(embeds, mention=mention)

    # ------------------------------------------------------------------
    # 檢查
    # ------------------------------------------------------------------

    def current_issues(self) -> List[Issue]:
        """目前快照中存在的異常狀態（只包含已啟用的類別）。"""
        if self.state.snapshot is None:
            return []
        issues = find_issues(
            self.state.snapshot,
            datetime.now(timezone.utc),
            self.config.thresholds,
        )
        return [issue for issue in issues if issue.category in self.config.categories]

    def build_status(self, title: Optional[str] = None) -> discord.Embed:
        """建立目前狀態的總覽 embed。"""
        assert self.state.snapshot is not None
        kwargs: Dict[str, Any] = {"title": title} if title else {}
        return status_embed(
            self.state.snapshot,
            self.current_issues(),
            last_check=self.last_check,
            next_check=self.next_check,
            **kwargs,
        )

    async def fetch_snapshot(self) -> Tuple[Snapshot, Optional[str]]:
        """取得最新的快照與 ETag，頁面沒有更新時沿用上一次的結果。"""
        assert self.session is not None
        previous = self.state.snapshot
        result = await fetch_page_head(
            self.session,
            self.config.request_timeout_seconds,
            etag=self.state.etag if previous is not None else None,
        )
        if result.html is None and previous is not None:
            return previous, result.etag
        return parse_snapshot(result.html or ""), result.etag

    async def check_watchlist(self, now: datetime, force: bool = False) -> List[Event]:
        """查詢追蹤中的 relay，回傳狀態變更事件。"""
        assert self.session is not None
        if not self.state.watch or "watch" not in self.config.categories:
            return []
        if (
            not force
            and self.last_watch_check is not None
            and now - self.last_watch_check < WATCH_INTERVAL
        ):
            return []

        events: List[Event] = []
        for fingerprint, old in list(self.state.watch.items()):
            try:
                relay = await lookup_relay(
                    self.session, fingerprint, self.config.request_timeout_seconds
                )
            except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
                # Onionoo 暫時無法使用時不影響 consensus 監控
                logging.warning("Could not look up watched relay %s", fingerprint, exc_info=True)
                continue

            events.extend(diff_relay(fingerprint, old, relay))
            if relay is None:
                old["found"] = False
                old["running"] = False
            else:
                self.state.watch[fingerprint] = watch_record(relay)

        self.last_watch_check = now
        return events

    def record_history(self, events: Sequence[Event], now: datetime) -> None:
        """把發出的通知記錄下來，供 /history 查詢。"""
        for event in events:
            self.state.history.append(
                {
                    "time": now.isoformat(),
                    "severity": event.severity,
                    "category": event.category,
                    "title": event.title,
                }
            )
        del self.state.history[:-MAX_HISTORY]

    async def run_check(self, force: bool = False) -> List[Event]:
        """執行一次完整檢查，回傳需要通知的事件。"""
        async with self.check_lock:
            now = datetime.now(timezone.utc)
            previous = self.state.snapshot
            snapshot, etag = await self.fetch_snapshot()

            events: List[Event] = []
            if previous is not None:
                events.extend(diff_snapshots(previous, snapshot, self.config.thresholds))

            issues = [
                issue
                for issue in find_issues(snapshot, now, self.config.thresholds)
                if issue.category in self.config.categories
            ]
            issue_events = update_issues(self.state.issues, issues, now)
            # 首次執行時，既有的異常會列在啟動訊息中，不另外逐一通知
            if previous is not None:
                events.extend(issue_events)

            events.extend(await self.check_watchlist(now, force=force))
            events = [event for event in events if event.category in self.config.categories]

            # 解析成功後才更新 ETag，避免解析失敗的頁面被當成已處理
            self.state.snapshot = snapshot
            self.state.etag = etag
            self.last_check = now
            self.record_history(events, now)
            save_state(self.config.state_file, self.state)
            return events

    # ------------------------------------------------------------------
    # 排程
    # ------------------------------------------------------------------

    async def send_startup(self, restored: bool) -> None:
        """發送啟動通知，包含目前狀態與可用指令。"""
        embed = self.build_status(title="🧅 Shallot 監控已啟動")
        description = f"每 {self.config.interval_minutes} 分鐘檢查一次 Tor consensus 的健康狀態。"
        if restored:
            description += "\n已還原上次的監控狀態，停機期間發生的變更會一併通知。"
        else:
            description += "\n已建立初始基準，之後有變更或異常時會通知。"
        embed.description = description

        enabled = [name for key, name in CATEGORIES.items() if key in self.config.categories]
        embed.add_field(name="監控項目", value="、".join(enabled), inline=False)

        if self.commands_synced:
            commands = "`/status` `/authorities` `/flags` `/history` `/check` `/relay` `/watch`"
        else:
            commands = "⚠️ 斜線指令註冊失敗，請確認邀請機器人時有勾選 `applications.commands`。"
        embed.add_field(name="指令", value=commands, inline=False)
        await self.send_embeds([embed])

    async def send_daily_summary(self, now: datetime) -> None:
        """在設定的時間發送每日摘要。"""
        hour = self.config.daily_summary_hour
        if hour is None or self.state.snapshot is None:
            return

        today = now.date().isoformat()
        if self.state.last_summary_date is None:
            # 剛啟動時已經發過啟動訊息，從隔天開始發送摘要
            self.state.last_summary_date = today
            save_state(self.config.state_file, self.state)
            return
        if now.hour < hour or self.state.last_summary_date == today:
            return

        since = now - timedelta(days=1)
        counts: Dict[str, int] = {}
        for entry in self.state.history:
            try:
                if datetime.fromisoformat(entry["time"]) >= since:
                    counts[entry["severity"]] = counts.get(entry["severity"], 0) + 1
            except (KeyError, ValueError):
                continue

        embed = self.build_status(title="🗓️ 每日摘要")
        embed.add_field(
            name="過去 24 小時的通知",
            value=(
                f"🚨 嚴重 {counts.get(CRITICAL, 0)} · ⚠️ 警告 {counts.get(WARNING, 0)} · "
                f"ℹ️ 資訊 {counts.get(INFO, 0)} · ✅ 恢復 {counts.get(RECOVERY, 0)}"
            ),
            inline=False,
        )
        await self.send_embeds([embed])
        self.state.last_summary_date = today
        save_state(self.config.state_file, self.state)

    async def report_failure(self, exc: BaseException) -> None:
        """檢查失敗時發出通知，相同的錯誤只通知一次。"""
        self.failure_count += 1
        if self.failure_count < ERROR_NOTIFY_AFTER:
            return

        error_text = describe_error(exc)
        # 只在錯誤訊息改變時才發送（避免洗屏）
        if error_text == self.last_error_message:
            return
        embed = discord.Embed(
            title="🚨 無法取得 Tor consensus 資料",
            description=f"{error_text}\n\n已連續失敗 {self.failure_count} 次，下次檢查時會自動重試。",
            color=COLORS[CRITICAL],
            timestamp=datetime.now(timezone.utc),
        )
        await self.send_embeds([embed])
        self.last_error_message = error_text

    async def report_recovery(self) -> None:
        """檢查恢復正常時發出通知。"""
        self.failure_count = 0
        if self.last_error_message is None:
            return
        embed = discord.Embed(
            title="✅ 資料抓取已恢復正常",
            color=COLORS[RECOVERY],
            timestamp=datetime.now(timezone.utc),
        )
        await self.send_embeds([embed])
        self.last_error_message = None

    async def monitor_loop(self) -> None:
        """主監控循環 - 定期檢查 Tor consensus 的狀態。"""
        # 等待機器人完全就緒
        await self.wait_until_ready()
        await self.get_target_channel()
        await self.sync_commands()

        restored = self.state.snapshot is not None
        started = False

        # 主監控循環
        while not self.is_closed():
            try:
                events = await self.run_check()
                # 第一次成功取得資料後才發送啟動通知
                if not started:
                    await self.send_startup(restored)
                    started = True
                await self.notify(events)
                await self.report_recovery()
                await self.send_daily_summary(datetime.now(timezone.utc))

            except Exception as exc:  # noqa: BLE001
                logging.exception("Monitoring error")
                try:
                    await self.report_failure(exc)
                except Exception:  # noqa: BLE001
                    # Discord 本身無法連線時只記錄，不讓監控循環中斷
                    logging.exception("Could not send error notification")

            # 按設定的間隔等待
            interval = timedelta(minutes=self.config.interval_minutes)
            self.next_check = datetime.now(timezone.utc) + interval
            await asyncio.sleep(interval.total_seconds())


# 註冊斜線指令
def register_commands(bot: ConsensusMonitor) -> None:
    """把所有斜線指令掛到機器人上。"""
    tree = bot.tree
    timeout = bot.config.request_timeout_seconds

    async def require_snapshot(interaction: discord.Interaction) -> Optional[Snapshot]:
        """取得目前的快照，尚未有資料時回覆提示。"""
        if bot.state.snapshot is None:
            await interaction.response.send_message("還沒有取得資料，請稍後再試。", ephemeral=True)
        return bot.state.snapshot

    def normalize_query(text: str) -> str:
        """整理使用者輸入的 relay 查詢字串。"""
        return text.strip().lstrip("$")[:MAX_QUERY_LENGTH]

    async def find_relays(text: str) -> List[Dict[str, Any]]:
        """依輸入內容查詢 relay，完整的 fingerprint 會直接精確查詢。"""
        assert bot.session is not None
        match = FINGERPRINT_PATTERN.match(text)
        if match:
            relay = await lookup_relay(bot.session, match.group(1).upper(), timeout)
            return [relay] if relay else []
        return await search_relays(bot.session, text, timeout)

    def relay_list(relays: Sequence[Dict[str, Any]]) -> str:
        """把多個 relay 列成清單。"""
        return "\n".join(
            f"{'🟢' if relay.get('running') else '🔴'} **{relay.get('nickname', 'Unnamed')}** "
            f"`{relay.get('fingerprint', '')}`"
            for relay in relays
        )

    @tree.command(name="status", description="顯示 Tor consensus 目前的狀態總覽")
    async def status(interaction: discord.Interaction) -> None:
        if await require_snapshot(interaction) is not None:
            await interaction.response.send_message(embed=bot.build_status())

    @tree.command(name="authorities", description="顯示每個 directory authority 的詳細狀態")
    async def authorities(interaction: discord.Interaction) -> None:
        snapshot = await require_snapshot(interaction)
        if snapshot is not None:
            await interaction.response.send_message(embed=authorities_embed(snapshot))

    @tree.command(name="flags", description="顯示 known-flags，以及各 authority 與 consensus 的差異")
    async def flags(interaction: discord.Interaction) -> None:
        snapshot = await require_snapshot(interaction)
        if snapshot is not None:
            await interaction.response.send_message(embed=flags_embed(snapshot))

    @tree.command(name="history", description="顯示最近發出的通知")
    @app_commands.describe(count="要顯示幾筆（預設 10）")
    async def history(
        interaction: discord.Interaction,
        count: app_commands.Range[int, 1, 25] = 10,
    ) -> None:
        await interaction.response.send_message(embed=history_embed(bot.state.history, count))

    @tree.command(name="check", description="立即檢查一次，不必等到下次排程")
    @app_commands.checks.cooldown(1, 30.0)
    async def check(interaction: discord.Interaction) -> None:
        await interaction.response.defer(thinking=True)
        try:
            events = await bot.run_check(force=True)
        except Exception as exc:  # noqa: BLE001
            logging.exception("Manual check failed")
            await interaction.followup.send(f"檢查失敗：{describe_error(exc)}")
            return

        await bot.notify(events)
        summary = f"發現 {len(events)} 項變更，已發送通知。" if events else "沒有新的變更。"
        await interaction.followup.send(f"檢查完成，{summary}", embed=bot.build_status())

    @tree.command(name="relay", description="查詢 relay 的狀態")
    @app_commands.describe(query="暱稱、fingerprint 或 IP 位址")
    async def relay(interaction: discord.Interaction, query: str) -> None:
        text = normalize_query(query)
        if not text:
            await interaction.response.send_message("請輸入要查詢的內容。", ephemeral=True)
            return

        await interaction.response.defer(thinking=True)
        try:
            relays = await find_relays(text)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
            await interaction.followup.send(f"查詢失敗：{describe_error(exc)}")
            return

        if not relays:
            await interaction.followup.send(f"找不到符合 `{text}` 的 relay。")
        elif len(relays) == 1:
            await interaction.followup.send(embed=relay_embed(relays[0]))
        else:
            await interaction.followup.send(
                f"找到多個符合的 relay，請用 fingerprint 查詢其中一個：\n{relay_list(relays)}"
            )

    watch = app_commands.Group(
        name="watch",
        description="追蹤指定的 relay，狀態改變時發出通知",
        default_permissions=discord.Permissions(manage_guild=True),
    )

    @watch.command(name="add", description="把 relay 加入追蹤清單")
    @app_commands.describe(query="暱稱或 fingerprint")
    async def watch_add(interaction: discord.Interaction, query: str) -> None:
        text = normalize_query(query)
        if not text:
            await interaction.response.send_message("請輸入暱稱或 fingerprint。", ephemeral=True)
            return
        if len(bot.state.watch) >= MAX_WATCHED:
            await interaction.response.send_message(
                f"追蹤清單已達上限（{MAX_WATCHED} 個），請先移除不需要的 relay。",
                ephemeral=True,
            )
            return

        await interaction.response.defer(thinking=True)
        try:
            relays = await find_relays(text)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
            await interaction.followup.send(f"查詢失敗：{describe_error(exc)}")
            return

        if not relays:
            await interaction.followup.send(f"找不到符合 `{text}` 的 relay。")
            return
        if len(relays) > 1:
            await interaction.followup.send(
                f"找到多個符合的 relay，請改用 fingerprint 指定：\n{relay_list(relays)}"
            )
            return

        found = relays[0]
        fingerprint = found["fingerprint"]
        if fingerprint in bot.state.watch:
            await interaction.followup.send("這個 relay 已經在追蹤清單中。", embed=relay_embed(found))
            return

        bot.state.watch[fingerprint] = watch_record(found)
        save_state(bot.config.state_file, bot.state)
        await interaction.followup.send(
            "已加入追蹤清單，離線、恢復上線或標誌改變時會通知。",
            embed=relay_embed(found),
        )

    @watch.command(name="remove", description="把 relay 從追蹤清單移除")
    @app_commands.describe(query="暱稱或 fingerprint（可只輸入開頭幾碼）")
    async def watch_remove(interaction: discord.Interaction, query: str) -> None:
        text = normalize_query(query).upper()
        matches = [
            fingerprint
            for fingerprint, record in bot.state.watch.items()
            if text and (fingerprint.startswith(text) or record.get("nickname", "").upper() == text)
        ]

        if not matches:
            await interaction.response.send_message(
                "追蹤清單中沒有符合的 relay，可以用 `/watch list` 查看。", ephemeral=True
            )
            return
        if len(matches) > 1:
            await interaction.response.send_message(
                "有多個符合的 relay，請輸入更完整的 fingerprint。", ephemeral=True
            )
            return

        record = bot.state.watch.pop(matches[0])
        save_state(bot.config.state_file, bot.state)
        await interaction.response.send_message(
            f"已停止追蹤 **{record.get('nickname', 'Unnamed')}** `{matches[0]}`。"
        )

    @watch.command(name="list", description="顯示追蹤中的 relay")
    async def watch_list(interaction: discord.Interaction) -> None:
        if not bot.state.watch:
            await interaction.response.send_message(
                "追蹤清單是空的，可以用 `/watch add` 加入 relay。", ephemeral=True
            )
            return

        lines = [
            f"{'🟢' if record.get('running') else '🔴'} **{record.get('nickname', 'Unnamed')}** "
            f"`{fingerprint}`"
            for fingerprint, record in bot.state.watch.items()
        ]
        embed = discord.Embed(
            title=f"👀 追蹤中的 relay（{len(lines)}/{MAX_WATCHED}）",
            description="\n".join(lines),
            color=COLORS[INFO],
        )
        await interaction.response.send_message(embed=embed)

    tree.add_command(watch)

    @tree.error
    async def on_command_error(
        interaction: discord.Interaction,
        error: app_commands.AppCommandError,
    ) -> None:
        """指令執行失敗時回覆使用者。"""
        if isinstance(error, app_commands.CommandOnCooldown):
            message = f"指令冷卻中，請在 {error.retry_after:.0f} 秒後再試。"
        else:
            logging.error("Command failed", exc_info=error)
            message = "指令執行失敗，請查看機器人的日誌。"

        if interaction.response.is_done():
            await interaction.followup.send(message, ephemeral=True)
        else:
            await interaction.response.send_message(message, ephemeral=True)


# 程式進入點
def main() -> None:
    """主函數 - 啟動機器人。"""
    # 配置日誌記錄
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # 載入設定
    config = load_config()
    # 建立並運行機器人
    bot = ConsensusMonitor(config)
    bot.run(config.discord_token)


# 程式執行部分
if __name__ == "__main__":
    main()
