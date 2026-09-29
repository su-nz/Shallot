"""把事件與快照排版成 Discord embed。"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

import discord

from consensus import URL, Snapshot, parse_time
from events import (
    CATEGORIES,
    CRITICAL,
    INFO,
    RECOVERY,
    WARNING,
    Event,
    Issue,
    describe_flag,
    discord_time,
)
from relays import METRICS_URL


# 嚴重程度對應的顏色與圖示
COLORS: Dict[str, int] = {
    INFO: 0x3498DB,
    WARNING: 0xF1C40F,
    CRITICAL: 0xE74C3C,
    RECOVERY: 0x2ECC71,
}
ICONS: Dict[str, str] = {
    INFO: "ℹ️",
    WARNING: "⚠️",
    CRITICAL: "🚨",
    RECOVERY: "✅",
}
SEVERITY_NAMES: Dict[str, str] = {
    INFO: "資訊",
    WARNING: "警告",
    CRITICAL: "嚴重",
    RECOVERY: "恢復",
}

# Discord 對 embed 的長度限制
MAX_TITLE = 256
MAX_DESCRIPTION = 4096
MAX_FIELD_VALUE = 1024
MAX_FIELDS = 25
MAX_EMBEDS_PER_MESSAGE = 10
MAX_MESSAGE_CHARACTERS = 6000
MAX_TEXT_MESSAGE = 2000


def clip(text: str, limit: int) -> str:
    """超過長度限制時截斷並加上省略符號。"""
    return text if len(text) <= limit else text[: limit - 1] + "…"


def event_link(event: Event) -> str:
    """事件對應的網頁連結。"""
    if event.anchor and event.anchor.startswith("http"):
        return event.anchor
    return f"{URL}#{event.anchor}" if event.anchor else URL


def consensus_footer(snapshot: Optional[Snapshot]) -> str:
    """頁尾顯示資料是根據哪一份 consensus。"""
    if snapshot and snapshot.valid_after:
        return f"Consensus {snapshot.valid_after[:16]} UTC"
    return "Shallot"


def event_embed(event: Event, snapshot: Optional[Snapshot] = None) -> discord.Embed:
    """把單一事件轉成 embed。"""
    embed = discord.Embed(
        title=clip(f"{ICONS[event.severity]} {event.title}", MAX_TITLE),
        description=clip(event.description, MAX_DESCRIPTION) or None,
        color=COLORS[event.severity],
        url=event_link(event),
        timestamp=datetime.now(timezone.utc),
    )
    for name, value in event.fields[:MAX_FIELDS]:
        embed.add_field(name=clip(name, MAX_TITLE), value=clip(value, MAX_FIELD_VALUE), inline=False)

    category = CATEGORIES.get(event.category, event.category)
    embed.set_footer(text=f"{SEVERITY_NAMES[event.severity]} · {category} · {consensus_footer(snapshot)}")
    return embed


def issue_lines(issues: Sequence[Issue]) -> str:
    """把目前的異常狀態列成清單，嚴重的排在前面。"""
    if not issues:
        return "✅ 一切正常"
    ordered = sorted(issues, key=lambda issue: issue.severity != CRITICAL)
    return "\n".join(f"{ICONS[issue.severity]} {issue.title}" for issue in ordered)


def overall_color(issues: Sequence[Issue]) -> int:
    """依目前最嚴重的異常狀態決定顏色。"""
    if any(issue.severity == CRITICAL for issue in issues):
        return COLORS[CRITICAL]
    return COLORS[WARNING] if issues else COLORS[RECOVERY]


def status_embed(
    snapshot: Snapshot,
    issues: Sequence[Issue],
    title: str = "📊 Tor Consensus 狀態",
    last_check: Optional[datetime] = None,
    next_check: Optional[datetime] = None,
) -> discord.Embed:
    """目前狀態的總覽。"""
    embed = discord.Embed(
        title=title,
        color=overall_color(issues),
        url=URL,
        timestamp=datetime.now(timezone.utc),
    )

    valid_after = snapshot.valid_after_time()
    if valid_after:
        embed.add_field(
            name="Consensus 發布時間",
            value=f"{discord_time(valid_after)}\n{discord_time(valid_after, 'R')}",
            inline=True,
        )

    if snapshot.signatures:
        signed = sum(1 for problem in snapshot.signatures.values() if not problem)
        embed.add_field(name="簽章", value=f"{signed} / {len(snapshot.signatures)}", inline=True)

    running = snapshot.relays_running.get("consensus")
    if running is not None:
        embed.add_field(name="Running relay", value=f"{running:,}", inline=True)

    if snapshot.bwauth:
        working = sum(1 for measured in snapshot.bwauth.values() if measured is not None)
        embed.add_field(name="頻寬測量來源", value=f"{working} / {len(snapshot.bwauth)}", inline=True)

    if snapshot.fallback_dirs:
        embed.add_field(
            name="Fallback 目錄",
            value=f"{snapshot.fallback_dirs.get('Running', 0)} 個運作中",
            inline=True,
        )

    # 最快到期的金鑰
    expiries = [
        (expiry, authority)
        for authority, text in snapshot.key_expiry.items()
        if (expiry := parse_time(text)) is not None
    ]
    if expiries:
        expiry, authority = min(expiries)
        embed.add_field(
            name="最快到期的金鑰",
            value=f"{authority} {discord_time(expiry, 'R')}",
            inline=True,
        )

    if snapshot.server_versions:
        embed.add_field(
            name="建議的 relay 版本",
            value=clip(", ".join(f"`{version}`" for version in snapshot.server_versions), MAX_FIELD_VALUE),
            inline=False,
        )

    embed.add_field(name="目前異常", value=clip(issue_lines(issues), MAX_FIELD_VALUE), inline=False)

    checks = []
    if last_check:
        checks.append(f"上次檢查 {discord_time(last_check, 'R')}")
    if next_check:
        checks.append(f"下次檢查 {discord_time(next_check, 'R')}")
    if checks:
        embed.add_field(name="檢查時間", value=" · ".join(checks), inline=False)

    embed.set_footer(text=consensus_footer(snapshot))
    return embed


def flags_embed(snapshot: Snapshot) -> discord.Embed:
    """known-flags 對照：consensus 採用的標誌，以及各 authority 與它的差異。"""
    consensus_flags = snapshot.known_flags.get("consensus", [])
    embed = discord.Embed(
        title="🚩 Known flags",
        description="consensus 採用的標誌，以及各 authority 的投票與它的差異。",
        color=COLORS[INFO],
        url=f"{URL}#knownflags",
    )

    if consensus_flags:
        embed.add_field(
            name=f"Consensus（{len(consensus_flags)} 個）",
            value=clip("\n".join(describe_flag(flag) for flag in consensus_flags), MAX_FIELD_VALUE),
            inline=False,
        )

    # 有些標誌是產生 consensus 時才加上的，沒有任何 authority 會投票
    voted = {
        flag
        for authority, flags in snapshot.known_flags.items()
        if authority != "consensus"
        for flag in flags
    }
    consensus_only = sorted(set(consensus_flags) - voted)
    if consensus_only and voted:
        embed.add_field(
            name="只出現在 consensus",
            value=" ".join(f"`{flag}`" for flag in consensus_only),
            inline=False,
        )

    for authority, flags in snapshot.known_flags.items():
        if authority == "consensus":
            continue
        missing = sorted(set(consensus_flags) - set(flags) - set(consensus_only))
        extra = sorted(set(flags) - set(consensus_flags))
        lines = []
        if missing:
            lines.append("未投票：" + " ".join(f"`{flag}`" for flag in missing))
        if extra:
            lines.append("額外：" + " ".join(f"`{flag}`" for flag in extra))
        embed.add_field(
            name=f"{authority}（{len(flags)} 個）",
            value=clip("\n".join(lines) or "與 consensus 相同", MAX_FIELD_VALUE),
            inline=True,
        )

    embed.set_footer(text=consensus_footer(snapshot))
    return embed


def authorities_embed(snapshot: Snapshot) -> discord.Embed:
    """每個 authority 的詳細狀態。"""
    embed = discord.Embed(
        title="🏛️ Directory Authorities",
        color=COLORS[INFO],
        url=f"{URL}#signatures",
    )

    for authority, problem in snapshot.signatures.items():
        lines = ["簽章 " + ("❌ 缺少" if problem else "✅")]

        if authority not in snapshot.known_flags:
            lines.append("投票 ❌ 未取得")

        if authority in snapshot.bwauth:
            measured = snapshot.bwauth[authority]
            lines.append("頻寬測量 " + ("❌ 缺少" if measured is None else f"✅ {measured:,}"))
        else:
            lines.append("頻寬測量 —")

        if authority in snapshot.clock_skew:
            lines.append(f"時鐘 {snapshot.clock_skew[authority]:+.2f}s")

        expiry = parse_time(snapshot.key_expiry.get(authority))
        if expiry:
            lines.append(f"金鑰到期 {discord_time(expiry, 'R')}")

        if authority in snapshot.authority_versions:
            lines.append(f"版本 `{snapshot.authority_versions[authority]}`")

        embed.add_field(name=authority, value="\n".join(lines), inline=True)

    embed.set_footer(text=consensus_footer(snapshot))
    return embed


def format_bandwidth(bytes_per_second: Optional[int]) -> str:
    """把頻寬轉成易讀的單位。"""
    if not bytes_per_second:
        return "—"
    megabits = bytes_per_second * 8 / 1_000_000
    return f"{megabits:,.1f} Mbit/s"


def relay_embed(relay: Dict[str, Any]) -> discord.Embed:
    """單一 relay 的詳細資料。"""
    fingerprint = relay.get("fingerprint", "")
    running = bool(relay.get("running"))
    embed = discord.Embed(
        title=clip(f"{'🟢' if running else '🔴'} {relay.get('nickname', 'Unnamed')}", MAX_TITLE),
        description=f"`{fingerprint}`",
        color=COLORS[RECOVERY] if running else COLORS[CRITICAL],
        url=METRICS_URL + fingerprint,
    )

    embed.add_field(name="狀態", value="運作中" if running else "離線", inline=True)
    location = relay.get("country_name") or "未知"
    if relay.get("as_name"):
        location += f"\n{relay['as_name']}"
    embed.add_field(name="位置", value=clip(location, MAX_FIELD_VALUE), inline=True)

    version = relay.get("version") or "未知"
    if relay.get("recommended_version") is False:
        version += " ⚠️ 非建議版本"
    embed.add_field(name="Tor 版本", value=version, inline=True)

    flags = relay.get("flags", [])
    embed.add_field(
        name="標誌",
        value=clip(" ".join(f"`{flag}`" for flag in flags) or "（無）", MAX_FIELD_VALUE),
        inline=False,
    )

    embed.add_field(name="觀測頻寬", value=format_bandwidth(relay.get("observed_bandwidth")), inline=True)
    weight = relay.get("consensus_weight")
    embed.add_field(name="Consensus 權重", value=f"{weight:,}" if weight else "—", inline=True)

    probabilities = [
        f"{label} {relay[key] * 100:.4f}%"
        for label, key in (
            ("Guard", "guard_probability"),
            ("Middle", "middle_probability"),
            ("Exit", "exit_probability"),
        )
        if relay.get(key)
    ]
    embed.add_field(name="被選中的機率", value="\n".join(probabilities) or "—", inline=True)

    times = []
    for label, key in (("首次出現", "first_seen"), ("最後出現", "last_seen"), ("上次重啟", "last_restarted")):
        moment = parse_time(relay.get(key))
        if moment:
            times.append(f"{label} {discord_time(moment, 'R')}")
    if times:
        embed.add_field(name="時間", value="\n".join(times), inline=False)

    return embed


def history_embed(history: Sequence[Dict[str, Any]], count: int) -> discord.Embed:
    """最近發出的通知。"""
    embed = discord.Embed(title="🕘 最近的通知", color=COLORS[INFO])
    recent = list(history)[-count:][::-1]
    if not recent:
        embed.description = "目前還沒有任何通知記錄。"
        return embed

    lines = []
    for entry in recent:
        icon = ICONS.get(entry.get("severity", INFO), "•")
        line = f"{icon} **{entry.get('title', '')}**"
        try:
            moment = datetime.fromisoformat(entry["time"])
            line += f" — {discord_time(moment, 'R')}"
        except (KeyError, ValueError):
            pass
        lines.append(line)
    embed.description = clip("\n".join(lines), MAX_DESCRIPTION)
    return embed


def batch_embeds(embeds: Sequence[discord.Embed]) -> List[List[discord.Embed]]:
    """依 Discord 的限制把多個 embed 分成數則訊息。"""
    batches: List[List[discord.Embed]] = []
    current: List[discord.Embed] = []
    characters = 0
    for embed in embeds:
        size = len(embed)
        full = len(current) >= MAX_EMBEDS_PER_MESSAGE or characters + size > MAX_MESSAGE_CHARACTERS
        if current and full:
            batches.append(current)
            current, characters = [], 0
        current.append(embed)
        characters += size
    if current:
        batches.append(current)
    return batches


def embed_to_text(embed: discord.Embed) -> str:
    """把 embed 轉成純文字，供機器人沒有「嵌入連結」權限時使用。"""
    lines = [f"**{embed.title}**"] if embed.title else []
    if embed.description:
        lines.append(embed.description)
    for embed_field in embed.fields:
        lines.append(f"__{embed_field.name}__")
        lines.append(str(embed_field.value))
    return clip("\n".join(lines), MAX_TEXT_MESSAGE)
