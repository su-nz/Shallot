"""把快照轉換成值得通知的事件。

通知分成兩種：
- 異常狀態（Issue）：持續存在的問題，例如缺少簽章。出現時通知一次，解除時再通知一次。
- 變更（diff）：兩次快照之間的差異，例如 known-flags 或建議版本改變。
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Sequence, Tuple

from consensus import Snapshot, parse_time


# 嚴重程度
INFO = "info"
WARNING = "warning"
CRITICAL = "critical"
RECOVERY = "recovery"

# 監控類別與顯示名稱
CATEGORIES: Dict[str, str] = {
    "flags": "known-flags",
    "freshness": "Consensus 更新狀態",
    "signatures": "Consensus 簽章",
    "votes": "Authority 投票",
    "bwauth": "頻寬測量",
    "keys": "Authority 金鑰",
    "clock": "Authority 時鐘",
    "relays": "Relay 數量",
    "versions": "Tor 版本",
    "params": "Consensus 參數",
    "watch": "Relay 追蹤",
}

# 類別對應到頁面上的區段錨點
ANCHORS: Dict[str, str] = {
    "flags": "knownflags",
    "freshness": "validafter",
    "signatures": "signatures",
    "votes": "signatures",
    "bwauth": "bwauthstatus",
    "keys": "authoritykeys",
    "clock": "authorityclocks",
    "relays": "numberofrelays",
    "versions": "recommendedversions",
    "params": "consensusparams",
}

# 各標誌的意義，讓通知不需要另外查資料就能看懂
FLAG_DESCRIPTIONS: Dict[str, str] = {
    "Authority": "目錄權威伺服器",
    "BadExit": "被判定為不可信任的出口節點",
    "Exit": "適合作為出口節點",
    "Fast": "頻寬足以承載高流量線路",
    "Guard": "適合作為入口（Guard）節點",
    "HSDir": "可儲存 onion service 描述檔",
    "MiddleOnly": "只能作為中繼節點使用",
    "NoEdConsensus": "Ed25519 金鑰未取得共識",
    "Running": "目前可連線",
    "Stable": "適合長時間連線",
    "StaleDesc": "描述檔過舊，應重新發布",
    "Sybil": "疑似 Sybil 攻擊的節點",
    "V2Dir": "支援 v2 以上的目錄協定",
    "Valid": "已通過驗證",
    "ReachableIPv6": "authority 可透過 IPv6 連上",
    "NoIPv6Consensus": "IPv6 位址未取得共識",
    "FallbackDir": "屬於 fallback 目錄",
    "Unmeasured": "尚未有足夠的頻寬測量",
    "DescriptorMismatch": "各 authority 看到的描述檔不一致",
}

# consensus 每小時產生一次，超過這個時數沒更新就先發出警告
DELAYED_CONSENSUS_HOURS = 2
# 至少要有這麼多個 authority 提供測量值，consensus 才會採用測量頻寬
MIN_BWAUTH_COUNT = 3
# 金鑰剩餘天數低於此值時，嚴重程度升為 critical
KEY_CRITICAL_DAYS = 3


# 各項檢查的門檻值
@dataclass
class Thresholds:
    stale_consensus_hours: int = 3  # consensus 多久沒更新視為過期
    key_expiry_warn_days: List[int] = field(default_factory=lambda: [14, 7, 3, 1])  # 金鑰到期前幾天提醒
    clock_skew_warn_seconds: float = 5.0  # 時鐘偏移超過幾秒提醒
    relay_change_warn_percent: float = 5.0  # Running relay 數變動超過幾 % 提醒


# 持續存在的異常狀態
@dataclass
class Issue:
    key: str  # 唯一識別，用來判斷是否已通知過
    category: str
    severity: str
    title: str
    detail: str
    level: int = 1  # 惡化程度，數字變大時會再通知一次


# 一則要發送的通知
@dataclass
class Event:
    category: str
    severity: str
    title: str
    description: str = ""
    fields: List[Tuple[str, str]] = field(default_factory=list)  # (欄位名稱, 內容)
    anchor: Optional[str] = None  # 對應的頁面區段

    def __post_init__(self) -> None:
        if self.anchor is None:
            self.anchor = ANCHORS.get(self.category)


def discord_time(moment: datetime, style: str = "f") -> str:
    """產生 Discord 時間標記，會依每位使用者的時區顯示。"""
    return f"<t:{int(moment.timestamp())}:{style}>"


def format_duration(delta: timedelta) -> str:
    """把時間長度轉成易讀的文字。"""
    minutes = max(0, int(delta.total_seconds() // 60))
    days, minutes = divmod(minutes, 24 * 60)
    hours, minutes = divmod(minutes, 60)
    if days:
        return f"{days} 天 {hours} 小時"
    if hours:
        return f"{hours} 小時 {minutes} 分鐘"
    return f"{minutes} 分鐘"


def describe_flag(flag: str) -> str:
    """標誌名稱加上說明。"""
    description = FLAG_DESCRIPTIONS.get(flag)
    return f"`{flag}` — {description}" if description else f"`{flag}`"


def change_lines(added: Sequence[str], removed: Sequence[str], describe=None) -> str:
    """把新增與移除的項目排成多行文字。"""
    describe = describe or (lambda item: f"`{item}`")
    lines = [f"➕ {describe(item)}" for item in added]
    lines += [f"➖ {describe(item)}" for item in removed]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 異常狀態
# ---------------------------------------------------------------------------


def freshness_issues(snapshot: Snapshot, now: datetime, thresholds: Thresholds) -> List[Issue]:
    """檢查 consensus 是否太久沒有更新。"""
    valid_after = snapshot.valid_after_time()
    if valid_after is None:
        return []

    age_hours = (now - valid_after).total_seconds() / 3600
    published = f"最後一份 consensus 發布於 {discord_time(valid_after)}（{discord_time(valid_after, 'R')}）。"

    if age_hours >= thresholds.stale_consensus_hours:
        return [
            Issue(
                key="freshness",
                category="freshness",
                severity=CRITICAL,
                title="Consensus 已過期",
                detail=published + "\n各 authority 沒有產生新的 consensus，client 可能無法正常建立線路。",
                level=2,
            )
        ]
    if age_hours >= DELAYED_CONSENSUS_HOURS:
        return [
            Issue(
                key="freshness",
                category="freshness",
                severity=WARNING,
                title="Consensus 延遲更新",
                detail=published + "\n正常情況下每小時會產生一份新的 consensus。",
                level=1,
            )
        ]
    return []


def signature_issues(snapshot: Snapshot) -> List[Issue]:
    """檢查是否有 authority 沒有簽署 consensus。"""
    issues: List[Issue] = []
    for authority, problem in snapshot.signatures.items():
        if not problem:
            continue
        stuck_at = re.search(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", problem)
        stuck_time = parse_time(stuck_at.group(1)) if stuck_at else None
        if stuck_time:
            detail = f"該 authority 提供的 consensus 停留在 {discord_time(stuck_time)}。"
        else:
            detail = problem
        issues.append(
            Issue(
                key=f"signature:{authority}",
                category="signatures",
                severity=WARNING,
                title=f"{authority} 沒有簽署 consensus",
                detail=detail,
            )
        )

    total = len(snapshot.signatures)
    signed = total - len(issues)
    required = total // 2 + 1
    if total and signed <= required:
        issues.append(
            Issue(
                key="signature:quorum",
                category="signatures",
                severity=CRITICAL,
                title="Consensus 簽章數接近下限",
                detail=(
                    f"目前只有 **{signed}/{total}** 個 authority 簽署，"
                    f"至少需要 {required} 個才能產生有效的 consensus。"
                ),
            )
        )
    return issues


def vote_issues(snapshot: Snapshot) -> List[Issue]:
    """檢查是否有 authority 的投票沒有出現在頁面上。"""
    return [
        Issue(
            key=f"vote:{authority}",
            category="votes",
            severity=WARNING,
            title=f"沒有取得 {authority} 的投票",
            detail="該 authority 可能離線，或沒有參與這一輪投票。",
        )
        for authority in snapshot.signatures
        if authority not in snapshot.known_flags
    ]


def bwauth_issues(snapshot: Snapshot) -> List[Issue]:
    """檢查頻寬掃描器是否正常提供測量值。"""
    issues = [
        Issue(
            key=f"bwauth:{authority}",
            category="bwauth",
            severity=WARNING,
            title=f"{authority} 的投票缺少頻寬測量值",
            detail="該 authority 的頻寬掃描器（bwauth）可能停止運作。",
        )
        for authority, measured in snapshot.bwauth.items()
        if measured is None
    ]

    working = len(snapshot.bwauth) - len(issues)
    if snapshot.bwauth and working < MIN_BWAUTH_COUNT:
        issues.append(
            Issue(
                key="bwauth:quorum",
                category="bwauth",
                severity=CRITICAL,
                title="頻寬測量來源不足",
                detail=(
                    f"目前只有 **{working}** 個 authority 提供頻寬測量值，"
                    f"少於 {MIN_BWAUTH_COUNT} 個時 consensus 無法採用測量頻寬。"
                ),
            )
        )
    return issues


def key_issues(snapshot: Snapshot, now: datetime, thresholds: Thresholds) -> List[Issue]:
    """檢查 authority 的簽署金鑰是否即將到期。"""
    # 由大到小排列，越接近到期 level 越高
    warn_days = sorted(set(thresholds.key_expiry_warn_days), reverse=True)
    issues: List[Issue] = []

    for authority, expiry_text in snapshot.key_expiry.items():
        expiry = parse_time(expiry_text)
        if expiry is None:
            continue
        remaining = expiry - now
        when = f"到期時間：{discord_time(expiry)}（{discord_time(expiry, 'R')}）"

        if remaining <= timedelta(0):
            issues.append(
                Issue(
                    key=f"key:{authority}",
                    category="keys",
                    severity=CRITICAL,
                    title=f"{authority} 的簽署金鑰已過期",
                    detail=when + "\n在更新金鑰之前，該 authority 的投票與簽章不會被接受。",
                    level=len(warn_days) + 1,
                )
            )
            continue

        # 找出已經跨過的最小門檻
        reached = [days for days in warn_days if remaining <= timedelta(days=days)]
        if not reached:
            continue
        days = reached[-1]
        issues.append(
            Issue(
                key=f"key:{authority}",
                category="keys",
                severity=CRITICAL if days <= KEY_CRITICAL_DAYS else WARNING,
                title=f"{authority} 的簽署金鑰將在 {days} 天內到期",
                detail=when,
                level=warn_days.index(days) + 1,
            )
        )
    return issues


def clock_issues(snapshot: Snapshot, thresholds: Thresholds) -> List[Issue]:
    """檢查 authority 的時鐘偏移是否過大。"""
    return [
        Issue(
            key=f"clock:{authority}",
            category="clock",
            severity=WARNING,
            title=f"{authority} 的時鐘偏移 {skew:+.1f} 秒",
            detail=f"超過 {thresholds.clock_skew_warn_seconds:g} 秒的門檻，可能影響投票時序。",
        )
        for authority, skew in snapshot.clock_skew.items()
        if abs(skew) > thresholds.clock_skew_warn_seconds
    ]


def find_issues(snapshot: Snapshot, now: datetime, thresholds: Thresholds) -> List[Issue]:
    """找出快照中目前存在的所有異常狀態。"""
    return (
        freshness_issues(snapshot, now, thresholds)
        + signature_issues(snapshot)
        + vote_issues(snapshot)
        + bwauth_issues(snapshot)
        + key_issues(snapshot, now, thresholds)
        + clock_issues(snapshot, thresholds)
    )


def update_issues(
    active: Dict[str, Dict[str, Any]],
    issues: Sequence[Issue],
    now: datetime,
) -> List[Event]:
    """比對已通知過的異常狀態，只回傳新出現、惡化或已解除的部分。

    Args:
        active: 已通知過的異常狀態，會被就地更新
        issues: 目前存在的異常狀態
        now: 目前時間

    Returns:
        需要發送的事件列表
    """
    events: List[Event] = []
    current = {issue.key: issue for issue in issues}

    for key, issue in current.items():
        known = active.get(key)
        if known is None or issue.level > known["level"]:
            events.append(
                Event(
                    category=issue.category,
                    severity=issue.severity,
                    title=issue.title,
                    description=issue.detail,
                )
            )
        active[key] = {
            "level": issue.level,
            "title": issue.title,
            "category": issue.category,
            # 惡化時保留最初發生的時間
            "since": known["since"] if known else now.isoformat(),
        }

    for key in [key for key in active if key not in current]:
        resolved = active.pop(key)
        description = ""
        try:
            since = datetime.fromisoformat(resolved["since"])
            description = f"異常持續了 {format_duration(now - since)}。"
        except (KeyError, ValueError):
            pass
        events.append(
            Event(
                category=resolved.get("category", "flags"),
                severity=RECOVERY,
                title=f"已恢復：{resolved['title']}",
                description=description,
            )
        )

    return events


# ---------------------------------------------------------------------------
# 快照之間的變更
# ---------------------------------------------------------------------------


def flag_events(old: Snapshot, new: Snapshot) -> List[Event]:
    """比較 known-flags，變更內容相同的來源會合併成一個欄位。"""
    groups: Dict[Tuple[Tuple[str, ...], Tuple[str, ...]], List[str]] = {}
    for source in new.known_flags:
        if source not in old.known_flags:
            continue
        added = tuple(sorted(set(new.known_flags[source]) - set(old.known_flags[source])))
        removed = tuple(sorted(set(old.known_flags[source]) - set(new.known_flags[source])))
        if added or removed:
            groups.setdefault((added, removed), []).append(source)

    if not groups:
        return []

    fields = [
        ("、".join(sources), change_lines(added, removed, describe_flag))
        for (added, removed), sources in groups.items()
    ]
    changed = [source for sources in groups.values() for source in sources]
    consensus_changed = "consensus" in changed

    description = f"{len(changed)} 個來源的 known-flags 清單有變動。"
    if consensus_changed:
        description += "\n**consensus 本身採用的標誌也改變了**，會影響所有 client 與 relay。"
    else:
        description += "\n目前只有個別 authority 的投票改變，consensus 採用的標誌不變。"

    return [
        Event(
            category="flags",
            severity=WARNING if consensus_changed else INFO,
            title="known-flags 變更",
            description=description,
            fields=fields,
        )
    ]


def relay_count_events(old: Snapshot, new: Snapshot, thresholds: Thresholds) -> List[Event]:
    """比較 consensus 中 Running relay 的數量。"""
    before = old.relays_running.get("consensus")
    after = new.relays_running.get("consensus")
    if not before or after is None:
        return []

    percent = (after - before) / before * 100
    if abs(percent) < thresholds.relay_change_warn_percent:
        return []

    direction = "增加" if percent > 0 else "減少"
    return [
        Event(
            category="relays",
            severity=WARNING,
            title=f"Running relay 數量大幅{direction}",
            description=f"**{before:,}** → **{after:,}**（{percent:+.1f}%）",
        )
    ]


def version_events(old: Snapshot, new: Snapshot) -> List[Event]:
    """比較建議版本、authority 版本與 consensus method。"""
    events: List[Event] = []

    fields: List[Tuple[str, str]] = []
    for label, before, after in (
        ("Client", old.client_versions, new.client_versions),
        ("Relay", old.server_versions, new.server_versions),
    ):
        if not before or not after:
            continue
        added = [version for version in after if version not in before]
        removed = [version for version in before if version not in after]
        if added or removed:
            fields.append((label, change_lines(added, removed)))
    if fields:
        events.append(
            Event(
                category="versions",
                severity=INFO,
                title="建議的 Tor 版本變更",
                description="不在建議清單內的版本會被標示為過時，relay 營運者應安排升級。",
                fields=fields,
            )
        )

    upgrades = [
        f"**{authority}**：`{old.authority_versions[authority]}` → `{version}`"
        for authority, version in new.authority_versions.items()
        if authority in old.authority_versions and old.authority_versions[authority] != version
    ]
    if upgrades:
        events.append(
            Event(
                category="versions",
                severity=INFO,
                title="Authority 的 Tor 版本變更",
                description="\n".join(upgrades),
                anchor="authorityversions",
            )
        )

    if old.consensus_method and new.consensus_method and old.consensus_method != new.consensus_method:
        events.append(
            Event(
                category="versions",
                severity=INFO,
                title="Consensus method 變更",
                description=f"`{old.consensus_method}` → `{new.consensus_method}`",
                anchor="consensusmethods",
            )
        )

    return events


def param_events(old: Snapshot, new: Snapshot) -> List[Event]:
    """比較 consensus 參數。"""
    if not old.params or not new.params:
        return []

    lines = [
        f"➕ `{name}` = `{value}`"
        for name, value in new.params.items()
        if name not in old.params
    ]
    lines += [
        f"➖ `{name}`（原本是 `{value}`）"
        for name, value in old.params.items()
        if name not in new.params
    ]
    lines += [
        f"✏️ `{name}`：`{old.params[name]}` → `{value}`"
        for name, value in new.params.items()
        if name in old.params and old.params[name] != value
    ]
    if not lines:
        return []

    return [
        Event(
            category="params",
            severity=INFO,
            title="Consensus 參數變更",
            description="\n".join(lines),
        )
    ]


def key_renewal_events(old: Snapshot, new: Snapshot) -> List[Event]:
    """偵測 authority 更新了簽署金鑰。"""
    events: List[Event] = []
    for authority, expiry_text in new.key_expiry.items():
        before = parse_time(old.key_expiry.get(authority))
        after = parse_time(expiry_text)
        if before and after and after > before:
            events.append(
                Event(
                    category="keys",
                    severity=INFO,
                    title=f"{authority} 已更新簽署金鑰",
                    description=f"新的到期時間：{discord_time(after)}（{discord_time(after, 'R')}）",
                )
            )
    return events


def diff_snapshots(old: Snapshot, new: Snapshot, thresholds: Thresholds) -> List[Event]:
    """比較新舊快照，回傳所有變更事件。"""
    return (
        flag_events(old, new)
        + relay_count_events(old, new, thresholds)
        + version_events(old, new)
        + param_events(old, new)
        + key_renewal_events(old, new)
    )
