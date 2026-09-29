"""透過 Onionoo 查詢與追蹤個別 relay。"""

from typing import Any, Dict, List, Optional

import aiohttp

from events import CRITICAL, INFO, RECOVERY, WARNING, Event, change_lines, describe_flag


# Tor Project 官方的 relay 狀態 API
ONIONOO_URL = "https://onionoo.torproject.org/details"
# relay 在 Tor Metrics 上的詳細頁面
METRICS_URL = "https://metrics.torproject.org/rs.html#details/"

# 只要求會用到的欄位，減少傳輸量
FIELDS = ",".join(
    [
        "nickname",
        "fingerprint",
        "running",
        "flags",
        "country_name",
        "as_name",
        "or_addresses",
        "first_seen",
        "last_seen",
        "last_restarted",
        "version",
        "recommended_version",
        "consensus_weight",
        "observed_bandwidth",
        "guard_probability",
        "middle_probability",
        "exit_probability",
        "contact",
    ]
)

HTTP_HEADERS = {"User-Agent": "Shallot/2.0 (+https://github.com/su-nz/Shallot)"}

# 追蹤清單的數量上限，避免每次檢查送出過多請求
MAX_WATCHED = 25

# 失去這些標誌會直接影響 relay 能承擔的角色
IMPORTANT_FLAGS = {"Exit", "Guard", "HSDir", "Stable", "Fast", "Valid"}


async def query(
    session: aiohttp.ClientSession,
    params: Dict[str, str],
    timeout_seconds: int,
) -> List[Dict[str, Any]]:
    """向 Onionoo 發出查詢，回傳 relay 列表。"""
    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    request_params = {**params, "fields": FIELDS}
    async with session.get(
        ONIONOO_URL, params=request_params, headers=HTTP_HEADERS, timeout=timeout
    ) as response:
        response.raise_for_status()
        data = await response.json(content_type=None)
    return data.get("relays", [])


async def search_relays(
    session: aiohttp.ClientSession,
    text: str,
    timeout_seconds: int,
    limit: int = 5,
) -> List[Dict[str, Any]]:
    """以暱稱、fingerprint 或 IP 搜尋 relay。"""
    return await query(session, {"search": text, "limit": str(limit)}, timeout_seconds)


async def lookup_relay(
    session: aiohttp.ClientSession,
    fingerprint: str,
    timeout_seconds: int,
) -> Optional[Dict[str, Any]]:
    """以完整 fingerprint 查詢單一 relay，找不到時回傳 None。"""
    relays = await query(session, {"lookup": fingerprint}, timeout_seconds)
    return relays[0] if relays else None


def watch_record(relay: Dict[str, Any]) -> Dict[str, Any]:
    """取出追蹤時需要比對的欄位。"""
    return {
        "nickname": relay.get("nickname", "Unnamed"),
        "found": True,
        "running": bool(relay.get("running")),
        "flags": sorted(relay.get("flags", [])),
        "recommended_version": relay.get("recommended_version"),
        "version": relay.get("version"),
    }


def diff_relay(
    fingerprint: str,
    old: Dict[str, Any],
    relay: Optional[Dict[str, Any]],
) -> List[Event]:
    """比較追蹤中的 relay 與上次記錄的差異。

    Args:
        fingerprint: relay 的 fingerprint
        old: 上次記錄的狀態
        relay: Onionoo 目前回傳的資料，None 表示查不到

    Returns:
        需要發送的事件列表
    """
    name = old.get("nickname", "Unnamed")
    label = f"{name} ({fingerprint[:8]})"
    anchor = METRICS_URL + fingerprint

    if relay is None:
        if not old.get("found", True):
            return []
        return [
            Event(
                category="watch",
                severity=WARNING,
                title=f"{label} 已從 relay 清單中消失",
                description="Onionoo 查不到這個 relay，通常代表它已經離線超過一週。",
                anchor=anchor,
            )
        ]

    new = watch_record(relay)
    events: List[Event] = []

    if old.get("running") and not new["running"]:
        last_seen = relay.get("last_seen", "未知")
        events.append(
            Event(
                category="watch",
                severity=CRITICAL,
                title=f"{label} 離線了",
                description=f"這個 relay 已不在 consensus 的 Running 清單中。\n最後出現時間：{last_seen} UTC",
                anchor=anchor,
            )
        )
    elif not old.get("running") and new["running"]:
        events.append(
            Event(
                category="watch",
                severity=RECOVERY,
                title=f"{label} 恢復上線",
                description="這個 relay 重新出現在 consensus 的 Running 清單中。",
                anchor=anchor,
            )
        )

    # 離線時 Running 等標誌一定會消失，不需要重複通知
    if old.get("running") and new["running"]:
        added = sorted(set(new["flags"]) - set(old.get("flags", [])))
        removed = sorted(set(old.get("flags", [])) - set(new["flags"]))
        if added or removed:
            serious = bool(IMPORTANT_FLAGS & set(removed)) or "BadExit" in added
            events.append(
                Event(
                    category="watch",
                    severity=WARNING if serious else INFO,
                    title=f"{label} 的標誌變更",
                    description=change_lines(added, removed, describe_flag),
                    anchor=anchor,
                )
            )

    if old.get("recommended_version") and new["recommended_version"] is False:
        events.append(
            Event(
                category="watch",
                severity=WARNING,
                title=f"{label} 的 Tor 版本已不在建議清單",
                description=f"目前版本：`{new['version']}`，請安排升級。",
                anchor=anchor,
            )
        )

    return events
