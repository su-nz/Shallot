"""監控狀態的保存與還原，讓機器人重啟後不會遺失基準。"""

import json
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from consensus import Snapshot


# 通知記錄保留的筆數
MAX_HISTORY = 100


# 需要跨重啟保存的狀態
@dataclass
class State:
    snapshot: Optional[Snapshot] = None  # 上一次的快照
    etag: Optional[str] = None  # 上一次抓取頁面得到的 ETag
    issues: Dict[str, Dict[str, Any]] = field(default_factory=dict)  # 已通知過的異常狀態
    watch: Dict[str, Dict[str, Any]] = field(default_factory=dict)  # 追蹤中的 relay（fingerprint -> 狀態）
    history: List[Dict[str, Any]] = field(default_factory=list)  # 最近發出的通知
    last_summary_date: Optional[str] = None  # 上次發送每日摘要的日期


def load_state(path: str) -> State:
    """從檔案載入狀態，檔案不存在或損毀時回傳全新的狀態。"""
    if not os.path.exists(path):
        return State()

    try:
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
        snapshot = data.get("snapshot")
        return State(
            snapshot=Snapshot.from_dict(snapshot) if snapshot else None,
            etag=data.get("etag"),
            issues=data.get("issues") or {},
            watch=data.get("watch") or {},
            history=data.get("history") or [],
            last_summary_date=data.get("last_summary_date"),
        )
    except (OSError, ValueError, TypeError, AttributeError):
        logging.exception("Could not load state file %s, starting fresh", path)
        return State()


def save_state(path: str, state: State) -> None:
    """把狀態寫入檔案。先寫到暫存檔再取代，避免中途當機留下損毀的檔案。"""
    data = {
        "snapshot": state.snapshot.to_dict() if state.snapshot else None,
        "etag": state.etag,
        "issues": state.issues,
        "watch": state.watch,
        "history": state.history[-MAX_HISTORY:],
        "last_summary_date": state.last_summary_date,
    }
    temporary_path = f"{path}.tmp"
    with open(temporary_path, "w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)
    os.replace(temporary_path, path)
