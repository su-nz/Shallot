"""Tor consensus-health 頁面的抓取與解析。

整個頁面約 16MB，但監控需要的摘要區段都在最前面約 100KB，
後面全部是逐一列出 relay 的大表格，所以抓取時讀到 relay 清單就中止。
"""

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import aiohttp
from bs4 import BeautifulSoup


# Tor consensus health 檢查頁面 URL
URL = "https://consensus-health.torproject.org/consensus-health.html"

# relay 清單區段的起點，讀到這裡就不再往下載
RELAY_LIST_MARKER = b'<a name="relayinfo"'

# 摘要區段的大小上限（正常約 100KB），超過代表頁面結構已改變
MAX_HEAD_BYTES = 4 * 1024 * 1024

# HTTP 請求標頭
HTTP_HEADERS = {
    "Accept": "text/html",
    # 不壓縮才能邊讀邊找標記，也讓 ETag 維持穩定
    "Accept-Encoding": "identity",
    "User-Agent": "Shallot/2.0 (+https://github.com/su-nz/Shallot)",
}

# 頁面上各區段的錨點格式
SECTION_PATTERN = re.compile(r'<a name="([a-z0-9]+)"')
VALID_AFTER_PATTERN = re.compile(
    r"Consensus was published (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC"
)
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


# 頁面中某一列表格的內容
@dataclass
class Row:
    cells: List[str]  # 每一格的文字
    highlighted: bool  # 是否為 consensus 自己的那一列（頁面以藍色標示）


# 單次檢查取得的完整快照
@dataclass
class Snapshot:
    valid_after: Optional[str] = None  # consensus 發布時間（UTC）
    known_flags: Dict[str, List[str]] = field(default_factory=dict)  # 來源 -> 標誌
    signatures: Dict[str, str] = field(default_factory=dict)  # authority -> 簽章問題（空字串 = 正常）
    relays_running: Dict[str, int] = field(default_factory=dict)  # 來源 -> Running relay 數
    bwauth: Dict[str, Optional[int]] = field(default_factory=dict)  # authority -> 測量數（None = 缺少）
    key_expiry: Dict[str, str] = field(default_factory=dict)  # authority -> 金鑰到期時間
    clock_skew: Dict[str, float] = field(default_factory=dict)  # authority -> 時鐘偏移秒數
    authority_versions: Dict[str, str] = field(default_factory=dict)  # authority -> Tor 版本
    consensus_method: Optional[str] = None  # consensus 採用的 method
    client_versions: List[str] = field(default_factory=list)  # 建議的 client 版本
    server_versions: List[str] = field(default_factory=list)  # 建議的 relay 版本
    params: Dict[str, str] = field(default_factory=dict)  # consensus 參數
    fallback_dirs: Dict[str, int] = field(default_factory=dict)  # Fallback 目錄狀態

    def to_dict(self) -> Dict[str, Any]:
        """轉為可寫入 JSON 的字典。"""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Snapshot":
        """從 JSON 字典還原，忽略未知欄位以相容舊版狀態檔。"""
        known = {name: data[name] for name in cls.__dataclass_fields__ if name in data}
        return cls(**known)

    def valid_after_time(self) -> Optional[datetime]:
        """取得 consensus 發布時間的 datetime 物件。"""
        return parse_time(self.valid_after)


# 抓取結果
@dataclass
class FetchResult:
    html: Optional[str]  # 頁面摘要區段；None 表示頁面自上次以來沒有更新
    etag: Optional[str]  # 供下次條件式請求使用


def parse_time(value: Optional[str]) -> Optional[datetime]:
    """解析頁面上的 UTC 時間字串，格式不符時回傳 None。"""
    if not value:
        return None
    try:
        return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def fetch_page_head(
    session: aiohttp.ClientSession,
    timeout_seconds: int,
    etag: Optional[str] = None,
) -> FetchResult:
    """抓取頁面的摘要區段。

    Args:
        session: 共用的 HTTP session
        timeout_seconds: 請求超時時間（秒）
        etag: 上次抓取得到的 ETag，頁面未更新時伺服器會回 304

    Returns:
        FetchResult，頁面未更新時 html 為 None
    """
    headers = dict(HTTP_HEADERS)
    if etag:
        headers["If-None-Match"] = etag

    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    async with session.get(URL, headers=headers, timeout=timeout) as response:
        if response.status == 304:
            return FetchResult(html=None, etag=etag)
        response.raise_for_status()

        buffer = bytearray()
        async for chunk in response.content.iter_chunked(64 * 1024):
            # 標記可能跨越兩個區塊，往回多搜尋一小段
            search_from = max(0, len(buffer) - len(RELAY_LIST_MARKER))
            buffer.extend(chunk)
            index = buffer.find(RELAY_LIST_MARKER, search_from)
            if index != -1:
                del buffer[index:]
                break
            if len(buffer) > MAX_HEAD_BYTES:
                raise ValueError("Could not find relay list marker; page layout may have changed.")

        return FetchResult(
            html=buffer.decode("utf-8", errors="replace"),
            etag=response.headers.get("ETag"),
        )


def split_sections(html: str) -> Dict[str, str]:
    """依錨點把頁面切成各個區段。

    頁面的 HTML 標籤並未正確閉合，逐段切開再解析比較可靠。
    """
    matches = list(SECTION_PATTERN.finditer(html))
    sections: Dict[str, str] = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(html)
        sections[match.group(1)] = html[match.start():end]
    return sections


def section_rows(section_html: str) -> List[Row]:
    """取出區段內表格的每一列。"""
    soup = BeautifulSoup(section_html, "html.parser")
    rows: List[Row] = []
    for tr in soup.find_all("tr"):
        cells = tr.find_all("td")
        if not cells:
            continue
        rows.append(
            Row(
                cells=[cell.get_text(" ", strip=True) for cell in cells],
                highlighted=any("ic" in (cell.get("class") or []) for cell in cells),
            )
        )
    return rows


def keyword_rows(section_html: str, keyword: str) -> Dict[str, str]:
    """取出「名稱 | keyword 內容」形式的列，回傳 名稱 -> 內容。"""
    result: Dict[str, str] = {}
    for row in section_rows(section_html):
        if len(row.cells) < 2 or not row.cells[0]:
            continue
        text = row.cells[1]
        if text.startswith(keyword):
            result[row.cells[0]] = text[len(keyword):].strip()
    return result


def parse_known_flags(section_html: str) -> Dict[str, List[str]]:
    """解析 Known flags 區段，回傳 來源 -> 標誌清單。"""
    return {
        name: sorted(set(text.split()))
        for name, text in keyword_rows(section_html, "known-flags").items()
    }


def parse_signatures(section_html: str) -> Dict[str, str]:
    """解析 Signatures 區段，回傳 authority -> 問題描述（空字串 = 正常）。"""
    result: Dict[str, str] = {}
    for row in section_rows(section_html):
        if len(row.cells) < 3 or not row.cells[0]:
            continue
        result[row.cells[0]] = row.cells[2]
    return result


def parse_relays_running(section_html: str) -> Dict[str, int]:
    """解析各來源投票中的 Running relay 數量。"""
    result: Dict[str, int] = {}
    for row in section_rows(section_html):
        if not row.cells or not row.cells[0]:
            continue
        match = re.search(r"(\d+) Running", " ".join(row.cells[1:]))
        if match:
            result[row.cells[0]] = int(match.group(1))
    return result


def parse_bwauth(section_html: str) -> Dict[str, Optional[int]]:
    """解析頻寬掃描器狀態，缺少測量值的 authority 記為 None。"""
    result: Dict[str, Optional[int]] = {}
    for row in section_rows(section_html):
        if len(row.cells) < 2 or not row.cells[0]:
            continue
        match = re.match(r"(\d+) Measured", row.cells[1])
        result[row.cells[0]] = int(match.group(1)) if match else None
    return result


def parse_key_expiry(section_html: str) -> Dict[str, str]:
    """解析各 authority 簽署金鑰的到期時間。"""
    result: Dict[str, str] = {}
    for row in section_rows(section_html):
        if len(row.cells) >= 2 and row.cells[0] and parse_time(row.cells[1]):
            result[row.cells[0]] = row.cells[1]
    return result


def parse_clock_skew(section_html: str) -> Dict[str, float]:
    """解析各 authority 的時鐘偏移秒數。"""
    result: Dict[str, float] = {}
    for row in section_rows(section_html):
        if len(row.cells) < 2 or not row.cells[0]:
            continue
        match = re.match(r"(-?\d+(?:\.\d+)?) seconds", row.cells[1])
        if match:
            result[row.cells[0]] = float(match.group(1))
    return result


def parse_name_value(section_html: str) -> Dict[str, str]:
    """解析單純的「名稱 | 值」表格。"""
    return {
        row.cells[0]: row.cells[1]
        for row in section_rows(section_html)
        if len(row.cells) >= 2 and row.cells[0] and row.cells[1]
    }


def consensus_value(section_html: str, keyword: str) -> Optional[str]:
    """取出 consensus 那一列中以 keyword 開頭的內容。"""
    for row in section_rows(section_html):
        if not row.highlighted:
            continue
        for cell in row.cells:
            if cell.startswith(keyword + " "):
                return cell[len(keyword):].strip()
    return None


def parse_versions(section_html: str, keyword: str) -> List[str]:
    """解析 consensus 建議的版本清單。"""
    value = consensus_value(section_html, keyword) or ""
    return [version.strip() for version in value.split(",") if version.strip()]


def parse_params(section_html: str) -> Dict[str, str]:
    """解析 consensus 參數，回傳 參數名 -> 值。"""
    value = consensus_value(section_html, "params") or ""
    params: Dict[str, str] = {}
    for token in value.split():
        name, separator, number = token.partition("=")
        if separator:
            params[name] = number
    return params


def parse_fallback_dirs(section_html: str) -> Dict[str, int]:
    """解析 Fallback 目錄的狀態統計。"""
    return {
        name: int(value)
        for name, value in parse_name_value(section_html).items()
        if value.isdigit()
    }


def parse_snapshot(html: str) -> Snapshot:
    """把頁面摘要區段解析成快照。

    known-flags 是核心資料，解析不到就視為失敗；
    其他區段缺少時留空，避免頁面小改版就讓整個監控停擺。
    """
    sections = split_sections(html)

    if "knownflags" not in sections:
        raise ValueError("Could not find knownflags anchor in HTML.")
    known_flags = parse_known_flags(sections["knownflags"])
    if not known_flags:
        raise ValueError("Parsed knownflags table but found no authority rows.")

    def section(name: str) -> str:
        return sections.get(name, "")

    valid_after = VALID_AFTER_PATTERN.search(section("validafter"))

    return Snapshot(
        valid_after=valid_after.group(1) if valid_after else None,
        known_flags=known_flags,
        signatures=parse_signatures(section("signatures")),
        relays_running=parse_relays_running(section("numberofrelays")),
        bwauth=parse_bwauth(section("bwauthstatus")),
        key_expiry=parse_key_expiry(section("authoritykeys")),
        clock_skew=parse_clock_skew(section("authorityclocks")),
        authority_versions=parse_name_value(section("authorityversions")),
        consensus_method=consensus_value(section("consensusmethods"), "consensus-method"),
        client_versions=parse_versions(section("recommendedversions"), "client-versions"),
        server_versions=parse_versions(section("recommendedversions"), "server-versions"),
        params=parse_params(section("consensusparams")),
        fallback_dirs=parse_fallback_dirs(section("fallbackdirstatus")),
    )
