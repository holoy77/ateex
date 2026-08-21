#!/usr/bin/env python3
"""Ateex 免费主机自动续期脚本（Discord OAuth 登录）。"""

import os
import re
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, unquote, urljoin, urlparse

import requests

sys.stdout.reconfigure(line_buffering=True, encoding="utf-8")

BASE_URL = "https://free.ateex.cloud"
DISCORD_API = "https://discord.com/api/v9/oauth2/authorize"
DISCORD_TOKEN_A = os.environ.get("DISCORD_TOKEN_A", "").strip()
IS_PROXY = os.environ.get("IS_PROXY", "false").lower() == "true"
PROXY_SERVER = os.environ.get("PROXY_SERVER", "").strip()
TG_BOT_TOKEN = os.environ.get("TG_BOT_TOKEN", "").strip()
TG_CHAT_ID = os.environ.get("TG_CHAT_ID", "").strip()
BEIJING_TZ = timezone(timedelta(hours=8))
TIMEOUT = 30


def log(message: str, icon: str = "ℹ️") -> None:
    print(f"{icon} {message}", flush=True)


def banner() -> None:
    print("=" * 50, flush=True)
    print("☁️ Ateex 免费主机自动续期", flush=True)
    print(f"🕒 运行时间: {now_bj()}", flush=True)
    print("=" * 50, flush=True)


def now_bj() -> str:
    return datetime.now(BEIJING_TZ).strftime("%Y-%m-%d %H:%M:%S")


def make_session() -> requests.Session:
    session = requests.Session()
    session.headers.update({
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/150.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    })
    if IS_PROXY and PROXY_SERVER:
        session.proxies.update({"http": PROXY_SERVER, "https": PROXY_SERVER})
    return session


def extract_location(response: requests.Response) -> str:
    location = response.headers.get("Location", "")
    if location:
        return urljoin(response.url, location)
    try:
        return response.json().get("location", "")
    except (ValueError, AttributeError):
        return ""


def discord_authorize(oauth_url: str, proxy: str = "") -> str:
    parsed = urlparse(oauth_url)
    oauth_params = {
        key: values[0]
        for key, values in parse_qs(parsed.query).items()
        if values and values[0]
    }
    required = ("client_id", "redirect_uri", "response_type", "scope")
    missing = [key for key in required if not oauth_params.get(key)]
    if missing:
        raise RuntimeError(f"Discord OAuth 缺少参数: {', '.join(missing)}")

    get_params = {key: oauth_params[key] for key in required}
    if oauth_params.get("state"):
        get_params["state"] = oauth_params["state"]
    get_params["integration_type"] = oauth_params.get("integration_type", "0")

    post_params = {key: oauth_params[key] for key in required}
    if oauth_params.get("state"):
        post_params["state"] = oauth_params["state"]

    headers = {
        "Authorization": DISCORD_TOKEN_A,
        "Accept": "*/*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Content-Type": "application/json",
        "Origin": "https://discord.com",
        "Referer": oauth_url,
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/150.0.0.0 Safari/537.36"
        ),
        "x-debug-options": "bugReporterEnabled",
        "x-discord-locale": "zh-CN",
        "x-discord-timezone": "Asia/Shanghai",
    }

    discord = requests.Session()
    if proxy:
        discord.proxies.update({"http": proxy, "https": proxy})

    response = discord.get(
        DISCORD_API,
        params=get_params,
        headers=headers,
        allow_redirects=False,
        timeout=TIMEOUT,
    )
    location = extract_location(response)
    if location and "code=" in location:
        return location

    response = discord.post(
        DISCORD_API,
        params=post_params,
        headers=headers,
        json={
            "permissions": "0",
            "authorize": True,
            "integration_type": 0,
            "location_context": {
                "guild_id": "10000",
                "channel_id": "10000",
                "channel_type": 10000,
            },
        },
        allow_redirects=False,
        timeout=TIMEOUT,
    )
    location = extract_location(response)
    if not location or "code=" not in location:
        detail = ""
        try:
            detail = response.json().get("message", "")
        except (ValueError, AttributeError):
            pass
        raise RuntimeError(
            f"Discord 授权失败 (HTTP {response.status_code})"
            + (f": {detail}" if detail else "")
        )
    return location


def mask_proxy(value: str) -> str:
    if not value:
        return "未配置"
    parsed = urlparse(value)
    host = parsed.hostname or value
    return f"{parsed.scheme or 'proxy'}://{host}:***" if parsed.scheme else "***"


def mask_ip(value: str) -> str:
    parts = value.strip().split(".")
    return ".".join(parts[:2] + ["***", "***"]) if len(parts) == 4 else "***"


def verify_exit_ip(session: requests.Session) -> None:
    if not IS_PROXY or not PROXY_SERVER:
        raise RuntimeError("未检测到有效代理，已禁止直连")
    log(f"代理已启用: {mask_proxy(PROXY_SERVER)}", "🔗")
    log("正在验证代理出口 IP...", "🌐")
    response = session.get("https://api.ipify.org/?format=json", timeout=15)
    response.raise_for_status()
    ip = response.json().get("ip", "")
    if not ip:
        raise RuntimeError("代理出口 IP 响应为空")
    log(f"代理出口 IP: {mask_ip(ip)}", "📍")


def login(session: requests.Session) -> str:
    log("正在验证账户...", "🔐")
    response = session.get(
        f"{BASE_URL}/login",
        allow_redirects=False,
        timeout=TIMEOUT,
    )
    oauth_url = extract_location(response)
    if response.status_code not in (301, 302, 303, 307, 308) or "discord.com" not in oauth_url:
        raise RuntimeError(f"未取得 Discord 登录地址 (HTTP {response.status_code})")

    callback_url = discord_authorize(oauth_url, PROXY_SERVER if IS_PROXY else "")
    response = session.get(callback_url, allow_redirects=True, timeout=TIMEOUT)
    if urlparse(response.url).path == "/login" or "Login with Discord" in response.text:
        raise RuntimeError("Ateex 登录会话未建立")

    dashboard = session.get(f"{BASE_URL}/dashboard", timeout=TIMEOUT)
    dashboard.raise_for_status()
    if urlparse(dashboard.url).path == "/login" or "Login with Discord" in dashboard.text:
        raise RuntimeError("Ateex 登录验证失败")

    log("账户验证成功", "✅")
    return dashboard.text


def find_server_ids(html: str) -> list[str]:
    patterns = (
        r"/api/renewalstatus\?id=(\d+)",
        r"/renew\?id=(\d+)",
        r"time-left-(\d+)",
    )
    ids: set[str] = set()
    for pattern in patterns:
        ids.update(re.findall(pattern, html, flags=re.I))
    return sorted(ids, key=int)


def get_renewal_status(session: requests.Session, server_id: str) -> dict:
    response = session.get(
        f"{BASE_URL}/api/renewalstatus",
        params={"id": server_id},
        headers={"Accept": "application/json", "Referer": f"{BASE_URL}/dashboard"},
        timeout=TIMEOUT,
    )
    response.raise_for_status()
    data = response.json()
    if data.get("error"):
        raise RuntimeError("续期状态接口拒绝请求")
    return data


def status_remaining_seconds(status: dict) -> float | None:
    """解析 Ateex 状态中的剩余时间；优先使用精确的 msLeft。"""
    ms_left = status.get("msLeft")
    if isinstance(ms_left, (int, float)) and ms_left >= 0:
        return float(ms_left) / 1000

    text = str(status.get("text") or "").strip().lower()
    if not text or text == "disabled":
        return None
    days = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*(?:days?|d)\b", text)
    hours = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*(?:hours?|h)\b", text)
    minutes = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*(?:minutes?|mins?|m)\b", text)
    if not any((days, hours, minutes)):
        return None
    return (
        (float(days.group(1)) if days else 0) * 86400
        + (float(hours.group(1)) if hours else 0) * 3600
        + (float(minutes.group(1)) if minutes else 0) * 60
    )


def compute_next_run(statuses: list[dict], failed: bool = False) -> datetime:
    """按最早剩余时间安排下次检查；续期失败时一小时后重试。"""
    now = datetime.now(timezone.utc)
    if failed:
        return now + timedelta(hours=1)
    remaining = [seconds for status in statuses if (seconds := status_remaining_seconds(status)) is not None]
    if not remaining:
        return now + timedelta(hours=12)
    # 提前一天检查，给续期失败和临时网络异常留下重试窗口。
    return now + timedelta(seconds=max(600, min(remaining) - 86400))


def renewal_confirmed(before: dict, after: dict) -> bool:
    """仅当状态接口确认剩余时间实际增加时，才认定续期成功。"""
    before_seconds = status_remaining_seconds(before)
    after_seconds = status_remaining_seconds(after)
    if before_seconds is None or after_seconds is None:
        return False
    return after_seconds > before_seconds + 300


def write_cron_output(target: datetime) -> None:
    cron = f"{target.minute} {target.hour} {target.day} {target.month} *"
    output = os.environ.get("GITHUB_OUTPUT", "").strip()
    if output:
        with open(output, "a", encoding="utf-8") as file:
            file.write(f"cron={cron}\n")
            file.write(f"next_run={target.strftime('%Y-%m-%d %H:%M UTC')}\n")
    log(f"下次触发(UTC): {target.strftime('%Y-%m-%d %H:%M')}", "⏰")
    log(f"下次运行(北京时间): {target.astimezone(BEIJING_TZ).strftime('%Y-%m-%d %H:%M')}", "📅")


def renew_server(session: requests.Session, server_id: str) -> tuple[bool, str]:
    response = session.get(
        f"{BASE_URL}/renew",
        params={"id": server_id},
        headers={"Referer": f"{BASE_URL}/dashboard"},
        allow_redirects=False,
        timeout=TIMEOUT,
    )
    location = extract_location(response)
    parsed = urlparse(location)
    result = parse_qs(parsed.query).get("success", [""])[0].upper()
    error = parse_qs(parsed.query).get("error", [""])[0]

    if result == "RENEWED":
        return True, "续期成功"
    if error:
        return False, unquote(error)

    try:
        data = response.json()
        if data.get("success") is True:
            return True, str(data.get("message") or "续期成功")
        if data.get("error"):
            return False, str(data.get("error"))
    except (ValueError, AttributeError):
        pass

    return False, f"续期响应无法确认 (HTTP {response.status_code})"


def compact_remaining(value: str) -> str:
    """将 Ateex 的英文剩余时间压缩为 6d 23h 格式。"""
    text = str(value or "").strip()
    if not text or text.upper() == "N/A":
        return "N/A"
    days = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*days?", text, flags=re.I)
    hours = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*hours?", text, flags=re.I)
    minutes = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*minutes?", text, flags=re.I)
    parts = []
    if days:
        parts.append(f"{int(float(days.group(1)))}d")
    if hours:
        parts.append(f"{int(float(hours.group(1)))}h")
    if minutes and not hours:
        parts.append(f"{int(float(minutes.group(1)))}m")
    return " ".join(parts) or text


def send_telegram(text: str) -> None:
    if not TG_BOT_TOKEN or not TG_CHAT_ID:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage",
            data={"chat_id": TG_CHAT_ID, "text": text},
            proxies={"http": PROXY_SERVER, "https": PROXY_SERVER} if IS_PROXY and PROXY_SERVER else None,
            timeout=15,
        ).raise_for_status()
        log("TG 推送成功", "📨")
    except requests.RequestException as exc:
        log(f"TG 推送失败: {exc}", "⚠️")


def main() -> int:
    banner()

    if not DISCORD_TOKEN_A:
        log("缺少环境变量 DISCORD_TOKEN_A", "❌")
        return 1

    session = make_session()
    results: list[dict] = []
    latest_statuses: list[dict] = []
    failed = False

    try:
        verify_exit_ip(session)
        dashboard_html = login(session)
        server_ids = find_server_ids(dashboard_html)
        if not server_ids:
            raise RuntimeError("面板中未找到可管理的服务器")

        log(f"获取服务器: {len(server_ids)} 台", "🖥️")
        print("=" * 50, flush=True)
        for index, server_id in enumerate(server_ids, 1):
            label = f"服务器 {index}"
            log(f"{label} 续期", "──")
            try:
                log("正在检查续期状态...", "🔎")
                status = get_renewal_status(session, server_id)
                latest_statuses.append(status)
                before_status = status
                status_text = str(status.get("text") or "未知")
                if not status.get("renewable", False):
                    log("期限未至", "⌛")
                    log(f"利用期限: {status_text}", "📅")
                    results.append({"label": label, "remaining": status_text, "result": "⌛️ 期限未至"})
                    continue

                log(f"{label} 已开放续期，正在提交...", "🔄")
                success, message = renew_server(session, server_id)
                if success:
                    new_status = get_renewal_status(session, server_id)
                    latest_statuses[-1] = new_status
                    new_text = str(new_status.get("text") or message)
                    if not renewal_confirmed(before_status, new_status):
                        failed = True
                        log("网站返回成功，但剩余时间未增加，判定续期失败", "❌")
                        log(f"续期前: {status_text} / 续期后: {new_text}", "⚠️")
                        results.append({"label": label, "remaining": new_text, "result": "❌ 续期未生效"})
                    else:
                        log("续期成功", "✅")
                        log(f"利用期限: {new_text}", "📅")
                        results.append({"label": label, "remaining": new_text, "result": "✅ 续期成功"})
                else:
                    failed = True
                    log(f"{label} 续期失败: {message}", "❌")
                    results.append({"label": label, "remaining": "N/A", "result": "❌ 续期失败"})
            except Exception as exc:
                failed = True
                log(f"{label} 处理失败: {exc}", "❌")
                results.append({"label": label, "remaining": "N/A", "result": "❌ 续期失败"})

    except Exception as exc:
        failed = True
        log(str(exc), "❌")
        results.append({"label": "自动获取", "remaining": "N/A", "result": "❌ 任务失败"})

    try:
        write_cron_output(compute_next_run(latest_statuses, failed=failed))
    except Exception as exc:
        log(f"写入下次 Cron 信息失败: {exc}", "⚠️")

    remaining_parts = " | ".join(compact_remaining(item["remaining"]) for item in results) or "N/A"
    result_parts = " | ".join(item["result"] for item in results) or "❌ 无执行结果"
    send_telegram("\n".join([
        "🎮 Ateex 续期通知",
        f"⏰ 通知时间: {now_bj()}",
        f"📅 利用期限: {remaining_parts}",
        f"📊 续期结果: {result_parts}",
    ]))
    print("=" * 50, flush=True)
    log("脚本执行完毕", "🏁")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
