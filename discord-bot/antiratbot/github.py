"""GitHub issues for confirmed rats and approved reviews (the label starts the rules-update workflow)."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from .theme import e

if TYPE_CHECKING:
    from .bot import AntiRatBot

LABEL_COLOURS = {"confirmed-rat": "d63031", "verified": "43b560", "revoke": "f0be28", "mod-report": "9664dc",
                 "verify-request": "408ce6"}
CUSTOM_EMOJI = re.compile(r"<a?:\w+:\d+>")


def plain(text: str) -> str:
    """Embed text without Discord emoji markup, e.g. for issue titles."""
    return re.sub(r"\s+", " ", CUSTOM_EMOJI.sub("", text or "")).strip()


async def call(bot: "AntiRatBot", method: str, path: str, **kwargs: Any) -> tuple[int, Any]:
    cfg = bot.cfg
    session = bot.http_session
    assert session is not None
    headers = {"Authorization": f"Bearer {cfg.github_token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    async with session.request(method, f"https://api.github.com/repos/{cfg.github_repo}{path}", headers=headers,
                               **kwargs) as r:
        try:
            data = await r.json(content_type=None)
        except Exception:
            data = None
        return r.status, data


def explain(bot: "AntiRatBot", status: int, data: Any) -> str:
    msg = data.get("message", "") if isinstance(data, dict) else ""
    hint = ""
    if status in (401, 403, 404):
        hint = (f" - the GITHUB_TOKEN needs access to **{bot.cfg.github_repo}** with *Issues: Read and write*"
                if "personal access token" in msg or status in (401, 404) else "")
    return f"HTTP {status}" + (f": {msg}" if msg else "") + hint


async def labelled_issue(bot: "AntiRatBot", title: str, body: str, label: str, extra: str = "") -> str:
    """Creates the issue, makes sure the label exists, then adds it separately - that fires the "labeled" event the
    rules-update workflow listens to."""
    if not bot.cfg.github_token:
        return f"{e('warn')} No GitHub token configured - open an issue with the SHA-256 and label it `{label}` yourself."
    try:
        payload: dict[str, Any] = {"title": plain(title)[:200], "body": body}
        status, issue = await call(bot, "POST", "/issues", json=payload | ({"labels": [extra]} if extra else {}))
        if status >= 300 and extra:
            status, issue = await call(bot, "POST", "/issues", json=payload)
        if status >= 300:
            return f"{e('warn')} GitHub issue failed: {explain(bot, status, issue)}"
        await call(bot, "POST", "/labels", json={"name": label, "color": LABEL_COLOURS.get(label, "ededed")})  # 422 = exists
        status, data = await call(bot, "POST", f"/issues/{issue['number']}/labels", json={"labels": [label]})
        if status >= 300:
            return (f"{e('warn')} Issue {issue['html_url']} created, but the label could not be added "
                    f"({explain(bot, status, data)}). Add the label `{label}` on GitHub by hand - that starts the update.")
        return f"{e('safe')} GitHub: {issue['html_url']} - the rules update starts automatically"
    except Exception as ex:
        return f"{e('warn')} GitHub issue failed: {ex}"
