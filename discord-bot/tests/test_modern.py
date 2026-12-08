"""Newer Discord features: file type filters, user install, media guard for flagged pictures."""
from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import discord  # noqa: E402
from discord import app_commands  # noqa: E402

from antiratbot import apiextras  # noqa: E402
from antiratbot.mediaguard import FLAGGED, MediaGuard, flagged  # noqa: E402


def make_tree() -> app_commands.CommandTree:
    client = discord.Client(intents=discord.Intents.none())
    tree = app_commands.CommandTree(client)

    @tree.command(name="scan", description="x")
    async def scan(interaction: discord.Interaction, file: discord.Attachment, private: bool = False) -> None:
        pass

    @tree.command(name="panel", description="x")
    async def panel(interaction: discord.Interaction) -> None:
        pass

    async def menu(interaction: discord.Interaction, message: discord.Message) -> None:
        pass
    tree.add_command(app_commands.ContextMenu(name="Scan with AntiRat", callback=menu))
    return tree


class FileTypes(unittest.TestCase):
    def test_attachment_option_gets_file_types(self):
        tree = make_tree()
        apiextras.apply(tree)
        data = tree.get_command("scan").to_dict(tree)
        opts = {o["name"]: o for o in data["options"]}
        self.assertEqual(opts["file"]["file_types"], [".jar", ".disabled"])
        self.assertNotIn("file_types", opts["private"])
        self.assertNotIn("file_types", str(tree.get_command("panel").to_dict(tree)))

    def test_file_upload_component(self):
        up = apiextras.FilteredFileUpload(custom_id="ar:scanfile", max_values=1)
        d = up.to_component_dict()
        self.assertEqual(d["file_types"], [".jar", ".disabled"])
        self.assertEqual(d["custom_id"], "ar:scanfile")
        self.assertEqual(d["type"], 19)


class UserInstall(unittest.TestCase):
    def test_marks_only_listed_commands(self):
        tree = make_tree()
        n = apiextras.set_user_install(tree.get_commands(), True)
        self.assertEqual(n, 2)  # /scan and the context menu, not /panel
        scan = tree.get_command("scan").to_dict(tree)
        self.assertEqual(sorted(scan["integration_types"]), [0, 1])
        self.assertEqual(sorted(scan["contexts"]), [0, 1, 2])
        menu = tree.get_command("Scan with AntiRat", type=discord.AppCommandType.message).to_dict(tree)
        self.assertEqual(sorted(menu["integration_types"]), [0, 1])
        self.assertFalse(tree.get_command("panel").to_dict(tree).get("integration_types"))
        apiextras.set_user_install(tree.get_commands(), False)
        self.assertFalse(tree.get_command("scan").to_dict(tree).get("integration_types"))

    def test_bot_present(self):
        client = SimpleNamespace(get_guild=lambda gid: object() if gid == 1 else None)
        self.assertTrue(apiextras.bot_present(client, SimpleNamespace(guild_id=1, context=None)))
        self.assertFalse(apiextras.bot_present(client, SimpleNamespace(guild_id=2, context=None)))
        dm = app_commands.AppCommandContext(dm_channel=True)
        group = app_commands.AppCommandContext(private_channel=True)
        self.assertTrue(apiextras.bot_present(client, SimpleNamespace(guild_id=None, context=dm)))
        self.assertFalse(apiextras.bot_present(client, SimpleNamespace(guild_id=None, context=group)))
        self.assertIsNone(apiextras.guild_of(client, SimpleNamespace(guild_id=2)))


class FakePartial:
    def __init__(self, log, fail_edit=False):
        self.log, self.fail_edit = log, fail_edit

    async def edit(self, **kw):
        if self.fail_edit:
            raise discord.HTTPException(SimpleNamespace(status=400, reason="x"), "no")
        self.log.append(("edit", kw))

    async def delete(self):
        self.log.append(("delete",))


class FakeChannel:
    def __init__(self, log, fail_edit=False):
        self.log, self.fail_edit = log, fail_edit

    def get_partial_message(self, mid):
        return FakePartial(self.log, self.fail_edit)

    async def send(self, **kw):
        self.log.append(("send", kw))


class Guard(unittest.TestCase):
    def setUp(self):
        self.log: list = []
        self.fail_edit = False
        client = SimpleNamespace(get_partial_messageable=lambda cid: FakeChannel(self.log, self.fail_edit))
        self.guard = MediaGuard(client)  # type: ignore[arg-type]

    async def rebuild(self):
        return "plain-view", []

    def msg(self, mid, flags=0):
        return SimpleNamespace(id=mid, channel=SimpleNamespace(id=5),
                               attachments=[SimpleNamespace(flags=SimpleNamespace(value=flags))])

    def test_flags(self):
        self.assertFalse(flagged([{"flags": 4}]))
        self.assertTrue(flagged([{"flags": 1 << 6}]))
        self.assertTrue(flagged([SimpleNamespace(flags=SimpleNamespace(value=1 << 4 | 2))]))
        self.assertEqual(FLAGGED, 16 | 64 | 128)

    def test_flagged_on_send_is_replaced(self):
        asyncio.run(self.guard.watch(self.msg(1, 1 << 7), self.rebuild))
        self.assertEqual(self.log[0][0], "edit")
        self.assertEqual(self.log[0][1]["view"], "plain-view")
        self.assertEqual(self.guard.fixed, 1)

    def test_flag_arriving_later(self):
        asyncio.run(self.guard.watch(self.msg(2), self.rebuild))
        self.assertEqual(self.log, [])
        asyncio.run(self.guard.on_raw_edit(SimpleNamespace(message_id=2, data={"attachments": [{"flags": 0}]})))
        self.assertEqual(self.log, [])
        asyncio.run(self.guard.on_raw_edit(SimpleNamespace(message_id=2, data={"attachments": [{"flags": 16}]})))
        self.assertEqual(self.log[0][0], "edit")
        asyncio.run(self.guard.on_raw_edit(SimpleNamespace(message_id=99, data={"attachments": [{"flags": 16}]})))
        self.assertEqual(len(self.log), 1)  # unknown or already fixed messages are ignored

    def test_edit_fails_then_delete_and_repost(self):
        self.fail_edit = True
        asyncio.run(self.guard.watch(self.msg(3, 64), self.rebuild))
        self.assertEqual([x[0] for x in self.log], ["delete", "send"])

    def test_messages_without_pictures_are_not_watched(self):
        asyncio.run(self.guard.watch(SimpleNamespace(id=4, channel=SimpleNamespace(id=5), attachments=[]), self.rebuild))
        self.assertEqual(self.guard.watched, {})


class AlarmSound(unittest.TestCase):
    def test_wav(self):
        import io as _io
        import wave
        from antiratbot import sounds
        data = sounds.alarm_wav()
        with wave.open(_io.BytesIO(data)) as w:
            self.assertEqual((w.getnchannels(), w.getsampwidth(), w.getframerate()), (1, 2, 22050))
            self.assertTrue(1.0 < w.getnframes() / w.getframerate() < 1.6)

    def test_alarm_message(self):
        from antiratbot.cogs.scan import alarm_message
        from antiratbot.config import _audio_url
        bot = SimpleNamespace(cfg=SimpleNamespace(alarm_sound=True, alarm_sound_url=""))
        text, files = alarm_message(bot, "ping")
        self.assertEqual(text, "ping")
        self.assertEqual(files[0].filename, "antirat-alarm.wav")
        bot.cfg.alarm_sound_url = "https://example.org/alarm.ogg"
        self.assertEqual(alarm_message(bot, "ping"), ("ping\nhttps://example.org/alarm.ogg", []))
        bot.cfg.alarm_sound = False
        self.assertEqual(alarm_message(bot, "ping"), ("ping", []))
        self.assertEqual(_audio_url("https://x.org/a.mp3?x=1"), "https://x.org/a.mp3?x=1")
        self.assertEqual(_audio_url("http://x.org/a.mp3"), "")
        self.assertEqual(_audio_url("https://x.org/page"), "")


if __name__ == "__main__":
    unittest.main()
