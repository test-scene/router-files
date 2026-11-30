import asyncio
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import router_gateway as gateway
from flet_ui.networks import Networks
from flet_ui.transfers import Transfers


BSSID = "AA:BB:CC:DD:EE:FF"
LINUX = r"*:AA\:BB\:CC\:DD\:EE\:FF:wlp3s0"
GUID = "00112233-4455-6677-8899-aabbccddeeff"
WINDOWS = (
    "Имя : Старый адаптер\nGUID : {00000000-1111-2222-3333-444444444444}\n"
    "BSSID : 11:22:33:44:55:66\nИмя : Wi-Fi\nGUID : {" + GUID + "}\nAP BSSID : " + BSSID
)


class GatewayTests(unittest.TestCase):
    def resolve(self, system, *replies, adapters=("wlp3s0",)):
        from itertools import chain, repeat

        replies = chain(replies, repeat(RuntimeError("No additional fixture response")))
        with (
            patch.object(gateway.platform, "system", return_value=system),
            patch.object(gateway, "list_wifi_adapters", return_value=adapters),
            patch.object(gateway, "run_command", side_effect=replies) as run,
        ):
            value = gateway.current_gateway(BSSID)
            return value, [call.args[0] for call in run.call_args_list]

    def test_linux_reads_gateway_on_the_associated_interface(self):
        value, cmds = self.resolve("Linux", LINUX, "192.168.17.1\n", LINUX)
        self.assertEqual(value, "192.168.17.1")
        self.assertEqual(cmds[1][-1], "wlp3s0")
        self.assertEqual(cmds[0][-2:], ["--rescan", "no"])

    def test_windows_uses_matching_adapter_guid(self):
        value, cmds = self.resolve("Windows", WINDOWS, "10.88.77.1\r\n", WINDOWS)
        self.assertEqual(value, "10.88.77.1")
        self.assertIn(GUID, cmds[1][-1])
        self.assertNotIn("00000000-1111", cmds[1][-1])

    def test_disconnected_or_ambiguous_wifi_never_uses_global_gateway(self):
        value, cmds = self.resolve("Linux", LINUX.replace("*", ""))
        self.assertIsNone(value)
        self.assertEqual(len(cmds), 1)
        value, cmds = self.resolve("Linux", LINUX, LINUX, adapters=("wlan1", "wlp3s0"))
        self.assertIsNone(value)
        self.assertEqual(len(cmds), 2)

    def test_network_changed_during_lookup(self):
        self.assertIsNone(self.resolve("Linux", LINUX, "192.168.1.1", "")[0])
        self.assertIsNone(self.resolve("Windows", WINDOWS, "192.168.1.1", "")[0])

    def test_missing_or_ambiguous_gateway_is_not_guessed(self):
        for output in ("", "--", "0.0.0.0", "::1", "10.0.0.1\n172.16.0.1"):
            self.assertIsNone(self.resolve("Linux", LINUX, output)[0])
        self.assertIsNone(self.resolve("Windows", RuntimeError("unavailable"))[0])

    def test_router_form_prefills_only_when_saved_address_is_empty(self):
        for stored, expected in [("", "10.0.0.1"), ("manual.test", "manual.test")]:
            ui = Mock()
            ui.profiles.router.return_value = {"host": stored}
            ui.job = AsyncMock(return_value="10.0.0.1")
            ui.dialog = AsyncMock(return_value=None)
            controller = Networks(ui)
            controller.selected = SimpleNamespace(bssid=BSSID)
            asyncio.run(controller.router())
            host_field = ui.dialog.await_args.args[1][1]
            self.assertEqual(host_field.value, expected)
            self.assertEqual(ui.job.await_count, int(not stored))
            ui.profiles.save_router.assert_not_called()

    def test_rendering_cloud_route_never_requests_storage_quota(self):
        ui = Mock()
        screen = Transfers(ui)
        screen.plan = Mock()
        screen.plan.nodes = [
            dict(kind="github", path="measurements.csv"),
            dict(kind="pc", path="measurements.csv"),
        ]
        screen.plan.details.return_value = ("Материалы", "Файл")
        with patch("storage_space.SpaceChecks.request") as query:
            screen.view()
            query.assert_not_called()
