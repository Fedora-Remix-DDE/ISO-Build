#!/usr/bin/env python3
"""Non-VM regressions for greeter focus, one-shot input and serial deadlines.

Run with python3 scripts/test-vm-login.py. OCR and click/type paths are tested
with mocked QMP; the real pass gate remains DDM authentication and a real
Wayland desktop session in the VM.
"""

import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("vm_controller", ROOT / "test-install-vm.py")
VM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VM)
FIXTURES = ROOT / "testdata" / "treeland-0.12.0"
WORDS = [
    {"text": "Live", "left": 753, "top": 433, "width": 57, "height": 23},
    {"text": "User", "left": 820, "top": 434, "width": 65, "height": 22},
    {"text": "Please", "left": 761, "top": 530, "width": 32, "height": 8},
    {"text": "enter", "left": 797, "top": 531, "width": 27, "height": 7},
    {"text": "password", "left": 828, "top": 532, "width": 48, "height": 8},
]
SCREEN = {"words": WORDS, "text": "Live User Please enter password", "width": 1280, "height": 800}
CHECKPOINT = {"observed_at_monotonic_us": 1, "boot_id": "test-boot"}


class Clock:
    def __init__(self):
        self.now = 100.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class LoginRegression(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name)
        self.clock = Clock()
        self.enterContext(mock.patch.object(VM.time, "monotonic", self.clock.monotonic))
        self.enterContext(mock.patch.object(VM.time, "sleep", self.clock.sleep))
        self.control = VM.password_control(SCREEN)

    def instance(self):
        vm = object.__new__(VM.VM)
        vm.output = self.output
        vm.qmp = mock.Mock()
        vm.guest = mock.Mock()
        return vm

    def test_hint_fragment_is_not_an_in_field_placeholder(self):
        screen = dict(SCREEN, words=[WORDS[-1]])
        self.assertIsNone(VM.password_control(screen))
        actual = dict(WORDS[-1], text="Password", left=795, top=490)
        self.assertEqual(VM.password_control(dict(SCREEN, words=[actual]))["anchor"],
                         "in-field-Password-placeholder")

    def test_ocr_passward_variant_still_locates_the_password_control(self):
        # The uefi-luks-btrfs-small VM run OCR'd the small hint as "passward".
        words = [dict(word, text="passward") if word["text"] == "password" else word
                 for word in WORDS]
        screen = dict(SCREEN, words=words, text="Live User Please enter passward")
        control = VM.password_control(screen)
        self.assertIsNotNone(control)
        self.assertEqual(control["anchor"], "treeland-0.12.0-password-hint")
        evidence = VM.greeter_evidence(screen, {"treeland": [{"pid": 1}]}, VM.LIVE_USER,
                                       password_required=True)
        self.assertTrue(evidence["ready"])
        self.assertEqual(len(evidence["password_words"]), 1)

    def test_password_label_tolerates_common_ocr_substitutions_only(self):
        self.assertTrue(VM.is_password_label("passward"))
        self.assertTrue(VM.is_password_label("passw0rd"))
        self.assertFalse(VM.is_password_label("passages"))
        self.assertFalse(VM.is_password_label("enter"))

    def test_getty_and_boot_messages_remain_rejected(self):
        session = {"treeland": [{"pid": 1}]}
        for text in ("localhost login:", "Started service Starting service Reached target"):
            self.assertFalse(VM.greeter_evidence(dict(SCREEN, text=text), session, VM.LIVE_USER)["ready"])

    def test_control_requires_two_stable_observations(self):
        vm = self.instance()
        vm.login_session = mock.Mock(return_value={"treeland": [{"pid": 1}], "ready": False, "ddm_sessions": [],
                                                  "probe_complete": True, "crash_check_complete": True})
        vm.screen = mock.Mock(return_value=dict(SCREEN, path=str(self.output / "screen.png")))
        vm.wait_greeter(VM.LIVE_USER, 200, "test-greeter", checkpoint=CHECKPOINT, before_password=True)
        records = json.loads((self.output / "test-greeter-gate.json").read_text())
        self.assertEqual([r["control_stable"] for r in records], [False, True])

    def test_password_is_clicked_typed_and_submitted_once_without_pixel_probes(self):
        vm = self.instance()
        shot = self.output / "ddm-password-submitted.png"
        vm.screenshot = mock.Mock(return_value=shot)
        result = vm.submit_graphical_password(SCREEN, self.control, VM.LIVE_PASSWORD, 200)
        vm.qmp.click.assert_called_once()
        vm.qmp.type.assert_called_once_with(VM.LIVE_PASSWORD, hold_time=100)
        self.assertEqual(sum(c.args == ("ret",) for c in vm.qmp.key.call_args_list), 1)
        self.assertEqual(result["password_entries"], 1)
        self.assertEqual(result["submissions"], 1)
        self.assertEqual(result["input_method"], "click-and-type")
        evidence = json.loads((self.output / "graphical-password-input.json").read_text())
        self.assertEqual(evidence["submissions"], 1)

    def test_password_submission_alone_cannot_pass_login(self):
        vm = self.instance()
        vm.report = SimpleNamespace(remaining=lambda timeout: timeout)
        session = dict(CHECKPOINT, ready=False, ddm_sessions=[], sessions=[], dde_shell_crashes=[],
                       probe_complete=True, crash_check_complete=True)
        vm.guest.check.return_value = session
        vm.wait_greeter = mock.Mock(return_value=(SCREEN, {"password_control": self.control}))
        vm.submit_graphical_password = mock.Mock(return_value={"submissions": 1})
        vm.login_session = mock.Mock(return_value=session)
        with self.assertRaisesRegex(VM.Failure, "did not create an authenticated Wayland"):
            vm.desktop_login(VM.LIVE_USER, VM.LIVE_PASSWORD, 12)
        self.assertEqual(vm.submit_graphical_password.call_count, 1)

    def test_short_final_probe_preserves_its_serial_timeout_cause(self):
        vm = self.instance()
        framing = VM.SerialTimeout("missing __VM_END_test__")

        def timeout(*args, **kwargs):
            self.clock.sleep(kwargs["timeout"])
            raise framing

        vm.guest.check.side_effect = timeout
        with self.assertRaises(VM.GraphicalLoginDeadline) as caught:
            vm.login_session(VM.LIVE_USER, CHECKPOINT, 112, "final-probe")
        self.assertIs(caught.exception.__cause__, framing)

    def test_full_budget_framing_failure_is_not_reclassified(self):
        vm = self.instance()
        framing = VM.SerialTimeout("full 45 second framing failure")

        def timeout(*args, **kwargs):
            self.clock.sleep(kwargs["timeout"])
            raise framing

        vm.guest.check.side_effect = timeout
        with self.assertRaises(VM.SerialTimeout) as caught:
            vm.login_session(VM.LIVE_USER, CHECKPOINT, 145, "full-probe")
        self.assertIs(caught.exception, framing)

    def test_early_failure_on_short_probe_is_not_reclassified(self):
        vm = self.instance()
        failure = VM.SerialTimeout("early framing failure")
        vm.guest.check.side_effect = failure
        with self.assertRaises(VM.SerialTimeout) as caught:
            vm.login_session(VM.LIVE_USER, CHECKPOINT, 112, "early-probe")
        self.assertIs(caught.exception, failure)

    def test_serial_begin_and_end_share_one_command_budget(self):
        serial = mock.Mock()
        durations = []

        def expect(pattern, duration):
            durations.append(duration)
            if len(durations) == 1:
                self.clock.sleep(3)
                return "", "begin"
            return "command output", "__VM_END_1_abcdef12__0\n"

        serial.expect.side_effect = expect
        guest = VM.Guest(serial, SimpleNamespace(remaining=lambda timeout: timeout), self.output)
        with mock.patch.object(VM.uuid, "uuid4", return_value=SimpleNamespace(hex="abcdef123456")):
            self.assertEqual(guest.run("true", "budget", timeout=10), (0, "command output"))
        self.assertEqual(durations, [10, 7])

    def test_real_greeter_fixture_is_read_after_ocr_upscaling(self):
        if not shutil.which("tesseract"):
            self.skipTest("tesseract is not installed")
        work = self.output / "work"
        snapshots = self.output / "snapshots"
        work.mkdir()
        snapshots.mkdir()
        for relative, expected_x in (("treeland-0.12.0/008-ddm-login-03.png", 818.5),
                                     ("treeland-0.12.5/003-ddm-login-01.png", 779.0)):
            with self.subTest(fixture=relative):
                fixture = snapshots / Path(relative).name
                shutil.copyfile(ROOT / "testdata" / relative, fixture)
                vm = object.__new__(VM.VM)
                vm.output = self.output
                vm.work = work
                vm.snapshots = snapshots
                vm.phase = "test"
                vm.counter = 0
                vm.report = SimpleNamespace(deadline=time.monotonic() + 60)
                vm.screenshot = mock.Mock(return_value=fixture)
                screen = vm.screen()
                control = VM.password_control(screen)
                self.assertIsNotNone(control)
                self.assertEqual(control["anchor"], "treeland-0.12.0-password-hint")
                self.assertAlmostEqual(control["center_x"], expected_x, delta=3.0)
                self.assertIn("Please enter password", screen["text"])
                self.assertEqual(list(work.iterdir()), [])

    def test_default_key_timing_is_unchanged(self):
        qmp = object.__new__(VM.QMP)
        qmp.execute = mock.Mock()
        qmp.type("x")
        self.assertEqual(qmp.execute.call_args.args[1]["hold-time"], 30)
        qmp.type("A", hold_time=100)
        self.assertEqual(qmp.execute.call_args.args[1]["hold-time"], 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)
