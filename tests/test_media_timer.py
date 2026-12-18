# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the real init loop with a virtual clock and no network."""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


HOOK = Path(__file__).resolve().parents[1] / "packaging/homenet/media.init"


@unittest.skipUnless(shutil.which("sh"), "POSIX shell required")
class MediaTimer(unittest.TestCase):
    def ticks(self, statuses, header="AttemptFails", sequence="3 3 4", configured=True, slow=False, bursts=""):
        source = HOOK.read_text(encoding="utf8").replace("/proc/net/snmp", "snmp")
        source = source.replace("/usr/bin/homenet __media-check", "worker")
        source = source.replace("/usr/bin/homenet __media-hint", "worker")
        source = source.replace("/etc/homenet/intent.json", "intent")
        source = source.replace("/proc/uptime", "uptime")
        source = source.replace("/usr/bin/homenet __media-burst", "burst")
        harness = """
printf '100.00 0\\n' >uptime
clock=0
write_count() {
    opens=0
    case "$1" in *@*) opens=${1#*@}; set -- "${1%@*}";; esac
    printf 'Ip: other\nTcp: a b c d ActiveOpens f %s EstabResets\nTcp: 1 2 3 4 %s 6 %s %s\n' "$header" "$opens" "${1%:*}" "${1#*:}" >snmp
}
sample() {
    set -- $values
    if [ "$#" -gt 0 ]; then write_count "$1"; shift; values="$*"; fi
}
sleep() {
    clock=$((clock+$1))
    printf '%s.00 0\\n' "$((100+clock))" >uptime
    if [ "$clock" -gt 100 ]; then exit 3; fi
    if [ "$1" -eq 30 ]; then echo "$clock"; exit 0; fi
    sample
}
burst() {
    if [ -z "$bursts" ]; then return 0; fi
    echo "$((-clock))"
    set -- $bursts
    status=$1
    shift
    bursts="$*"
    return "$status"
}
worker() {
    echo "$clock"
    if [ "$slow" = 1 ]; then
        clock=$((clock+4))
        printf '%s.00 0\\n' "$((100+clock))" >uptime
    fi
    set -- $codes
    if [ "$#" -eq 0 ]; then exit 0; fi
    rc=$1
    shift
    codes="$*"
    return "$rc"
}
sample
"""
        with tempfile.TemporaryDirectory() as tmp:
            data = '{"fast_recovery":true}' if configured else '{}'
            (Path(tmp) / "intent").write_text(data, encoding="utf8")
            result = subprocess.run(
                ["sh", "-c", harness + source, "media", "monitor"],
                cwd=tmp, text=True, capture_output=True, timeout=5, check=True,
                env=dict(bursts=bursts, slow=str(int(slow)), header=header, values=sequence, codes=statuses, PATH="/usr/bin:/bin"),
            )
            return list(map(int, result.stdout.split()))

    def test_overlapping_first_failures(self):
        # Only the second completed slow worker can cover the one-second
        # wait. A fourth transition still backs off even if the pair flaps.
        self.assertEqual(self.ticks("30 33 30 30 30", slow=True), [0, 4, 8, 12, 20, 27])
        self.assertEqual(self.ticks("30 33 30 30"), [0, 0, 1, 4, 7])
        self.assertEqual(self.ticks("31 33 30", slow=True), [0, 4, 9, 13])
        self.assertEqual(self.ticks("32 30 33", slow=True), [0, 4, 8, 13])
        self.assertEqual(self.ticks("33 33 33 33", slow=True), [0, 4, 9, 13, 20])

    def test_slow_serial_overruns_keep_a_real_backoff(self):
        self.assertEqual(self.ticks("32 32 32 32", slow=True), [0, 4, 11, 15, 22])
        self.assertEqual(self.ticks("32 32 32 32"), [0, 0, 3, 3, 6])
        self.assertEqual(self.ticks("30 33 30 30 32 32", slow=True), [0, 4, 8, 12, 20, 24, 29])
        self.assertEqual(self.ticks("30 33 30 30 32 32 32 32", slow=True), [0, 4, 8, 12, 20, 24, 29, 33, 40])
        self.assertEqual(self.ticks("30 33 30 30 10 32 32", slow=True), [0, 4, 8, 12, 20, 27, 31, 38])

    def test_only_opted_in_healthy_front_can_wake(self):
        self.assertEqual(self.ticks("20"), [0, 4])
        self.assertEqual(self.ticks("0"), [0, 15])
        self.assertEqual(self.ticks("10"), [0, 3])
        self.assertEqual(self.ticks("20", configured=False), [30])

    def test_late_reset_hint_and_fallback(self):
        # A second reset arriving just after the 8-second sample was lost.
        self.assertEqual(self.ticks("20 20", sequence="3:0 3:0 3:1 3:1 3:1 3:2"), [0, 10, 25])
        self.assertEqual(self.ticks("20", sequence="3:0 3:1 3:1 3:1 3:1 3:1 3:2"), [0, 12])
        # Counter reset, malformed read, duplicate or missing event.
        for seq in ("3:1 3:1 3:0 3:8", "3:0 3:1 3:0 3:2", "3:0 3:x 3:2", "3:0 3:1 3:1", "3:0"):
            self.assertEqual(self.ticks("20", sequence=seq), [0, 15])
        self.assertEqual(self.ticks("21", sequence="3:0 3:4 3:4"), [0, 8])

    def test_serial_deadline_sleep_only(self):
        for seconds in range(7, 15):
            self.assertEqual(self.ticks(str(40+seconds), slow=True), [0, 4+seconds])
        for other in (46, 55):
            self.assertEqual(self.ticks(str(other)), [0, 15])

    def test_established_resets(self):
        self.assertEqual(self.ticks("20", sequence="3:1 3:2 3:3"), [0, 8])
        self.assertEqual(self.ticks("20 20", sequence="3:1 3:7 3:9"), [0, 8, 23])
        for seq in ("3:1 3:2", "3:5 3:1", "3:1 3:x"):
            self.assertEqual(self.ticks("20", sequence=seq), [0, 15])

    def test_short_request_burst_only_arms_local_reads(self):
        burst = "3@12 3@15 3@18"
        self.assertEqual(self.ticks("22 22 22 22 22 22", sequence=burst), [0, 8, 16, 24, 32, 40, 55])
        self.assertEqual(self.ticks("22 20", sequence=burst), [0, 8, 23])
        late = "3@1 3@1 3@1 3@1 3@1 3@7"
        self.assertEqual(self.ticks("22", sequence=late), [0, 10])
        for status in ("0", "20"):
            self.assertEqual(self.ticks(status, sequence=burst), [0, 15])
        for seq in ("3@9 3@14", "3@71 3@2", "3@2 3@x"):
            self.assertEqual(self.ticks("22", sequence=seq), [0, 15])
        self.assertEqual(self.ticks("22 10 30", sequence=burst), [0, 8, 11, 11])

    def test_low_memory_hint(self):
        burst = "3@12 3@15 3@18"
        self.assertEqual(self.ticks("23", sequence="3@1 3@6"), [0, 15])
        self.assertEqual(self.ticks("23 23 0 23 0 23", sequence=burst), [0, 15, 23, 30, 34, 45, 60])
        self.assertEqual(self.ticks("23 23 30 10", sequence=burst), [0, 15, 23, 23, 26])
        self.assertEqual(self.ticks("23 20", sequence=burst), [0, 15, 30])

    def test_capture_only_when_eligible(self):
        seq = "3@12 3@18"
        for cold in ("0", "20", "21"):
            self.assertEqual(self.ticks(cold, sequence=seq, bursts="10"), [0, 8 if cold == "21" else 15])
        self.assertEqual(self.ticks("23", sequence=seq, bursts="10"), [0, -2, 5])
        self.assertEqual(self.ticks("23", sequence=seq, bursts="0"), [0, -2, 15])
        self.assertEqual(self.ticks("22", sequence=seq, bursts="10"), [0, -2, 5])
        self.assertEqual(self.ticks("23", sequence="3@2 3@7", bursts="10"), [0, 15])

    def test_short_samples_throttled_across_intervals(self):
        opens = " ".join("3@" + str(6 * i) for i in range(40))
        ticks = self.ticks("23 23 0 23 0 23", sequence=opens, bursts="0 0")
        self.assertEqual(ticks, [0, -2, 15, 23, 30, 34, 45, -47, 60])
        # A confirmed request still cannot bypass the cooldown.
        self.assertEqual(self.ticks("22 22", sequence=opens, bursts="10 10"), [0, -2, 5, 13])

    def test_short_due_or_verified_recovery(self):
        self.assertEqual(self.ticks("11 12 10"), [0, 1, 3, 6])
        self.assertEqual(self.ticks("31 31 31 31"), [0, 0, 1, 4, 7])
        self.assertEqual(self.ticks("31 10 31"), [0, 0, 3, 3])
        self.assertEqual(self.ticks("30 30 30 31 31 31"), [0, 0, 1, 4, 4, 5, 8])

    def test_recovered_landing_gets_one_early_local_read(self):
        # Successful pool traffic and the selected member's alive flag can
        # recover at different times. Never accelerate unrelated idle ticks.
        self.assertEqual(self.ticks("31 23 0 23", sequence="3"), [0, 0, 4, 15, 30])
        self.assertEqual(self.ticks("31 23 30 10", sequence="3"), [0, 0, 4, 4, 7])
        self.assertEqual(self.ticks("31 31 23 0", sequence="3"), [0, 0, 1, 5, 16])
        self.assertEqual(self.ticks("31 20", sequence="3"), [0, 0, 15])
        self.assertEqual(self.ticks("31 22", sequence="3"), [0, 0, 15])
        self.assertEqual(self.ticks("30 23", sequence="3"), [0, 0, 15])
        self.assertEqual(self.ticks("31 23", header="Other"), [0, 0, 15])

    def test_recovery_is_not_held_back_by_prior_outage_checks(self):
        chain = "30 30 30 30 31 31 31 31"
        self.assertEqual(self.ticks(chain), [0, 0, 1, 4, 7, 7, 8, 11, 14])
        self.assertEqual(self.ticks("30 30 30 31 10 31 31"), [0, 0, 1, 4, 4, 7, 7, 8])

    def test_second_verified_recovery_after_landing_work(self):
        self.assertEqual(self.ticks("32 31 30 31 10"), [0, 0, 0, 1, 2, 5])
        self.assertEqual(self.ticks("31 30 31 30 31 31"), [0, 0, 1, 2, 5, 8, 11])
        self.assertEqual(self.ticks("31 30 31 23 0", sequence="3"), [0, 0, 1, 2, 6, 17])
        self.assertEqual(self.ticks("31 30 30 31"), [0, 0, 1, 4, 7])

    def test_serial_deadline_crossing_is_bounded(self):
        self.assertEqual(self.ticks("32 32 32 32"), [0, 0, 3, 3, 6])
        self.assertEqual(self.ticks("31 32 31 32"), [0, 0, 0, 1, 4])
        self.assertEqual(self.ticks("32 10 32 0"), [0, 0, 3, 3, 18])

    def test_memory_drop_during_burst(self):
        burst = "3@12 3@15 3@18"
        self.assertEqual(self.ticks("22 23 0 23 0 23", sequence=burst), [0, 8, 16, 23, 27, 38, 53])
        self.assertEqual(self.ticks("22 23 30 10", sequence=burst), [0, 8, 16, 16, 19])
        self.assertEqual(self.ticks("22 23 0 20", sequence=burst), [0, 8, 16, 23, 38])

    def test_download_sampling(self):
        self.assertEqual(self.ticks("21 21 20", sequence="1 2 3 4 5 6 7"), [0, 2, 10, 12])
        self.assertEqual(self.ticks("21 20", header="Other"), [0, 8, 23])

    def test_event_wakeup_and_missing_counter_keep_timer(self):
        # Test the production wait loop with a synthetic TCP counter. A
        # missing hint, reset counter or lost sample must keep the timer.
        for seq in ("4 4 4", "9 1 1", "0 0 0"):
            self.assertEqual(self.ticks("20", sequence=seq), [0, 15])
        self.assertEqual(self.ticks("20", sequence="1 2"), [0, 2])
        self.assertEqual(self.ticks("20", header="Unknown", sequence="1 2"), [0, 15])
        # A new observation must never grant a network probe by itself.
        self.assertEqual(self.ticks("0 0", sequence="1 2 3 4"), [0, 15, 30])

    def test_noise_cannot_trigger_back_to_back_wakes(self):
        self.assertEqual(self.ticks("20 20 20", sequence="1 2 3 4 5"), [0, 2, 17, 19])

    def test_recovered_front_gets_one_immediate_pass(self):
        self.assertEqual(self.ticks("30 0"), [0, 0, 15])
        self.assertEqual(self.ticks("30 10"), [0, 0, 3])
        self.assertEqual(self.ticks("30 30 30 30"), [0, 0, 1, 4, 7])
        self.assertEqual(self.ticks("30 30 10 30 0"), [0, 0, 1, 4, 4, 19])

    def test_second_recovery_earns_credit_only_once_after_slow_io(self):
        self.assertEqual(self.ticks("31 31 31 31", slow=True), [0, 4, 8, 15, 22])
        self.assertEqual(self.ticks("31 32 31 31", slow=True), [0, 4, 8, 12, 19])
        self.assertEqual(self.ticks("30 30 30 31 31", slow=True), [0, 4, 9, 13, 17, 21])
        self.assertEqual(self.ticks("31 30 31", slow=True), [0, 4, 9, 13])
        self.assertEqual(self.ticks("31 31 23 0", sequence="3", slow=True), [0, 4, 8, 16, 31])

    def test_paired_overdue_after_verified_slow_recovery(self):
        self.assertEqual(self.ticks("32 31 32 32 32", slow=True), [0, 4, 8, 13, 17, 24])
        self.assertEqual(self.ticks("32 31 32 32 32"), [0, 0, 0, 3, 3, 6])
        self.assertEqual(self.ticks("32 30 32", slow=True), [0, 4, 8, 15])
        self.assertEqual(self.ticks("32 31 10", slow=True), [0, 4, 8, 15])

    def test_slow_handoff_only_credited_once(self):
        self.assertEqual(self.ticks("30 30 30 30 30", slow=True), [0, 4, 9, 13, 20, 27])

    def test_fallback_timer(self):
        self.assertEqual(self.ticks("20", header="Other"), [0, 15])
        for seq in ("", "5", "5 4", "5 x", "5 5 5"):
            self.assertEqual(self.ticks("20", sequence=seq), [0, 15])
