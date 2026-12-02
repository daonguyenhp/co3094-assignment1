"""Deterministic unit tests for the UDP application-stream CC controller."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
STREAPROUS_ROOT = REPO_ROOT / "CO3094_streaprous"
if str(STREAPROUS_ROOT) not in sys.path:
    sys.path.insert(0, str(STREAPROUS_ROOT))

from apps.congestion_control import CongestionConfig, CongestionController  # noqa: E402


class UdpCongestionControlTests(unittest.TestCase):
    def make_controller(
        self,
        algorithm: str,
        *,
        cwnd: float = 1.0,
        ssthresh: float = 16.0,
        fast_convergence: bool = False,
    ) -> CongestionController:
        return CongestionController(
            algorithm,
            config=CongestionConfig(
                mss=512,
                initial_cwnd_segments=cwnd,
                initial_ssthresh_segments=ssthresh,
                fast_convergence=fast_convergence,
                initial_rtt_seconds=0.1,
            ),
        )

    def test_algorithm_selection_and_effective_send_window(self) -> None:
        controller = self.make_controller("cubic", cwnd=4, ssthresh=8)
        self.assertEqual(controller.algorithm, "cubic")
        self.assertEqual(controller.available_to_send(4096, 512), 1536)
        self.assertEqual(controller.available_to_send(1024, 768), 256)
        self.assertEqual(controller.available_to_send(0, 0), 0)
        with self.assertRaises(ValueError):
            self.make_controller("bbr")

    def test_reno_slow_start_and_linear_congestion_avoidance(self) -> None:
        controller = self.make_controller("reno", cwnd=1, ssthresh=3)
        self.assertTrue(controller.on_ack(512, now=0.1))
        self.assertEqual(controller.cwnd_bytes, 1024)
        self.assertTrue(controller.on_ack(512, now=0.2))
        self.assertEqual(controller.cwnd_bytes, 1536)
        self.assertFalse(controller.in_slow_start)
        self.assertTrue(controller.on_ack(512, now=0.3))
        self.assertAlmostEqual(controller.cwnd_bytes, 1536 + 512 / 3, places=6)
        before = controller.cwnd_bytes
        self.assertFalse(controller.on_ack(0, now=0.4))
        self.assertEqual(controller.cwnd_bytes, before)

    def test_cubic_has_cubic_epoch_and_reno_friendly_growth(self) -> None:
        cubic = self.make_controller("cubic", cwnd=8, ssthresh=8)
        cubic.on_loss(100, flight_size_bytes=8 * 512, now=0.0)
        cubic.on_ack(512, now=0.0, rtt_seconds=0.1)
        cubic.on_ack(512, now=1.0, rtt_seconds=0.1)
        stats = cubic.snapshot()
        self.assertEqual(stats["algorithm"], "cubic")
        self.assertGreater(cubic.cwnd_bytes, 5.6 * 512)
        self.assertEqual(cubic.w_max_bytes, 8 * 512)
        expected_k = ((8.0 - 5.6) / 0.4) ** (1.0 / 3.0)
        self.assertAlmostEqual(cubic.k_seconds, expected_k, places=9)
        expected_target = 8.0 + 0.4 * (1.1 - expected_k) ** 3
        first_post_loss_cwnd = 5.6 + (3 * (1 - 0.7) / (1 + 0.7)) / 5.6
        expected_cwnd = first_post_loss_cwnd + (
            (expected_target - first_post_loss_cwnd) / first_post_loss_cwnd
        )
        self.assertAlmostEqual(cubic.cwnd_bytes / 512, expected_cwnd, places=8)

        # The same loss applies a different multiplicative decrease than Reno.
        reno = self.make_controller("reno", cwnd=8, ssthresh=8)
        reno.on_loss(100, flight_size_bytes=8 * 512, now=0.0)
        self.assertEqual(reno.cwnd_bytes, 4 * 512)
        self.assertGreater(cubic.cwnd_bytes, reno.cwnd_bytes)

    def test_loss_uses_algorithm_beta_and_reduces_once_per_round(self) -> None:
        cubic = self.make_controller("cubic", cwnd=10, ssthresh=10)
        self.assertTrue(cubic.on_loss(100, flight_size_bytes=10 * 512, now=1.0))
        self.assertAlmostEqual(cubic.ssthresh_bytes, 7 * 512)
        self.assertAlmostEqual(cubic.cwnd_bytes, 7 * 512)
        after_first_loss = cubic.cwnd_bytes
        self.assertFalse(cubic.on_loss(100, flight_size_bytes=10 * 512, now=1.1))
        self.assertEqual(cubic.cwnd_bytes, after_first_loss)

        reno = self.make_controller("reno", cwnd=10, ssthresh=10)
        self.assertTrue(reno.on_loss(100, flight_size_bytes=10 * 512, now=1.0))
        self.assertAlmostEqual(reno.cwnd_bytes, 5 * 512)

    def test_fast_convergence_updates_wmax_only_when_enabled(self) -> None:
        controller = self.make_controller(
            "cubic", cwnd=10, ssthresh=10, fast_convergence=True
        )
        controller.on_loss(100, flight_size_bytes=10 * 512, now=1.0)
        self.assertTrue(controller.on_ack(512, now=1.1))
        # Cause a later loss round while the current window is below old Wmax.
        old_w_max = controller.w_max_bytes
        self.assertTrue(
            controller.on_loss(
                200,
                flight_size_bytes=int(controller.cwnd_bytes),
                now=2.0,
            )
        )
        self.assertLess(controller.w_max_bytes, old_w_max)

    def test_timeout_uses_cubic_ssthresh_and_reno_cwnd_reset(self) -> None:
        controller = self.make_controller("cubic", cwnd=10, ssthresh=10)
        self.assertTrue(
            controller.on_loss(
                100, timeout=True, flight_size_bytes=10 * 512, now=1.0
            )
        )
        self.assertEqual(controller.cwnd_bytes, 512)
        self.assertEqual(controller.ssthresh_bytes, 7 * 512)
        for index in range(1, 8):
            controller.on_ack(512, now=1.0 + index * 0.1)
        self.assertFalse(controller.in_slow_start)
        self.assertEqual(controller.k_seconds, 0.0)
        self.assertEqual(controller.w_max_bytes, 7 * 512)

    def test_application_limited_period_does_not_advance_cubic_epoch(self) -> None:
        paused = self.make_controller("cubic", cwnd=8, ssthresh=8)
        reference = self.make_controller("cubic", cwnd=8, ssthresh=8)
        paused.on_ack(512, now=0.0)
        reference.on_ack(512, now=0.0)

        paused.set_application_limited(True, now=1.0)
        self.assertFalse(paused.on_ack(512, now=10.0, application_limited=True))
        paused.set_application_limited(False, now=10.0)
        paused.on_ack(512, now=10.1)
        reference.on_ack(512, now=1.1)
        self.assertAlmostEqual(paused.cwnd_bytes, reference.cwnd_bytes, places=6)

    def test_rtt_changes_target_but_time_without_ack_does_not_grow_cwnd(self) -> None:
        low_rtt = self.make_controller("cubic", cwnd=8, ssthresh=8)
        high_rtt = self.make_controller("cubic", cwnd=8, ssthresh=8)
        low_rtt.on_loss(100, flight_size_bytes=8 * 512, now=0.0)
        high_rtt.on_loss(100, flight_size_bytes=8 * 512, now=0.0)
        low_rtt.on_ack(512, now=0.0, rtt_seconds=0.05)
        high_rtt.on_ack(512, now=0.0, rtt_seconds=0.9)
        before_low = low_rtt.cwnd_bytes
        before_high = high_rtt.cwnd_bytes
        low_rtt.on_ack(0, now=1.0, rtt_seconds=0.05)
        high_rtt.on_ack(0, now=1.0, rtt_seconds=0.9)
        self.assertEqual(low_rtt.cwnd_bytes, high_rtt.cwnd_bytes)
        self.assertEqual(before_low, before_high)
        low_rtt.on_ack(512, now=1.0, rtt_seconds=0.05)
        high_rtt.on_ack(512, now=1.0, rtt_seconds=0.9)
        self.assertGreater(high_rtt.cwnd_bytes, low_rtt.cwnd_bytes)

    def test_snapshot_contains_integration_metrics_and_throughput(self) -> None:
        controller = self.make_controller("cubic", cwnd=4, ssthresh=8)
        snapshot = controller.snapshot(
            rwnd_bytes=1024,
            in_flight_bytes=256,
            rtt_seconds=0.08,
            rto_seconds=0.4,
            retransmissions=2,
            delivered_bytes=4096,
            elapsed_seconds=2.0,
        )
        self.assertEqual(snapshot["effective_window_bytes"], 1024)
        self.assertEqual(snapshot["in_flight_bytes"], 256)
        self.assertEqual(snapshot["rto_seconds"], 0.4)
        self.assertEqual(snapshot["retransmissions"], 2)
        self.assertEqual(snapshot["throughput_bytes_per_second"], 2048)
        line = controller.format_stats(
            event="ACK",
            rwnd_bytes=1024,
            in_flight_bytes=256,
            rtt_seconds=0.08,
            rto_seconds=0.4,
            retransmissions=2,
            delivered_bytes=4096,
            elapsed_seconds=2.0,
        )
        self.assertIn("Wmax=", line)

    def test_invalid_clock_and_config_are_rejected(self) -> None:
        controller = self.make_controller("cubic")
        controller.on_ack(512, now=1.0)
        with self.assertRaises(ValueError):
            controller.on_ack(512, now=0.9)
        with self.assertRaises(ValueError):
            CongestionController(config=CongestionConfig(mss=0))


if __name__ == "__main__":
    unittest.main()
