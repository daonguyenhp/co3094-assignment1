from __future__ import annotations

from dataclasses import dataclass
import logging
import math
import time
from typing import Any, Dict, Optional


_LOGGER = logging.getLogger("streaprous.udp_congestion")


@dataclass(frozen=True)
class CongestionConfig:

    mss: int = 512
    initial_cwnd_segments: float = 1.0
    initial_ssthresh_segments: float = 16.0
    cubic_beta: float = 0.7
    cubic_c: float = 0.4
    fast_convergence: bool = False
    initial_rtt_seconds: float = 0.1


class CongestionController:

    SUPPORTED_ALGORITHMS = ("reno", "cubic")

    def __init__(
        self,
        algorithm: str = "cubic",
        *,
        config: Optional[CongestionConfig] = None,
    ) -> None:
        name = str(algorithm).strip().lower()
        if name not in self.SUPPORTED_ALGORITHMS:
            raise ValueError("algorithm must be 'reno' or 'cubic'")

        cfg = config or CongestionConfig()
        if cfg.mss <= 0:
            raise ValueError("mss must be positive")
        if cfg.initial_cwnd_segments <= 0:
            raise ValueError("initial_cwnd_segments must be positive")
        if cfg.initial_ssthresh_segments < 2:
            raise ValueError("initial_ssthresh_segments must be at least 2")
        if name == "cubic" and not 0.5 < cfg.cubic_beta < 1.0:
            raise ValueError("cubic_beta must be between 0.5 and 1.0")
        if cfg.cubic_c <= 0:
            raise ValueError("cubic_c must be positive")
        if cfg.initial_rtt_seconds <= 0:
            raise ValueError("initial_rtt_seconds must be positive")

        self.algorithm = name
        self.mss = int(cfg.mss)
        self.beta = float(cfg.cubic_beta) if name == "cubic" else 0.5
        self.cubic_c = float(cfg.cubic_c)
        self.fast_convergence = bool(cfg.fast_convergence)
        self._cwnd = float(cfg.initial_cwnd_segments)
        self._ssthresh = float(cfg.initial_ssthresh_segments)
        self._cwnd_prior = self._cwnd
        self._rtt = float(cfg.initial_rtt_seconds)

        self._w_max: Optional[float] = None
        self._w_est = self._cwnd
        self._k_seconds = 0.0
        self._epoch_start: Optional[float] = None
        self._epoch_paused = 0.0
        self._application_limited_since: Optional[float] = None
        self._after_timeout = False
        self._last_recovery_end = -1
        self._last_now: Optional[float] = None
        self._event_count = 0

    @property
    def cwnd_bytes(self) -> float:
        return self._cwnd * self.mss

    @property
    def ssthresh_bytes(self) -> float:
        return self._ssthresh * self.mss

    @property
    def w_max_bytes(self) -> Optional[float]:
        return None if self._w_max is None else self._w_max * self.mss

    @property
    def k_seconds(self) -> float:
        return self._k_seconds

    @property
    def in_slow_start(self) -> bool:
        return self._cwnd < self._ssthresh

    def available_to_send(self, rwnd_bytes: int, in_flight_bytes: int) -> int:
        rwnd = max(0, int(rwnd_bytes))
        in_flight = max(0, int(in_flight_bytes))
        effective_limit = min(math.floor(self.cwnd_bytes), rwnd)
        return max(0, effective_limit - in_flight)

    def set_application_limited(
        self, limited: bool, *, now: Optional[float] = None
    ) -> None:
        current = self._clock(now)
        if limited and self._application_limited_since is None:
            self._application_limited_since = current
        elif not limited and self._application_limited_since is not None:
            paused = max(0.0, current - self._application_limited_since)
            if self._epoch_start is not None:
                self._epoch_paused += paused
            self._application_limited_since = None

    def on_ack(
        self,
        acked_bytes: int,
        *,
        rtt_seconds: Optional[float] = None,
        application_limited: bool = False,
        now: Optional[float] = None,
    ) -> bool:
        current = self._clock(now)
        if application_limited:
            self.set_application_limited(True, now=current)
            return False
        if self._application_limited_since is not None:
            self.set_application_limited(False, now=current)

        acknowledged = max(0, int(acked_bytes))
        if acknowledged == 0:
            return False
        if rtt_seconds is not None:
            measured_rtt = float(rtt_seconds)
            if measured_rtt > 0 and math.isfinite(measured_rtt):
                self._rtt = measured_rtt

        old_cwnd = self._cwnd
        acknowledged_segments = acknowledged / self.mss
        if self._cwnd < self._ssthresh:
            self._cwnd += min(1.0, acknowledged_segments)
            if self._cwnd >= self._ssthresh:
                self._cwnd_prior = self._cwnd
        elif self.algorithm == "reno":
            self._cwnd += acknowledged_segments / max(self._cwnd, 1.0)
        else:
            self._cubic_ack(acknowledged_segments, current)

        if not math.isfinite(self._cwnd):
            self._cwnd = old_cwnd
            raise OverflowError("congestion window became non-finite")
        changed = self._cwnd > old_cwnd
        if changed:
            self._emit("ACK")
        return changed

    def on_loss(
        self,
        recovery_end: int,
        *,
        timeout: bool = False,
        flight_size_bytes: Optional[int] = None,
        now: Optional[float] = None,
    ) -> bool:
        self._clock(now)
        boundary = int(recovery_end)
        if boundary < 0:
            raise ValueError("recovery_end must be non-negative")
        if boundary <= self._last_recovery_end:
            return False

        prior_cwnd = self._cwnd
        flight = prior_cwnd if flight_size_bytes is None else max(
            0.0, float(flight_size_bytes) / self.mss
        )
        if self.algorithm == "cubic":
            if (
                self.fast_convergence
                and self._w_max is not None
                and prior_cwnd < self._w_max
            ):
                self._w_max = prior_cwnd * (1.0 + self.beta) / 2.0
            else:
                self._w_max = prior_cwnd
            self._ssthresh = max(2.0, flight * self.beta)
        else:
            self._ssthresh = max(2.0, flight * 0.5)

        self._cwnd_prior = prior_cwnd
        self._cwnd = 1.0 if timeout else max(2.0, self._ssthresh)
        self._last_recovery_end = boundary
        self._epoch_start = None
        self._epoch_paused = 0.0
        self._w_est = self._cwnd
        self._k_seconds = 0.0
        self._after_timeout = bool(timeout)
        self._emit("RTO" if timeout else "LOSS")
        return True

    def snapshot(
        self,
        *,
        rwnd_bytes: Optional[int] = None,
        in_flight_bytes: int = 0,
        rtt_seconds: Optional[float] = None,
        rto_seconds: Optional[float] = None,
        retransmissions: int = 0,
        delivered_bytes: int = 0,
        elapsed_seconds: Optional[float] = None,
    ) -> Dict[str, Any]:
        rwnd = None if rwnd_bytes is None else max(0, int(rwnd_bytes))
        in_flight = max(0, int(in_flight_bytes))
        effective = (
            None if rwnd is None else min(math.floor(self.cwnd_bytes), rwnd)
        )
        duration = (
            None if elapsed_seconds is None else max(0.0, float(elapsed_seconds))
        )
        throughput = None
        if duration is not None and duration > 0:
            throughput = max(0, int(delivered_bytes)) / duration
        return {
            "algorithm": self.algorithm,
            "cwnd_bytes": self.cwnd_bytes,
            "ssthresh_bytes": self.ssthresh_bytes,
            "rwnd_bytes": rwnd,
            "in_flight_bytes": in_flight,
            "effective_window_bytes": effective,
            "rtt_seconds": self._rtt if rtt_seconds is None else rtt_seconds,
            "rto_seconds": rto_seconds,
            "retransmissions": max(0, int(retransmissions)),
            "throughput_bytes_per_second": throughput,
            "w_max_bytes": self.w_max_bytes,
            "k_seconds": self._k_seconds,
            "epoch_seconds": self._epoch_elapsed(self._last_now or 0.0),
            "reno_estimate_segments": (
                self._w_est if self.algorithm == "cubic" else None
            ),
            "event_count": self._event_count,
        }

    def format_stats(self, *, event: str, **metrics: Any) -> str:
        values = self.snapshot(**metrics)
        return (
            f"[UDP-CC] alg={values['algorithm']} event={event} "
            f"cwnd={values['cwnd_bytes']:.1f} ssthresh={values['ssthresh_bytes']:.1f} "
            f"rwnd={values['rwnd_bytes']} inflight={values['in_flight_bytes']} "
            f"rtt={values['rtt_seconds']} rto={values['rto_seconds']} "
            f"retransmits={values['retransmissions']} "
            f"throughput_Bps={values['throughput_bytes_per_second']} "
            f"Wmax={values['w_max_bytes']} K={values['k_seconds']:.6f}"
        )

    def _cubic_ack(self, acknowledged_segments: float, now: float) -> None:
        self._start_epoch(now)
        elapsed = self._epoch_elapsed(now)
        window = max(self._cwnd, 1.0)
        w_max = self._w_max if self._w_max is not None else window
        cubic_now = w_max + self.cubic_c * (elapsed - self._k_seconds) ** 3
        cubic_after_rtt = w_max + self.cubic_c * (
            elapsed + self._rtt - self._k_seconds
        ) ** 3
        target = max(window, min(1.5 * window, cubic_after_rtt))

        alpha = 3.0 * (1.0 - self.beta) / (1.0 + self.beta)
        if self._w_est >= self._cwnd_prior:
            alpha = 1.0
        self._w_est += alpha * acknowledged_segments / window

        if cubic_now < self._w_est:
            new_cwnd = max(window, self._w_est)
        else:
            increment = max(0.0, target - window) / window
            new_cwnd = min(
                target,
                window
                + min(increment * acknowledged_segments, acknowledged_segments),
            )
        self._cwnd = max(window, new_cwnd)

    def _start_epoch(self, now: float) -> None:
        if self._epoch_start is not None:
            return
        self._epoch_start = now
        self._epoch_paused = 0.0
        if self._w_max is None or self._after_timeout:
            self._w_max = self._cwnd
            self._k_seconds = 0.0
        else:
            distance = max(0.0, (self._w_max - self._cwnd) / self.cubic_c)
            self._k_seconds = distance ** (1.0 / 3.0)
        self._w_est = self._cwnd
        self._after_timeout = False

    def _epoch_elapsed(self, now: float) -> float:
        if self._epoch_start is None:
            return 0.0
        elapsed = max(0.0, now - self._epoch_start - self._epoch_paused)
        if self._application_limited_since is not None:
            elapsed -= max(0.0, now - self._application_limited_since)
        return max(0.0, elapsed)

    def _clock(self, now: Optional[float]) -> float:
        current = time.monotonic() if now is None else float(now)
        if not math.isfinite(current):
            raise ValueError("now must be finite")
        if self._last_now is not None and current < self._last_now:
            raise ValueError("now must be monotonic")
        self._last_now = current
        return current

    def _emit(self, event: str) -> None:
        self._event_count += 1
        _LOGGER.debug(
            "[UDP-CC] alg=%s event=%s cwnd=%.1f ssthresh=%.1f Wmax=%s K=%.6f",
            self.algorithm,
            event,
            self.cwnd_bytes,
            self.ssthresh_bytes,
            self.w_max_bytes,
            self._k_seconds,
        )
