"""Unsupervised Isolation Forest anomaly detection and online change-point engines."""

from __future__ import annotations

import copy
import math
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any

import numpy as np
from scipy.stats import t as student_t
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES: tuple[str, ...] = (
    "subdomain_entropy",
    "max_label_len",
    "digit_ratio",
    "consonant_run",
    "nxdomain_z",
    "beacon_score",
    "tunneling_score",
    "txt_ratio",
    "qpm_z",
)


@dataclass(slots=True)
class AnomalyPrediction:
    """Calibrated anomaly prediction with severity and explainable feature reasons."""

    anomaly_score: float
    is_anomaly: bool
    severity: str
    reasons: list[str]
    raw_decision: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ChangePointEvent:
    """Online change-point detection trigger emitted by Page-Hinkley or BOCPD."""

    ts_ms: int
    metric: str
    detector: str
    baseline_mean: float
    observed_mean: float
    delta_pct: float
    confidence: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _generate_normal_baseline(n: int = 400, seed: int = 42) -> np.ndarray:
    """Generate realistic healthy DNS traffic feature vectors for cold-start safety."""
    rng = np.random.default_rng(seed)
    # ~30% of healthy DNS traffic is apex or 'www.*' (0.0 subdomain entropy);
    # ~70% is standard named subdomains ('api', 'cdn', 'static-assets', etc.).
    is_zero_ent = rng.random(size=n) < 0.30
    subdomain_entropy = np.where(
        is_zero_ent,
        0.0,
        np.clip(rng.normal(1.85, 0.48, size=n), 0.5, 2.95),
    )
    max_label_len = np.clip(rng.normal(8.5, 3.0, size=n), 2.0, 17.0)
    digit_ratio = np.clip(rng.exponential(0.025, size=n), 0.0, 0.20)
    consonant_run = np.clip(rng.poisson(2.2, size=n), 0.0, 5.0).astype(np.float64)
    nxdomain_z = np.clip(rng.normal(0.0, 0.70, size=n), -1.5, 2.0)
    beacon_score = np.clip(rng.beta(1.5, 4.0, size=n) * 0.62, 0.0, 0.56)
    tunneling_score = np.clip(rng.beta(1.2, 8.0, size=n) * 0.38, 0.0, 0.32)
    txt_ratio = np.clip(rng.beta(1.0, 14.0, size=n) * 0.30, 0.0, 0.25)
    qpm_z = np.clip(rng.normal(0.0, 0.80, size=n), -2.0, 2.2)

    return np.column_stack(
        [
            subdomain_entropy,
            max_label_len,
            digit_ratio,
            consonant_run,
            nxdomain_z,
            beacon_score,
            tunneling_score,
            txt_ratio,
            qpm_z,
        ]
    )


class DomainAnomalyDetector:
    """Isolation Forest + StandardScaler anomaly scorer with cold-start baseline & explanations."""

    def __init__(self, contamination: float = 0.03, random_state: int = 42) -> None:
        self._lock = threading.RLock()
        self.contamination = contamination
        self.random_state = random_state
        self._scaler = StandardScaler()
        self._model = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=random_state,
            n_jobs=1,
        )
        self._baseline_means = np.zeros(len(FEATURE_NAMES), dtype=np.float64)
        self._baseline_stds = np.ones(len(FEATURE_NAMES), dtype=np.float64)
        self._decision_center = 0.0
        self._decision_scale = 0.08
        self.trained_samples = 0
        self.is_cold_start = True
        self.last_fit_ts_ms = int(time.time() * 1000)

        baseline = _generate_normal_baseline(n=400, seed=random_state)
        self._fit_matrix(baseline, cold_start=True)

    def _fit_matrix(self, matrix: np.ndarray, cold_start: bool) -> None:
        with self._lock:
            scaler = StandardScaler()
            scaled = scaler.fit_transform(matrix)
            model = IsolationForest(
                n_estimators=150,
                contamination=self.contamination,
                random_state=self.random_state,
                n_jobs=1,
            )
            model.fit(scaled)

            # Calibrate raw decision function against baseline percentiles
            raw_df = model.decision_function(scaled)
            # In sklearn IsolationForest, <0 indicates anomaly; invert so higher = more anomalous
            inv_scores = -raw_df
            p97 = float(np.percentile(inv_scores, 97))
            p50 = float(np.percentile(inv_scores, 50))
            scale = max(0.03, (p97 - p50) * 0.60)

            self._scaler = scaler
            self._model = model
            self._baseline_means = np.asarray(scaler.mean_, dtype=np.float64)
            self._baseline_stds = np.maximum(
                np.asarray(scaler.scale_, dtype=np.float64), 1e-4
            )
            # Keep decision center strictly >= 0.015 so normal inliers (raw_df >= 0) stay < 0.50
            self._decision_center = max(0.015, min(0.06, p97 + 0.015))
            self._decision_scale = scale
            self.trained_samples = int(matrix.shape[0])
            self.is_cold_start = cold_start
            self.last_fit_ts_ms = int(time.time() * 1000)

    def fit_from_records(self, feature_rows: list[list[float]] | np.ndarray) -> bool:
        """Refit Isolation Forest periodically from observed 9-dim DuckDB records."""
        arr = np.asarray(feature_rows, dtype=np.float64)
        if arr.ndim != 2 or arr.shape[1] != len(FEATURE_NAMES) or arr.shape[0] < 30:
            return False

        # Anchor small historical datasets with a lightweight normal prior so variance stays healthy
        if arr.shape[0] < 200:
            prior = _generate_normal_baseline(n=200 - arr.shape[0], seed=self.random_state)
            combined = np.vstack([arr, prior])
            self._fit_matrix(combined, cold_start=False)
        else:
            self._fit_matrix(arr, cold_start=False)
        return True

    @staticmethod
    def build_vector(
        subdomain_entropy: float,
        max_label_len: int | float,
        digit_ratio: float,
        consonant_run: int | float,
        nxdomain_z: float,
        beacon_score: float,
        tunneling_score: float,
        txt_ratio: float,
        qpm_z: float,
    ) -> list[float]:
        """Build ordered 9-dimensional feature vector."""
        return [
            float(subdomain_entropy),
            float(max_label_len),
            float(digit_ratio),
            float(consonant_run),
            float(nxdomain_z),
            float(beacon_score),
            float(tunneling_score),
            float(txt_ratio),
            float(qpm_z),
        ]

    def _explain(self, vec: np.ndarray) -> list[str]:
        """Produce human-readable deviation explanations ordered by standardized impact."""
        impacts: list[tuple[float, str]] = []
        sub_ent, max_len, dig_rat, cons_run, nxd_z, beacon, tunnel, txt_rat, qpm_z = vec

        z = (vec - self._baseline_means) / self._baseline_stds

        if sub_ent >= 3.1 or (sub_ent >= 2.85 and z[0] >= 2.2):
            impacts.append(
                (
                    max(z[0], (sub_ent - 2.5) * 2.5),
                    f"High subdomain Shannon entropy ({sub_ent:.2f} bits vs baseline {self._baseline_means[0]:.2f})",
                )
            )
        if max_len >= 18 or (max_len >= 15 and z[1] >= 2.3):
            impacts.append(
                (
                    max(z[1], (max_len - 12.0) / 4.0),
                    f"Unusually long DNS label ({int(round(max_len))} chars)",
                )
            )
        if dig_rat >= 0.25 or (dig_rat >= 0.18 and z[2] >= 2.3):
            impacts.append(
                (
                    max(z[2], dig_rat * 8.0),
                    f"Elevated digit ratio in host label ({dig_rat * 100:.0f}%)",
                )
            )
        if cons_run >= 6 or (cons_run >= 5 and z[3] >= 2.3):
            impacts.append(
                (
                    max(z[3], cons_run / 2.0),
                    f"Abnormal consonant run ({int(round(cons_run))} consecutive consonants)",
                )
            )
        if nxd_z >= 3.0 or (nxd_z >= 2.5 and z[4] >= 2.5):
            impacts.append(
                (
                    max(z[4], nxd_z),
                    f"Elevated NXDOMAIN spike z-score ({nxd_z:.2f}σ)",
                )
            )
        if beacon >= 0.68 or (beacon >= 0.60 and z[5] >= 2.5):
            impacts.append(
                (
                    max(z[5], beacon * 6.0),
                    f"Periodic C2 beaconing cadence detected (score {beacon:.2f})",
                )
            )
        if tunnel >= 0.55 or (tunnel >= 0.45 and z[6] >= 2.5):
            impacts.append(
                (
                    max(z[6], tunnel * 6.0),
                    f"DNS tunneling behavior suspected (score {tunnel:.2f})",
                )
            )
        if txt_rat >= 0.45 or (txt_rat >= 0.35 and z[7] >= 2.5):
            impacts.append(
                (
                    max(z[7], txt_rat * 5.0),
                    f"High TXT/tunnel record ratio ({txt_rat * 100:.0f}%)",
                )
            )
        if qpm_z >= 3.0 or (qpm_z >= 2.5 and z[8] >= 2.5):
            impacts.append(
                (
                    max(z[8], qpm_z),
                    f"Query-rate burst above baseline ({qpm_z:.2f}σ)",
                )
            )

        impacts.sort(key=lambda item: item[0], reverse=True)
        return [msg for _, msg in impacts[:4]]

    @staticmethod
    def _severity_from_score(score: float) -> str:
        if score >= 0.85:
            return "critical"
        if score >= 0.70:
            return "high"
        if score >= 0.50:
            return "medium"
        return "low"

    def score_batch(
        self, feature_rows: list[list[float]] | np.ndarray
    ) -> list[AnomalyPrediction]:
        """Score a batch of 9-dim feature vectors into calibrated AnomalyPredictions."""
        arr = np.asarray(feature_rows, dtype=np.float64)
        if arr.size == 0:
            return []
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)

        with self._lock:
            scaled = self._scaler.transform(arr)
            raw_df = self._model.decision_function(scaled)
            center = self._decision_center
            scale = self._decision_scale
            means = self._baseline_means.copy()
            stds = self._baseline_stds.copy()

        results: list[AnomalyPrediction] = []
        for idx in range(arr.shape[0]):
            vec = arr[idx]
            df_val = float(raw_df[idx])
            inv = -df_val

            # Smooth logistic calibration of Isolation Forest decision function
            logit = (inv - center) / max(scale, 0.02)
            logit = max(-30.0, min(30.0, logit))
            if_prob = 1.0 / (1.0 + math.exp(-logit))

            # Multivariate z-norm boosts obvious single-signal threats (e.g., pure beacon)
            z_vec = np.maximum(0.0, (vec - means) / stds)
            max_z = float(np.max(z_vec))
            z_boost = 0.0
            if max_z >= 3.5:
                z_boost = min(0.30, (max_z - 3.0) * 0.06)

            score = min(1.0, max(0.0, if_prob + z_boost * (1.0 - if_prob)))
            reasons = self._explain(vec)
            is_anom = score >= 0.55
            if is_anom and not reasons:
                top_idx = int(np.argmax(np.abs((vec - means) / stds)))
                reasons = [
                    f"Multivariate Isolation Forest outlier led by {FEATURE_NAMES[top_idx]}"
                ]

            results.append(
                AnomalyPrediction(
                    anomaly_score=round(score, 6),
                    is_anomaly=is_anom,
                    severity=self._severity_from_score(score),
                    reasons=reasons,
                    raw_decision=round(df_val, 6),
                )
            )
        return results

    def score_one(self, vector: list[float] | np.ndarray) -> AnomalyPrediction:
        """Score a single 9-dim feature vector."""
        return self.score_batch([list(vector)])[0]

    def status(self) -> dict[str, Any]:
        """Return detector health and calibration metadata."""
        with self._lock:
            return {
                "model_type": "IsolationForest",
                "feature_names": list(FEATURE_NAMES),
                "trained_samples": self.trained_samples,
                "is_cold_start": self.is_cold_start,
                "last_fit_ts_ms": self.last_fit_ts_ms,
                "contamination": self.contamination,
            }


class _PageHinkleyTracker:
    """Two-sided standardized Page-Hinkley / CUSUM online change-point detector."""

    def __init__(
        self,
        metric: str,
        min_scale: float,
        delta: float = 0.5,
        threshold: float = 4.5,
        warmup: int = 6,
    ) -> None:
        self.metric = metric
        self.min_scale = min_scale
        self.delta = delta
        self.threshold = threshold
        self.warmup = warmup
        self.history: deque[float] = deque(maxlen=60)
        self.recent_divergence: list[float] = []
        self.cusum_pos = 0.0
        self.cusum_neg = 0.0
        self.cooldown = 0

    def update(self, ts_ms: int, value: float) -> ChangePointEvent | None:
        x = float(value)
        if len(self.history) < self.warmup:
            self.history.append(x)
            return None

        if self.cooldown > 0:
            self.cooldown -= 1
            self.history.append(x)
            return None

        arr = np.asarray(self.history, dtype=np.float64)
        base_mean = float(np.mean(arr))
        base_std = max(float(np.std(arr)), self.min_scale)
        z = (x - base_mean) / base_std

        prev_pos, prev_neg = self.cusum_pos, self.cusum_neg
        self.cusum_pos = max(0.0, self.cusum_pos + z - self.delta)
        self.cusum_neg = max(0.0, self.cusum_neg - z - self.delta)

        if self.cusum_pos > prev_pos or self.cusum_neg > prev_neg:
            self.recent_divergence.append(x)
        else:
            self.recent_divergence.clear()

        peak_stat = max(self.cusum_pos, self.cusum_neg)
        if peak_stat >= self.threshold:
            obs_mean = (
                float(np.mean(self.recent_divergence))
                if self.recent_divergence
                else x
            )
            denom = abs(base_mean) if abs(base_mean) > 1e-6 else self.min_scale
            delta_pct = ((obs_mean - base_mean) / denom) * 100.0
            confidence = min(0.99, max(0.65, 0.70 + 0.05 * (peak_stat - self.threshold)))

            # Reset baseline into the post-change regime
            self.history.clear()
            for v in self.recent_divergence[-3:]:
                self.history.append(v)
            self.cusum_pos = 0.0
            self.cusum_neg = 0.0
            self.recent_divergence.clear()
            self.cooldown = 2

            return ChangePointEvent(
                ts_ms=ts_ms,
                metric=self.metric,
                detector="page_hinkley",
                baseline_mean=round(base_mean, 4),
                observed_mean=round(obs_mean, 4),
                delta_pct=round(delta_pct, 2),
                confidence=round(confidence, 4),
            )

        # Only append steady-state points to baseline when not actively accumulating drift
        if peak_stat < 1.0:
            self.history.append(x)
        return None


class _BOCPDTracker:
    """Bayesian Online Change-Point Detection (Adams & MacKay 2007) with Student-t posterior."""

    def __init__(
        self,
        metric: str,
        min_scale: float,
        hazard_lambda: float = 50.0,
        warmup: int = 6,
        max_run_length: int = 120,
    ) -> None:
        self.metric = metric
        self.min_scale = min_scale
        self.hazard = 1.0 / max(2.0, hazard_lambda)
        self.warmup = warmup
        self.max_run_length = max_run_length

        self._warmup_vals: list[float] = []
        self._initialized = False

        # Normal-Inverse-Gamma prior parameters (calibrated after warmup)
        self._mu0 = 0.0
        self._kappa0 = 0.25
        self._alpha0 = 1.0
        self._beta0 = min_scale**2

        # Run-length posterior and sufficient statistics arrays
        self._R = np.array([1.0], dtype=np.float64)
        self._mu = np.array([0.0], dtype=np.float64)
        self._kappa = np.array([0.25], dtype=np.float64)
        self._alpha = np.array([1.0], dtype=np.float64)
        self._beta = np.array([min_scale**2], dtype=np.float64)

        self._prev_map_run = 0
        self._regime_vals: deque[float] = deque(maxlen=60)
        self._cooldown = 0

    def _init_prior_from_warmup(self) -> None:
        arr = np.asarray(self._warmup_vals, dtype=np.float64)
        mu = float(np.mean(arr))
        var = max(float(np.var(arr)), self.min_scale**2)
        self._mu0 = mu
        self._kappa0 = 0.15
        self._alpha0 = 1.0
        self._beta0 = var

        self._R = np.array([1.0], dtype=np.float64)
        self._mu = np.array([self._mu0], dtype=np.float64)
        self._kappa = np.array([self._kappa0], dtype=np.float64)
        self._alpha = np.array([self._alpha0], dtype=np.float64)
        self._beta = np.array([self._beta0], dtype=np.float64)
        self._initialized = True

        for v in self._warmup_vals:
            self._step_posterior(v)
            self._regime_vals.append(v)

    def _step_posterior(self, x: float) -> tuple[float, int]:
        # Predictive Student-t probability for every active run length
        df = 2.0 * self._alpha
        scale = np.sqrt(self._beta * (self._kappa + 1.0) / (self._alpha * self._kappa))
        scale = np.maximum(scale, self.min_scale * 0.5)
        pred_probs = student_t.pdf(x, df=df, loc=self._mu, scale=scale)
        pred_probs = np.maximum(pred_probs, 1e-300)

        growth = self._R * pred_probs * (1.0 - self.hazard)
        # Under Adams & MacKay (2007), a changepoint at step t draws x_t from the prior (index 0)
        cp_prob = float(pred_probs[0] * self.hazard * float(np.sum(self._R)))

        R_new = np.empty(len(growth) + 1, dtype=np.float64)
        R_new[0] = cp_prob
        R_new[1:] = growth
        total = float(np.sum(R_new))
        if total <= 0:
            R_new[0] = 1.0
            R_new[1:] = 0.0
        else:
            R_new /= total

        # Conjugate Normal-Inverse-Gamma update
        mu_next = (self._kappa * self._mu + x) / (self._kappa + 1.0)
        kappa_next = self._kappa + 1.0
        alpha_next = self._alpha + 0.5
        beta_next = self._beta + (
            self._kappa * (x - self._mu) ** 2
        ) / (2.0 * (self._kappa + 1.0))

        self._mu = np.concatenate(([self._mu0], mu_next))[: self.max_run_length]
        self._kappa = np.concatenate(([self._kappa0], kappa_next))[: self.max_run_length]
        self._alpha = np.concatenate(([self._alpha0], alpha_next))[: self.max_run_length]
        self._beta = np.concatenate(([self._beta0], beta_next))[: self.max_run_length]
        self._R = R_new[: self.max_run_length]
        self._R /= max(float(np.sum(self._R)), 1e-12)

        short_run_mass = float(np.sum(self._R[: min(3, len(self._R))]))
        map_run = int(np.argmax(self._R))
        return short_run_mass, map_run

    def update(self, ts_ms: int, value: float) -> ChangePointEvent | None:
        x = float(value)
        if not self._initialized:
            self._warmup_vals.append(x)
            if len(self._warmup_vals) >= self.warmup:
                self._init_prior_from_warmup()
                self._prev_map_run = int(np.argmax(self._R))
            return None

        short_mass, map_run = self._step_posterior(x)

        if self._cooldown > 0:
            self._cooldown -= 1
            self._prev_map_run = map_run
            self._regime_vals.append(x)
            return None

        arr = np.asarray(self._regime_vals, dtype=np.float64)
        base_mean = float(np.mean(arr)) if len(arr) > 0 else self._mu0
        base_std = max(float(np.std(arr)) if len(arr) > 1 else self.min_scale, self.min_scale)
        z_shift = abs(x - base_mean) / base_std

        triggered = (
            self._prev_map_run >= 4
            and z_shift >= 2.0
            and (short_mass >= 0.45 or map_run <= 2)
        )
        self._prev_map_run = map_run

        if triggered:
            denom = abs(base_mean) if abs(base_mean) > 1e-6 else self.min_scale
            delta_pct = ((x - base_mean) / denom) * 100.0
            confidence = min(0.99, max(0.65, 0.55 + 0.40 * short_mass))

            # Adapt prior center lightly toward new regime while keeping reset clean
            self._regime_vals.clear()
            self._regime_vals.append(x)
            self._mu0 = x
            self._cooldown = 2

            return ChangePointEvent(
                ts_ms=ts_ms,
                metric=self.metric,
                detector="bocpd",
                baseline_mean=round(base_mean, 4),
                observed_mean=round(x, 4),
                delta_pct=round(delta_pct, 2),
                confidence=round(confidence, 4),
            )

        self._regime_vals.append(x)
        return None


class OnlineChangePointEngine:
    """Dual Page-Hinkley + BOCPD monitor across qpm, nxdomain_rate, and mean_entropy."""

    METRICS: tuple[tuple[str, float], ...] = (
        ("qpm", 2.0),
        ("nxdomain_rate", 0.03),
        ("mean_entropy", 0.20),
    )

    def __init__(self, warmup: int = 6) -> None:
        self._lock = threading.RLock()
        self.warmup = warmup
        self._ph: dict[str, _PageHinkleyTracker] = {
            name: _PageHinkleyTracker(metric=name, min_scale=scale, warmup=warmup)
            for name, scale in self.METRICS
        }
        self._bocpd: dict[str, _BOCPDTracker] = {
            name: _BOCPDTracker(metric=name, min_scale=scale, warmup=warmup)
            for name, scale in self.METRICS
        }

    def update(
        self,
        ts_ms: int,
        qpm: float,
        nxdomain_rate: float,
        mean_entropy: float,
    ) -> list[ChangePointEvent]:
        """Push one 1-minute metric observation and return any detected change-points."""
        observations = {
            "qpm": float(qpm),
            "nxdomain_rate": float(nxdomain_rate),
            "mean_entropy": float(mean_entropy),
        }
        emitted: list[ChangePointEvent] = []
        with self._lock:
            for name, val in observations.items():
                ph_ev = self._ph[name].update(ts_ms, val)
                if ph_ev is not None:
                    emitted.append(ph_ev)
                bo_ev = self._bocpd[name].update(ts_ms, val)
                if bo_ev is not None:
                    emitted.append(bo_ev)
        return emitted

    def preview(
        self,
        ts_ms: int,
        qpm: float,
        nxdomain_rate: float,
        mean_entropy: float,
    ) -> list[ChangePointEvent]:
        """Evaluate an in-progress minute bucket non-destructively without mutating state."""
        with self._lock:
            clone = OnlineChangePointEngine(warmup=self.warmup)
            clone._ph = copy.deepcopy(self._ph)
            clone._bocpd = copy.deepcopy(self._bocpd)
        return clone.update(
            ts_ms=ts_ms,
            qpm=qpm,
            nxdomain_rate=nxdomain_rate,
            mean_entropy=mean_entropy,
        )
