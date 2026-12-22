"""Machine-learning anomaly detection on system metrics (brief section 1).

A Local Outlier Factor model is trained per node on that node's own recent history of
CPU, memory, disk, load and process count. It compares each new reading with its nearest
neighbours in that history, so it finds unusual *combinations*, such as normal CPU with
an unusual process count, which a per-metric z-score cannot see. Features are scaled by
their usual spread, with a floor, so tiny natural jitter is not mistaken for a change.

It is a second opinion, not a trigger on its own. Its flag is a weak signal: the
correlation engine only acts when it agrees with the statistical detector, so a
model that drifts cannot cause recovery actions by itself.
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass
from datetime import datetime

import numpy as np
from sklearn.neighbors import LocalOutlierFactor

from ..config import AnomalyML

FEATURES = ("cpu", "mem", "disk", "load1", "procs")
# The smallest spread each feature is assumed to have: 2 % CPU, 2 % memory, 1 % disk,
# 0.25 load and 5 processes.
FLOORS = np.array([2.0, 2.0, 1.0, 0.25, 5.0])
LABELS = {"cpu": "CPU", "mem": "memory", "disk": "disk", "load1": "load", "procs": "process count"}


@dataclass(frozen=True)
class MLAnomaly:
    node_id: str
    ts: datetime
    score: float
    feature: str
    value: float
    usual: float
    explanation: str


class _NodeModel:
    def __init__(self, maxlen: int):
        self.history: deque[list[float]] = deque(maxlen=maxlen)
        self.model: LocalOutlierFactor | None = None
        self.mean = None
        self.std = None
        self.since_fit = 0
        self.streak = 0


class MLAnomalyDetector:
    def __init__(self, cfg: AnomalyML, history: int = 720):
        self.cfg = cfg
        self.history = history
        self._nodes: dict[str, _NodeModel] = {}

    def _node(self, node_id: str) -> _NodeModel:
        if node_id not in self._nodes:
            self._nodes[node_id] = _NodeModel(self.history)
        return self._nodes[node_id]

    @staticmethod
    def vector(row: dict) -> list[float] | None:
        values = [row.get(f) for f in FEATURES]
        if any(v is None or (isinstance(v, float) and math.isnan(v)) for v in values[:3]):
            return None
        return [float(v if v is not None else 0.0) for v in values]

    def seed(self, node_id: str, rows: list[dict]) -> None:
        state = self._node(node_id)
        for row in rows:
            v = self.vector(row)
            if v:
                state.history.append(v)
        self._fit(state)

    def _fit(self, state: _NodeModel) -> None:
        if len(state.history) < self.cfg.min_samples:
            return
        data = np.array(state.history)
        state.mean = data.mean(axis=0)
        state.std = np.maximum(data.std(axis=0), FLOORS)
        state.model = LocalOutlierFactor(
            n_neighbors=20, novelty=True, contamination=self.cfg.contamination,
        ).fit((data - state.mean) / state.std)
        state.since_fit = 0

    def observe(self, node_id: str, ts: datetime, row: dict) -> MLAnomaly | None:
        if not self.cfg.enabled:
            return None
        v = self.vector(row)
        if v is None:
            return None
        state = self._node(node_id)
        found = None
        if state.model is not None:
            scaled = (np.array(v) - state.mean) / state.std
            score = float(state.model.decision_function([scaled])[0])
            if score < 0:
                state.streak += 1
            else:
                state.streak = 0
            if state.streak >= self.cfg.consecutive:
                deviation = np.abs(scaled)
                index = int(deviation.argmax())
                feature = FEATURES[index]
                found = MLAnomaly(
                    node_id=node_id, ts=ts, score=round(score, 4), feature=feature,
                    value=round(v[index], 1), usual=round(float(state.mean[index]), 1),
                    explanation=(f"The machine-learning model found an unusual pattern, mostly "
                                 f"{LABELS[feature]} at {v[index]:.0f} (usually {state.mean[index]:.0f})"),
                )
                state.streak = 0
        # Anomalous samples are kept out of training so an attack cannot become the new normal.
        if found is None and state.streak == 0:
            state.history.append(v)
            state.since_fit += 1
            if state.model is None or state.since_fit >= self.cfg.retrain_every:
                self._fit(state)
        return found
