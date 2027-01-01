"""Entropy: how random the bytes look, from 0 (all identical) to 8 (pure noise).

Typical values: zeros 0, plain text 4-5, program code 5-6.5, compressed data
(JPEG, PNG, ZIP) 7.5-8, encrypted data ~8. High entropy is normal for many
formats, so it is only ever one clue among others; what matters is where a
change happens (e.g. random-looking bytes after a picture has ended).

The file is measured in 4 KB windows, which gives a "heartbeat line" of the
file. Sudden jumps between neighbouring windows are reported.
"""

import numpy as np

WINDOW = 4096
PROFILE_POINTS = 256  # the line is shrunk to at most this many points for reports
JUMP_THRESHOLD = 2.0  # a change of 2 bits/byte between neighbouring windows is a "jump"
MAX_JUMPS = 20


def shannon(data) -> float:
    """Shannon entropy in bits per byte (0-8)."""
    if len(data) == 0:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    probabilities = counts[counts > 0] / len(data)
    return float(-(probabilities * np.log2(probabilities)).sum())


def window_entropies(data, window: int = WINDOW) -> np.ndarray:
    """Entropy of every full window (a final partial window is included if large enough)."""
    array = np.frombuffer(data, dtype=np.uint8)
    values = [shannon(array[start : start + window]) for start in range(0, len(array), window)]
    if len(values) > 1 and len(array) % window and len(array) % window < window // 4:
        values.pop()  # a tiny last window is too small to measure reliably
    return np.array(values, dtype=float)


def profile(data, window: int = WINDOW) -> dict:
    values = window_entropies(data, window)
    if values.size == 0:
        return {"window": window, "windows": 0, "points": [], "jumps": []}

    # Shrink the line for reports: average neighbouring windows into at most 256 points.
    buckets = np.array_split(values, min(PROFILE_POINTS, values.size))
    points = [round(float(bucket.mean()), 3) for bucket in buckets]

    jumps = []
    for index in range(1, values.size):
        change = values[index] - values[index - 1]
        if abs(change) >= JUMP_THRESHOLD:
            jumps.append(
                {
                    "offset": index * window,
                    "from": round(float(values[index - 1]), 2),
                    "to": round(float(values[index]), 2),
                }
            )
            if len(jumps) >= MAX_JUMPS:
                break

    return {
        "window": window,
        "windows": int(values.size),
        "min": round(float(values.min()), 3),
        "max": round(float(values.max()), 3),
        "mean": round(float(values.mean()), 3),
        "std": round(float(values.std()), 3),
        "points": points,
        "jumps": jumps,
    }
