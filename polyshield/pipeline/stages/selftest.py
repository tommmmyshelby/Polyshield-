"""Deliberately misbehaving analysers, used only to prove the isolation limits work.

Each one imitates something a hostile file could make a real parser do. They
are never part of PIPELINE.
"""

import time


def ok(path: str, context: dict | None = None) -> dict:
    return {"ok": True, "path_given": bool(path)}


def hang(path: str, context: dict | None = None) -> dict:
    while True:  # an infinite loop, like a parser stuck on a crafted file
        time.sleep(0.1)


def burn_cpu(path: str, context: dict | None = None) -> dict:
    while True:  # pure CPU use
        pass


def eat_memory(path: str, context: dict | None = None) -> dict:
    blocks = []
    while True:  # like a decompression bomb expanding in memory
        blocks.append(bytearray(50 * 1024 * 1024))


def write_file(path: str, context: dict | None = None) -> dict:
    with open("written-by-analyser.bin", "wb") as handle:
        handle.write(b"x" * 1024)
    return {"wrote": True}


def crash(path: str, context: dict | None = None) -> dict:
    raise RuntimeError("parser crashed")


def huge_output(path: str, context: dict | None = None) -> dict:
    return {"data": "x" * (20 * 1024 * 1024)}
