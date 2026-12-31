"""Deliberately misbehaving analysers, used only to prove the isolation limits work.

Each one imitates something a hostile file could make a real parser do. They
are never part of PIPELINE.
"""

import time


def ok(path: str) -> dict:
    return {"ok": True, "path_given": bool(path)}


def hang(path: str) -> dict:
    while True:  # an infinite loop, like a parser stuck on a crafted file
        time.sleep(0.1)


def burn_cpu(path: str) -> dict:
    while True:  # pure CPU use
        pass


def eat_memory(path: str) -> dict:
    blocks = []
    while True:  # like a decompression bomb expanding in memory
        blocks.append(bytearray(50 * 1024 * 1024))


def write_file(path: str) -> dict:
    with open("written-by-analyser.bin", "wb") as handle:
        handle.write(b"x" * 1024)
    return {"wrote": True}


def crash(path: str) -> dict:
    raise RuntimeError("parser crashed")


def huge_output(path: str) -> dict:
    return {"data": "x" * (20 * 1024 * 1024)}
