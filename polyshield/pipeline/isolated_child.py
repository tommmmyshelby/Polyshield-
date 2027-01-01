"""Entry point of the isolated child process (started by isolation.py).

Reads one request from stdin: {"analyser": "module:function", "path": "...", "context": {...}},
runs that analyser and writes one JSON reply to stdout. Only analysers inside
polyshield.pipeline.stages can be run.
"""

import importlib
import json
import re
import sys

ANALYSER_PATTERN = re.compile(r"^[a-z_]+:[a-z_]+$")


def main() -> int:
    try:
        request = json.loads(sys.stdin.buffer.read())
        analyser = request["analyser"]
        if not ANALYSER_PATTERN.match(analyser):
            raise ValueError(f"invalid analyser name {analyser!r}")
        module_name, function_name = analyser.split(":")
        module = importlib.import_module(f"polyshield.pipeline.stages.{module_name}")
        result = getattr(module, function_name)(request["path"], request.get("context") or {})
        reply = {"ok": True, "result": result}
    except MemoryError:
        reply = {"ok": False, "error": "it ran out of memory (memory limit reached)"}
    except Exception as exc:  # report any analyser error as data, not a crash
        reply = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:500]}

    sys.stdout.write(json.dumps(reply))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
