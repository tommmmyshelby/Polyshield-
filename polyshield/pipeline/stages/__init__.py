"""Pipeline stages.

A stage's *analyser* is a plain function: it receives the path of the sample
and a context dict (the declared extension and MIME type, plus the results
of the earlier stages under "previous") and returns a JSON-friendly dict.
Analysers never touch the database, Flask or the network. That is what
lets them run inside the isolated child process.

The order of PIPELINE is the order stages run in. Later build steps add
the feature, risk, sandbox and fusion stages here.
"""

from collections.abc import Callable
from dataclasses import dataclass

from polyshield.pipeline.stages import intake


@dataclass(frozen=True)
class Stage:
    name: str
    analyser: str  # "module:function" inside polyshield.pipeline.stages
    isolated: bool = True  # run in the resource-limited child process
    check: Callable[[dict, dict], str | None] | None = None  # parent-side check of the result


PIPELINE: list[Stage] = [
    Stage(name="intake", analyser="intake:analyse", check=intake.check),
    Stage(name="identify", analyser="identify:analyse"),
    Stage(name="static", analyser="static:analyse"),
    Stage(name="validate", analyser="validate:analyse"),
    # Reads only the earlier results, never the file, so it needs no isolation.
    Stage(name="polyglot", analyser="polyglot:analyse", isolated=False),
]
