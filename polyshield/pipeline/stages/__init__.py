"""Pipeline stages.

A stage's *analyser* is a plain function: it receives the path of the sample
and a small context dict (e.g. the declared extension and MIME type) and
returns a JSON-friendly dict. Analysers never touch the database, Flask
or the network. That is what lets them run inside the isolated child process.

The order of PIPELINE is the order stages run in. Build steps 2-5 add the
static, polyglot, feature, risk, sandbox and fusion stages here.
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
]
