from importlib import import_module
from pathlib import Path

import pytest

from egopulse.localapi.v1.local_api_pb2 import RetrieveMemoryResponse
from egopulse.task.v1.task_pb2 import TaskCommand

SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src"


@pytest.mark.parametrize(
    "source", sorted(SOURCE_ROOT.rglob("*_pb2.py")), ids=lambda path: path.stem
)
def test_generated_module_loads_from_this_checkout(source: Path) -> None:
    relative = source.relative_to(SOURCE_ROOT)
    module = import_module(".".join(relative.with_suffix("").parts))
    assert Path(module.__file__).resolve() == source
    assert module.DESCRIPTOR.name == relative.as_posix().removesuffix("_pb2.py") + ".proto"


def test_generated_task_command_round_trips() -> None:
    command = TaskCommand()
    encoded = command.SerializeToString()
    decoded = TaskCommand.FromString(encoded)
    assert decoded.WhichOneof("command") is None


@pytest.mark.parametrize("outcome", [None, "result", "error"])
def test_retrieve_memory_preserves_outcome_presence(outcome: str | None) -> None:
    response = RetrieveMemoryResponse()
    if outcome is not None:
        getattr(response, outcome).SetInParent()
    decoded = RetrieveMemoryResponse.FromString(response.SerializeToString())
    assert decoded.WhichOneof("outcome") == outcome
