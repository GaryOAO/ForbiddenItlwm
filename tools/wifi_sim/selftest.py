"""Check the reporter using a previous live run as input, leaving it untouched."""
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import redirect_stdout
import io
import shutil
import json
import sys
from report import compare


def test(source):
    with TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
        out = Path(tmp)
        shutil.copy(source / "manifest.json", out)
        for path in source.glob("candidate*.json"):
            shutil.copy(path, out)
            shutil.copy(path, out / path.name.replace("candidate", "base"))
        assert compare(out, False, True) == 0
        path = out / "candidate-dynamic.json"
        rows = json.loads(path.read_text())
        rows[0]["end"] = "ff" + rows[0]["nativeEnd"][2:]
        path.write_text(json.dumps(rows))
        assert compare(out, False) == 1
        report = json.loads((out / "report.json").read_text())
        assert report["checks"]["live end"]["new"] == ["0"]
        assert report["changedRows"]["dynamic"] == [0]
        shutil.copy(path, out / "base-dynamic.json")
        assert compare(out, False) == 0
        assert compare(out, True) == 1
        rows.pop()
        path.write_text(json.dumps(rows))
        try:
            compare(out, False)
        except AssertionError:
            return
        raise AssertionError("truncated trace accepted")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    test(Path(sys.argv[1]))
    print("Identical replay, injected mismatch, strict mode and truncation passed")
