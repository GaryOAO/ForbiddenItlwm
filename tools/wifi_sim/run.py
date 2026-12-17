"""Isolated differential runner. Execute only trusted revisions."""

import uuid, argparse, hashlib, json, os, shutil, subprocess, sys, tempfile, traceback
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parents[1]
paths = ["itl80211", "include", "tests", "itlwm", "ForbiddenItlwm"]


def git(*args):
    return subprocess.check_output(["git", *args], cwd=root)


def snapshot(ref, dest):
    dest.mkdir()
    if ref == "WORKTREE":
        for path in git(
            "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *paths
        ).split(b"\0"):
            if not path:
                continue
            p = Path(os.fsdecode(path))
            if (root / p).is_file():
                (dest / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root / p, dest / p)
        rev = "WORKTREE@" + git("rev-parse", "HEAD").decode().strip()
    else:
        rev = git("rev-parse", "--verify", ref + "^{commit}").decode().strip()
        subprocess.run(
            ["tar", "-xf", "-", "-C", dest],
            input=git("archive", rev, *paths),
            check=True,
        )
    digest = hashlib.sha256()
    for p in sorted(dest.rglob("*")):
        if p.is_file():
            digest.update(
                str(p.relative_to(dest)).encode()
                + b"\0"
                + hashlib.sha256(p.read_bytes()).digest()
            )
    return dict(revision=rev, sha256=digest.hexdigest())


def main():
    if not __debug__ or os.getenv("PYTHONOPTIMIZE"):
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="HEAD")
    parser.add_argument("--candidate", default="WORKTREE")
    parser.add_argument(
        "--live",
        action="store_true",
        help="emulate local 25G342 native code in Unicorn",
    )
    parser.add_argument("--seed", type=int, default=210)
    parser.add_argument("--cases", type=int, default=512)
    parser.add_argument("--fail-on-change", action="store_true")
    parser.add_argument(
        "--interleavings",
        action="store_true",
        help="include cross-callback and link checks (R-B fixtures)",
    )
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--out", type=Path)
    a = parser.parse_args()
    if not 1 <= a.cases <= 100000:
        parser.error("cases must be 1..100000")
    out = a.out or root / "build" / "wifi_sim" / uuid.uuid4().hex[:12]
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    print(out, flush=True)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UBSAN_OPTIONS="halt_on_error=1")
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        try:
            meta = {
                n: snapshot(ref, work / n)
                for n, ref in [("base", a.base), ("candidate", a.candidate)]
            }

            meta.update(
                interleavings=a.interleavings,
                seed=a.seed,
                cases=a.cases if a.live else 0,
                python=sys.version,
                compiler=subprocess.check_output(["clang++", "--version"]).decode(),
                suite={
                    p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in [
                        *here.glob("*.py"),
                        here / "ba.cpp.in",
                        here / "reference.json",
                    ]
                },
            )
            matrix = root / "tests/wifi_interleavings.py"
            if a.interleavings:
                for path in [
                    matrix,
                    *matrix.with_name("wifi_cases").glob("*.in"),
                    *[
                        root / "tests" / n
                        for n in (
                            "wcl_scan_join_recover.py",
                            "iwx_key_recovery.py",
                            "iwx_m4_group_sync.py",
                            "awdl_shared_phy.py",
                        )
                    ],
                ]:
                    meta["suite"][str(path.relative_to(root))] = hashlib.sha256(
                        path.read_bytes()
                    ).hexdigest()
            (out / "manifest.json").write_text(json.dumps(meta, indent=2))
            for name in (
                ["diff", "scan", "telemetry", "end"]
                + (["native", "dynamic"] if a.live else [])
                + (["interleavings"] if a.interleavings else [])
            ):
                print(name, flush=True)
                args = [str(a.seed), str(a.cases)] if name == "dynamic" else []
                script = here / (name + ".py")
                if name == "interleavings":
                    script, args = matrix, ["--compare"]
                with (out / (name + ".log")).open("w") as f:
                    subprocess.run(
                        [sys.executable, "-B", script, *args],
                        cwd=work,
                        env=env,
                        stdout=f,
                        stderr=subprocess.STDOUT,
                        check=True,
                        timeout=300,
                    )
                if (
                    name == "native"
                    and (work / "reference.json").read_bytes()
                    != (here / "reference.json").read_bytes()
                ):
                    raise ValueError("local reference drift")
        finally:
            for p in work.glob("*.json"):
                shutil.copy(p, out)
    from report import compare

    return compare(out, a.strict, a.fail_on_change)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
