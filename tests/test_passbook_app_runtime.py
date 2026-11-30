# SPDX-License-Identifier: Apache-2.0
"""The app runs its own command line on its own interpreter, and a release carries both."""
from __future__ import annotations

import importlib.util
import io
import json
import re
import sys
import tarfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]


def _staging():
    spec = importlib.util.spec_from_file_location("stage_runtime", REPO / "scripts/stage-runtime.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_platform_a_release_is_built_for_has_a_pinned_interpreter():
    """A release cannot be handed a different interpreter than the one that was tested: each download is named
    by version and refused unless it hashes to its pin."""
    stage = _staging()
    workflow = (REPO / ".github/workflows/release.yml").read_text(encoding="utf-8")
    targets = set(re.findall(r"target: (\S+)", workflow))
    assert targets, "no targets in the release workflow"
    pinned = {stage.WINDOWS_TARGET, *stage.UNIX_RUNTIMES}
    assert targets <= pinned, f"built with no pinned interpreter: {sorted(targets - pinned)}"
    for target, (digest, platforms) in stage.UNIX_RUNTIMES.items():
        assert re.fullmatch(r"[0-9a-f]{64}", digest), target
        assert platforms, target
    assert re.fullmatch(r"[0-9a-f]{64}", stage.PYTHON_SHA256)


def test_what_goes_into_the_interpreter_beside_the_standard_library_is_pinned_by_hash():
    """`cryptography>=41` used to be resolved afresh at every release, from whatever the index served that day,
    into the program that holds the vault's key."""
    stage = _staging()
    for requirements in {stage.REQUIREMENTS, *stage.REQUIREMENTS_FOR.values()}:
        lines = [line for line in requirements.read_text(encoding="utf-8").splitlines()
                 if line.strip() and not line.lstrip().startswith("#")]
        named = [line for line in lines if not line.lstrip().startswith("--hash")]
        assert any(line.startswith("cryptography==") for line in named), requirements.name
        assert all("==" in line for line in named), f"{requirements.name}: not pinned to a version: {named}"
        assert sum("--hash=sha256:" in line for line in lines) >= len(named), requirements.name
    source = (REPO / "scripts/stage-runtime.py").read_text(encoding="utf-8")
    assert '"--require-hashes"' in source and '"--no-compile"' in source
    assert "cryptography>=41" not in source.split('"""', 2)[2], "resolved by range again"


def test_a_staged_interpreter_is_one_program_with_no_links_and_nothing_a_developer_needs(tmp_path, monkeypatch):
    """The cut that staging makes, on a stand-in archive: one interpreter under one name, no symlinks (a
    bundler may copy one as its target, or not at all), no test suite or pip, nothing compiled by another
    Python, and the release's number beside the modules."""
    stage = _staging()
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as bundle:
        def add(name: str, body: bytes = b"x", link: str = "") -> None:
            info = tarfile.TarInfo(f"python/{name}")
            if link:
                info.type, info.linkname = tarfile.SYMTYPE, link
                bundle.addfile(info)
            else:
                info.size, info.mode = len(body), 0o755
                bundle.addfile(info, io.BytesIO(body))
        add("bin/python3.12", b"the interpreter")
        add("bin/python3", link="python3.12")
        add("bin/python", link="python3.12")
        add("bin/pip3", b"#!/build/machine/python")
        add("include/python3.12/Python.h")
        add("lib/python3.12/os.py")
        add("lib/python3.12/test/test_os.py")
        add("lib/python3.12/__pycache__/os.cpython-312.pyc")
        add("lib/python3.12/site-packages/pip/__init__.py")
        add("lib/libpython3.12.so.1.0", b"the library")
        add("lib/libpython3.12.so", link="libpython3.12.so.1.0")
        add("lib/libpython3.so", b"the stable-ABI stub, which names libpython3.12.so.1.0")
        # The real Linux archive's terminfo is hard links that `data` refuses, as resolving outside the
        # folder. v1.10.37's first build stopped on one. They sit in a folder that is pruned anyway.
        hard = tarfile.TarInfo("python/share/terminfo/1/1178")
        hard.type, hard.linkname = tarfile.LNKTYPE, "../a/adm1178"
        bundle.addfile(hard)
    target = "x86_64-unknown-linux-gnu"
    name = f"cpython-{stage.UNIX_PYTHON_VERSION}+{stage.UNIX_RELEASE}-{target}-install_only_stripped.tar.gz"
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / name).write_bytes(archive.getvalue())
    import hashlib

    monkeypatch.setitem(stage.UNIX_RUNTIMES, target, (hashlib.sha256(archive.getvalue()).hexdigest(), ["any"]))
    monkeypatch.setattr(stage, "RUNTIME_DIR", tmp_path / "runtime")
    monkeypatch.setattr(stage, "ROOT", tmp_path)

    def wheels(site: Path, platforms: list, requirements: Path = stage.REQUIREMENTS) -> None:
        assert requirements == stage.requirements_for(target)
        (site / "cryptography/hazmat/bindings").mkdir(parents=True)
        (site / "cryptography/hazmat/bindings/_rust.abi3.so").write_bytes(b"compiled")
    monkeypatch.setattr(stage, "add_cryptography", wheels)

    if not hasattr(tarfile, "data_filter"):
        # A Python with no extraction filters (3.9 before 3.9.17, as CI's 3.9 is) is refused rather than
        # allowed to extract unfiltered. The release stages on a newer one; the cut itself is proven there.
        with pytest.raises(SystemExit, match="extraction filters"):
            stage.stage_unix_runtime(cache, target)
        assert not (tmp_path / "runtime").exists()
        return

    stage.stage_unix_runtime(cache, target)

    runtime = tmp_path / "runtime"
    assert [path.name for path in (runtime / "bin").iterdir()] == ["python3"]
    assert (runtime / "bin/python3").read_bytes() == b"the interpreter"
    assert not [path for path in runtime.rglob("*") if path.is_symlink()]
    assert (runtime / "lib/libpython3.12.so").read_bytes() == b"the library", "a link became a missing file"
    for gone in ("include", "share", "lib/python3.12/test", "lib/python3.12/__pycache__",
                 "lib/python3.12/site-packages/pip"):
        assert not (runtime / gone).exists(), f"{gone} was carried"
    assert (runtime / "lib/python3.12/os.py").exists()

    # A download that is not the pinned one is refused, and not left in the cache to be used next time.
    (cache / name).write_bytes(b"something else")
    with pytest.raises(SystemExit):
        stage.stage_unix_runtime(cache, target)
    assert not (cache / name).exists()


def test_an_interpreter_with_python_built_in_carries_no_shared_python_library(tmp_path):
    """The stub `libpython3.so` names `libpython3.12.so.1.0`; dropping one and not the other left the AppImage tool
    a library that points at nothing, and it refused to build."""
    stage = _staging()
    lib = tmp_path / "lib"
    (lib / "python3.12").mkdir(parents=True)
    for name in ("libpython3.12.so.1.0", "libpython3.12.so", "libpython3.so", "libpython3.12.dylib", "libffi.so.8"):
        (lib / name).write_bytes(b"x")

    gone = stage.drop_libpython(lib)

    assert gone == ["libpython3.12.dylib", "libpython3.12.so", "libpython3.12.so.1.0", "libpython3.so"]
    assert sorted(path.name for path in lib.iterdir()) == ["libffi.so.8", "python3.12"]


def test_an_intel_mac_is_given_the_newest_cryptography_it_has_wheels_for():
    """cryptography 49 stopped publishing x86_64 macOS wheels, so the common pin had nothing for an Intel Mac,
    and the first release build that carried this runtime stopped there. It has a pin of its own."""
    stage = _staging()
    intel = stage.requirements_for("x86_64-apple-darwin")
    assert intel != stage.REQUIREMENTS
    pinned = re.search(r"^cryptography==(\d+)\.", intel.read_text(encoding="utf-8"), re.M)
    assert pinned and int(pinned.group(1)) <= 48
    for target in ("aarch64-apple-darwin", "x86_64-unknown-linux-gnu", stage.WINDOWS_TARGET):
        assert stage.requirements_for(target) == stage.REQUIREMENTS


def test_the_release_stages_signs_and_bundles_the_interpreter_before_it_builds():
    workflow = (REPO / ".github/workflows/release.yml").read_text(encoding="utf-8")
    staged = workflow.index("scripts/stage-runtime.py --runtime --target ${{ matrix.target }}")
    signed = workflow.index("- name: Sign the interpreter (macOS)")
    built = workflow.index("tauri-apps/tauri-action@")
    checked = workflow.index("- name: The app carries a working interpreter")
    assert staged < signed < built < checked
    sign = workflow[signed:built]
    assert "--options runtime" in sign and "--timestamp" in sign, "Apple notarises nothing less"
    assert "--config src-tauri/tauri.runtime.conf.json" in workflow[built:checked]
    overlay = json.loads((REPO / "app/src-tauri/tauri.runtime.conf.json").read_text(encoding="utf-8"))
    for needed in ("cli/**/*", "runtime/**/*"):
        assert needed in overlay["bundle"]["resources"], f"{needed} is not bundled"


def test_the_window_runs_the_apps_own_command_line_first_and_a_stand_in_only_in_a_debug_build():
    """The order is the point: the copy in the owner's home folder and the one on PATH are replaceable by any
    program running as the owner, and the window types the vault's password into whichever it runs."""
    source = (REPO / "app/src-tauri/src/main.rs").read_text(encoding="utf-8")
    # `passbook_command` strips an agent's markers from what this finds (see
    # test_nothing_the_window_runs_claims_to_be_inside_a_coding_agent); the finding is here.
    body = source[source.index("fn located_passbook_command() -> Command {"):]
    body = body[:body.index("\n}\n")]
    own = body.index("private_python(resources).is_some()")
    home = body.index('".local/bin/passbook"')
    path = body.index('on_path("passbook")')
    assert own < home < path
    stand_in = body.index('std::env::var("PASSBOOK_CLI")')
    assert body.rindex("cfg!(debug_assertions)", 0, stand_in) < stand_in < own
    assert 'env("PYTHONSAFEPATH", "1")' in source and 'env("PYTHONNOUSERSITE", "1")' in source


def test_a_copy_inside_the_app_knows_which_release_it_is(tmp_path, monkeypatch):
    """It has no installer's metadata, so the build leaves the number beside the modules. Without it the
    service the app starts could not say which release it is, and a stale one could not be told from a current."""
    stage = _staging()
    monkeypatch.setattr(stage, "ROOT", tmp_path)
    monkeypatch.setattr(stage, "CLI_DIR", tmp_path / "cli")
    stage.stage_cli()
    project = re.search(r'^version = "([^"]+)"', (REPO / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
    assert (tmp_path / "cli/VERSION").read_text(encoding="utf-8").strip() == project
    # The machine's own environment, which is what the app starts it in: it removes what could add code to the
    # interpreter and keeps the rest. A bare one has no home folder on Windows, and the command needs one.
    kept = {name: value for name, value in __import__("os").environ.items()
            if not name.upper().startswith(("PYTHON", "PASSBOOK_", "HIVE_"))}
    done = __import__("subprocess").run(
        [sys.executable, str(tmp_path / "cli/passbook_cli.py"), "--version"], capture_output=True, text=True,
        env={**kept, "HIVE_HOME": str(tmp_path / "hive"), "PASSBOOK_NO_BRIEF": "1"})
    assert done.stdout.strip() == project, done.stderr
