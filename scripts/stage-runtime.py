#!/usr/bin/env python3
"""Put everything the app needs to run the CLI inside the app.

The desktop app holds no logic of its own: every question it answers goes
through the PassBook CLI. That is a good design and it had one bad consequence
— the app was shipped without the thing it depends on. On Windows, where there
is no system Python at all, a fresh install opened to
"Could not run PassBook: program not found" and the README's only setup route
was `install.sh`, which is a shell script Windows cannot run.

So the app carries the CLI now:

    cli/        the PassBook Python modules
    runtime/    a private Python that can run them
    bin/        `passbook` and its 43 aliases, as .cmd shims (Windows only)

Every platform's release carries the interpreter, and each for its own reason.
Windows has no system Python at all, which is how this bug happened in the
first place. macOS and Linux have one, and until 2026-11-29 the app used it, or
before that whichever `passbook` it found in the owner's home folder or on
PATH. The window types the vault's password into that program. Anything
running as the owner could replace it, so the app now runs only what is inside
its own signed bundle (app/src-tauri/src/main.rs, `passbook_command`).

    python3 scripts/stage-runtime.py                       # cli/ and bin/
    python3 scripts/stage-runtime.py --runtime             # ... and a Python for this machine
    python3 scripts/stage-runtime.py --runtime --target x86_64-apple-darwin

`--runtime` downloads an interpreter and refuses to use it unless it hashes to
the value pinned below: python.org's embeddable distribution for Windows, and
a python-build-standalone build (the ones `uv` installs) for macOS and Linux.
`cryptography` comes from scripts/runtime-requirements.txt, by hash. Nothing
here is committed; the release build stages it and the bundler picks it up.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# The modules live under src/, which is where setuptools looks too.
SRC = ROOT / "src"
TAURI = ROOT / "app/src-tauri"
CLI_DIR = TAURI / "cli"
BIN_DIR = TAURI / "bin"
RUNTIME_DIR = TAURI / "runtime"

# Pinned so a release cannot be handed a different interpreter than the one
# this was tested against. The hash is of the file python.org served over TLS;
# recording it stops a later build silently getting something else.
PYTHON_VERSION = "3.12.7"
PYTHON_URL = (
    f"https://www.python.org/ftp/python/{PYTHON_VERSION}/"
    f"python-{PYTHON_VERSION}-embed-amd64.zip"
)
PYTHON_SHA256 = "0d57bb6cb078b74d23dbfe91f77d6780d45bed328911609f1f7ee2ba1606bf44"

# macOS and Linux: python-build-standalone, by Rust target. Each entry is the release asset, its SHA-256 as the
# release publishes it, and the wheel platform(s) pip is told to resolve for (named, never inherited from the
# machine doing the build: a Mac staging a Linux runtime must not put a macOS wheel in it).
UNIX_RELEASE = "20261124"
UNIX_PYTHON_VERSION = "3.12.16"
UNIX_RUNTIMES = {
    "aarch64-apple-darwin": (
        "9d6d9d0d85feda3f9cb4eb3e048f0fed21ed280feda087927eaa4fbc7124826f", ["macosx_11_0_arm64"]),
    "x86_64-apple-darwin": (
        "6d7ef4efa1adf65f312e6e865040ce03ef8a4bd7e1b45415193295c9ffc0dbdd", ["macosx_11_0_x86_64"]),
    "x86_64-unknown-linux-gnu": (
        "7e1adaea26c959d13aa1120be1ae62a1ea1bb52adcb382679fffe9217e22adff",
        ["manylinux_2_28_x86_64", "manylinux_2_17_x86_64", "manylinux2014_x86_64"]),
}
WINDOWS_TARGET = "x86_64-pc-windows-msvc"
REQUIREMENTS = ROOT / "scripts/runtime-requirements.txt"
# A target whose wheels the common pin does not have. The file says why.
REQUIREMENTS_FOR = {
    "x86_64-apple-darwin": ROOT / "scripts/runtime-requirements-x86_64-apple-darwin.txt",
}


def requirements_for(target: str) -> Path:
    return REQUIREMENTS_FOR.get(target, REQUIREMENTS)

# What a credential manager's private interpreter has no use for: the test suite, GUI toolkits, the bundled pip,
# headers, and the second copies of the interpreter under other names. Relative to the unpacked `python/`.
UNIX_PRUNE = (
    "include", "share", "lib/pkgconfig", "lib/itcl*", "lib/tcl*", "lib/tk*", "lib/thread*", "lib/libtcl*",
    "lib/python3.12/test", "lib/python3.12/idlelib", "lib/python3.12/tkinter", "lib/python3.12/turtledemo",
    "lib/python3.12/ensurepip", "lib/python3.12/lib2to3", "lib/python3.12/pydoc_data", "lib/python3.12/turtle.py",
    "lib/python3.12/config-3.12-*", "lib/python3.12/site-packages/pip", "lib/python3.12/site-packages/pip-*",
    "lib/python3.12/site-packages/README.txt", "lib/python3.12/lib-dynload/_tkinter*",
    "lib/python3.12/lib-dynload/_test*", "lib/python3.12/lib-dynload/_ctypes_test*",
    "lib/python3.12/lib-dynload/xxlimited*",
)


def host_target() -> str:
    """The Rust target this machine builds for, for a `--runtime` that names none."""
    import platform

    machine = {"arm64": "aarch64", "amd64": "x86_64"}.get(platform.machine().lower(), platform.machine().lower())
    if sys.platform == "darwin":
        return f"{machine}-apple-darwin"
    if sys.platform.startswith("win"):
        return WINDOWS_TARGET
    return f"{machine}-unknown-linux-gnu"


# The embeddable distribution ships a `._pth` file that replaces sys.path
# outright — including the usual "directory of the script" entry. Without a
# line for the modules, `python.exe cli/passbook_cli.py` starts and then cannot
# import `passbook`.
PTH_NAME = "python312._pth"

# Kept strictly ASCII: a .cmd is read in whatever codepage the console happens
# to be in, and a stray byte in a comment can end the batch file early.
SHIM = """@echo off
REM PassBook - generated by scripts/stage-runtime.py. Safe to delete.
REM %%~dp0 is this file's own folder, so the install can be moved or renamed.
REM setlocal keeps PASSBOOK_INVOKED_AS out of the prompt that ran this, and
REM exit /b hands back the command's own status rather than the shim's.
setlocal
set "PASSBOOK_INVOKED_AS=%(name)s"
REM No bytecode is written, and none is read from a folder outside the app.
REM A cache under TEMP let any program running as you leave a compiled
REM module there that would run as PassBook. The compiled files this runs
REM were made when the app was built, are checked against each source by
REM hash, and sit inside the installed app.
set "PYTHONPYCACHEPREFIX="
set "PYTHONDONTWRITEBYTECODE=1"
"%%~dp0..\\runtime\\python.exe" "%%~dp0..\\cli\\passbook_cli.py" %%*
exit /b %%ERRORLEVEL%%
"""


def say(message: str) -> None:
    print(message, flush=True)


def project_version() -> str:
    """The release being built, from the project file beside this script's folder.

    Read from where this script is, not from ROOT: it is the one thing staged that is
    not copied out of the tree being staged. A build that cannot name its release stops,
    because the copy inside the app has nothing else to answer `passbook --version` with.
    """
    import re

    project = Path(__file__).resolve().parents[1] / "pyproject.toml"
    found = re.search(r'^version = "([^"]+)"', project.read_text(encoding="utf-8"), re.M)
    if not found:
        raise SystemExit(f"{project} names no version, so the app's copy could not say which release it is")
    return found.group(1)


def stage_cli() -> list[str]:
    """Copy the Python modules the CLI is made of."""
    if CLI_DIR.exists():
        shutil.rmtree(CLI_DIR)
    CLI_DIR.mkdir(parents=True)
    copied = []
    for source in sorted(SRC.glob("passbook*.py")):
        shutil.copy2(source, CLI_DIR / source.name)
        copied.append(source.name)
    # A copy inside the app has no installer's metadata to say which release it is. Without this the service
    # it starts cannot say either, and the Updates page cannot tell a service left over from the last release.
    (CLI_DIR / "VERSION").write_text(project_version() + "\n", encoding="utf-8")
    # Shipped alongside the code they cover, because this directory is
    # redistributed inside every installer.
    for extra in ("LICENSE", "NOTICE"):
        if (ROOT / extra).exists():
            shutil.copy2(ROOT / extra, CLI_DIR / extra)
    say(f"cli:      {len(copied)} modules -> {CLI_DIR.relative_to(ROOT)}")
    return copied


def alias_names() -> list[str]:
    """Every command name, asked of the CLI rather than written down here."""
    done = subprocess.run(
        [sys.executable, "-c",
         "import passbook_cli, json; print(json.dumps(sorted(passbook_cli.aliases())))"],
        cwd=str(SRC), capture_output=True, text=True, check=True,
    )
    return ["passbook", *json.loads(done.stdout)]


def stage_shims() -> list[str]:
    """A .cmd per command, so `passbook` works in a Windows terminal.

    Windows resolves a bare `passbook` to `passbook.cmd` through PATHEXT. The
    shims address the runtime relatively, so nothing has to be rewritten if the
    install directory moves.
    """
    if BIN_DIR.exists():
        shutil.rmtree(BIN_DIR)
    BIN_DIR.mkdir(parents=True)
    names = alias_names()
    for name in names:
        # CRLF, written as bytes so no platform translates them again. A .cmd
        # with Unix endings runs, but `set "X=y"` takes the stray CR into the
        # value, and the alias then matches nothing.
        body = (SHIM % {"name": name}).replace("\n", "\r\n")
        (BIN_DIR / f"{name}.cmd").write_bytes(body.encode("ascii"))
    say(f"shims:    {len(names)} commands -> {BIN_DIR.relative_to(ROOT)}")
    return names


def fetch_python(cache: Path) -> Path:
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / f"python-{PYTHON_VERSION}-embed-amd64.zip"
    if not archive.exists():
        say(f"runtime:  downloading {PYTHON_URL}")
        with urllib.request.urlopen(PYTHON_URL, timeout=120) as response:
            archive.write_bytes(response.read())
    got = hashlib.sha256(archive.read_bytes()).hexdigest()
    if got != PYTHON_SHA256:
        archive.unlink(missing_ok=True)
        raise SystemExit(
            f"the Python download does not match its pin\n"
            f"  expected {PYTHON_SHA256}\n  got      {got}")
    say(f"runtime:  python {PYTHON_VERSION}, hash verified")
    return archive


def add_cryptography(target: Path, platforms: list[str], requirements: Path = REQUIREMENTS) -> None:
    """Put `cryptography` and what it needs into `target`, each wheel checked against its pinned hash.

    Under whichever Python is doing the build, for the platform(s) named: left to itself pip resolves a wheel
    for the machine doing the building, so staging a Windows runtime on a Mac once put a macOS `cryptography`
    in it and said nothing.
    """
    command = [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
               "--only-binary=:all:", "--require-hashes", "--no-deps", "--no-compile", "-r", str(requirements),
               "--python-version", "3.12", "--implementation", "cp", "--target", str(target)]
    for platform in platforms:
        command += ["--platform", platform]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit(f"could not add cryptography:\n{done.stderr.strip()}")
    # No compiled copies: pip writes them with the build machine's Python, for another version of the
    # interpreter than the one that will read them, and inside a bundle whose signature covers every file.
    for path in list(target.rglob("__pycache__")):
        shutil.rmtree(path, ignore_errors=True)
    # Nor the launcher scripts a wheel may bring: they name the build machine's interpreter.
    shutil.rmtree(target / "bin", ignore_errors=True)


def interpreter_command(python: Path) -> list[str] | None:
    """How to run the staged interpreter on this machine, or None when it cannot run here.

    An Intel interpreter is staged on an Apple Silicon runner, and runs there under Rosetta when it is installed.
    """
    for prefix in ([], ["arch", "-x86_64"]):
        if prefix and sys.platform != "darwin":
            continue
        try:
            done = subprocess.run([*prefix, str(python), "-I", "-c", "import sys; print(sys.version_info[:2])"],
                                  capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if done.returncode == 0:
            return [*prefix, str(python)]
    return None


def precompile(python: Path, folders: list[Path]) -> int:
    """Compile every module in `folders` with the interpreter that will run them. Returns how many were written.

    Hash-checked: each file records its source's hash, and the interpreter compares them before using it, so a
    compiled file can never stand for a source it was not made from. They are written beside the sources, inside
    what the app's signature covers, and the app runs its interpreter with no cache folder of its own: a cache
    anything running as you could write to was how a planted module ran as PassBook (found 2026-11-29).

    Raises when the interpreter cannot run here: the app would still work, compiling each module every time it
    starts (about twice as slow), and a release should not quietly ship that.
    """
    command = interpreter_command(python)
    if command is None:
        raise SystemExit(f"cannot run {python} on this machine, so its modules could not be compiled")
    existing = [str(folder) for folder in folders if folder.is_dir()]
    done = subprocess.run([*command, "-I", "-m", "compileall", "-q", "-j", "0", "--invalidation-mode",
                           "checked-hash", *existing], capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit(f"compiling the app's modules failed:\n{(done.stdout + done.stderr).strip()[-2000:]}")
    return sum(1 for folder in folders if folder.is_dir() for _ in folder.rglob("*.pyc"))


def drop_libpython(lib: Path) -> list[str]:
    """Remove the shared Python library, for an interpreter that has it built in. Returns what went.

    Every `libpython3*`, not only `libpython3.12*`: `libpython3.so` is the stable-ABI stub, and all it does is
    name `libpython3.12.so.1.0`. Left behind it pointed at nothing, and the AppImage tool, which follows every
    library in the app, stopped v1.10.37's fourth build on it.
    """
    gone = sorted(path.name for path in lib.glob("libpython3*"))
    for name in gone:
        (lib / name).unlink()
    return gone


def stage_unix_runtime(cache: Path, target: str) -> None:
    """Unpack a private Python for macOS or Linux, cut it down, and put `cryptography` in it.

    What is left is `runtime/bin/python3`, the standard library and `site-packages`: no second names for the
    interpreter, no symlinks (a bundler may copy one as the file it points at, or not at all), no pip.
    """
    import fnmatch
    import tarfile

    digest, platforms = UNIX_RUNTIMES[target]
    name = f"cpython-{UNIX_PYTHON_VERSION}+{UNIX_RELEASE}-{target}-install_only_stripped.tar.gz"
    url = ("https://github.com/astral-sh/python-build-standalone/releases/download/"
           f"{UNIX_RELEASE}/{name.replace('+', '%2B')}")
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / name
    if not archive.exists():
        say(f"runtime:  downloading {url}")
        with urllib.request.urlopen(url, timeout=300) as response:
            archive.write_bytes(response.read())
    got = hashlib.sha256(archive.read_bytes()).hexdigest()
    if got != digest:
        archive.unlink(missing_ok=True)
        raise SystemExit(f"the Python download does not match its pin\n  expected {digest}\n  got      {got}")
    say(f"runtime:  python {UNIX_PYTHON_VERSION} for {target}, hash verified")

    if RUNTIME_DIR.exists():
        shutil.rmtree(RUNTIME_DIR)
    unpacked = cache / f"unpacked-{target}"
    if unpacked.exists():
        shutil.rmtree(unpacked)
    if not hasattr(tarfile, "data_filter"):
        # Without it, extraction trusts every name and link in the archive. The hash says which archive this
        # is; it does not make writing outside the folder acceptable.
        raise SystemExit("staging needs a Python whose tarfile has extraction filters (3.12, or 3.8.17 and later)")

    def wanted(member: "tarfile.TarInfo", destination: str):
        # What is pruned below is never written at all. The Linux archive's `share/terminfo` holds hard
        # links that `data` refuses (they resolve outside the folder), and that refusal stopped the first
        # release build that carried this runtime; the folder was going to be deleted anyway.
        inner = member.name.split("/", 1)[1] if member.name.startswith("python/") else member.name
        if any(fnmatch.fnmatch(inner, pattern) or fnmatch.fnmatch(inner, pattern + "/*") for pattern in UNIX_PRUNE):
            return None
        # Everything else still passes `data`: nothing outside the folder, no device, no set-id bit.
        return tarfile.data_filter(member, destination)

    with tarfile.open(archive) as bundle:
        bundle.extractall(unpacked, filter=wanted)
    root = unpacked / "python"
    for pattern in UNIX_PRUNE:
        for path in root.glob(pattern):
            shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
    for path in list(root.rglob("__pycache__")):
        shutil.rmtree(path, ignore_errors=True)
    # One interpreter, under one name. The rest of `bin/` is other names for it and scripts for a developer.
    real = (root / "bin/python3.12").resolve()
    for path in list((root / "bin").iterdir()):
        if path.resolve() != real or path.is_symlink():
            path.unlink()
    real.rename(root / "bin/python3")
    # The macOS interpreter is one file with the library linked in; the shared copy beside it is 18 MB nothing
    # here loads. Only removed where that can be asked of the file itself.
    if "apple-darwin" in target and sys.platform == "darwin":
        linked = subprocess.run(["otool", "-L", str(root / "bin/python3")], capture_output=True, text=True).stdout
        if "libpython" not in linked:
            drop_libpython(root / "lib")
    # Linux the same, asked of the ELF's dynamic section. There the library and its `.so` link are 33 MB each
    # once the link becomes a file, beside an interpreter that already holds all of it.
    if "linux" in target and sys.platform.startswith("linux") and shutil.which("readelf"):
        dynamic = subprocess.run(["readelf", "-d", str(root / "bin/python3")], capture_output=True, text=True)
        if dynamic.returncode == 0 and "libpython" not in dynamic.stdout:
            drop_libpython(root / "lib")
    # No symlinks: each becomes the file it pointed at, or goes if it pointed at something pruned.
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            aim = path.resolve()
            path.unlink()
            if aim.is_file():
                shutil.copy2(aim, path)
    shutil.move(str(root), str(RUNTIME_DIR))
    shutil.rmtree(unpacked, ignore_errors=True)

    site = RUNTIME_DIR / "lib/python3.12/site-packages"
    add_cryptography(site, platforms, requirements_for(target))
    binaries = sorted(p.name for p in site.rglob("_rust.*"))
    wanted = ".so"
    if not any(name.endswith(wanted) for name in binaries):
        raise SystemExit(f"cryptography did not bring a compiled module for {target}; found {binaries or 'nothing'}")
    files = [path for path in RUNTIME_DIR.rglob("*") if path.is_file()]
    say(f"runtime:  {len(files)} files, {sum(path.stat().st_size for path in files) / 1e6:.0f} MB "
        f"-> {RUNTIME_DIR.relative_to(ROOT)}")


def stage_runtime(cache: Path) -> None:
    """Unpack a private Python and put `cryptography` in it.

    Sealing and linking need `cryptography`, and an app that ships without it
    would present encryption as an optional extra that is switched off for
    everybody who did not go and install something first.
    """
    archive = fetch_python(cache)
    if RUNTIME_DIR.exists():
        shutil.rmtree(RUNTIME_DIR)
    RUNTIME_DIR.mkdir(parents=True)
    with zipfile.ZipFile(archive) as bundle:
        bundle.extractall(RUNTIME_DIR)

    pth = RUNTIME_DIR / PTH_NAME
    if not pth.exists():
        raise SystemExit(f"no {PTH_NAME} in the distribution; the layout changed")
    lines = pth.read_text(encoding="utf-8").splitlines()
    if "..\\cli" not in lines:
        lines.append("..\\cli")
    pth.write_text("\n".join(lines) + "\n", encoding="utf-8")
    say(f"runtime:  {PTH_NAME} points at ..\\cli")

    # `--target .` next to python.exe, which the stock `._pth` already has on
    # sys.path. The embeddable distribution has no pip of its own, so this runs
    # under whichever Python is doing the build.
    #
    # The platform is named rather than inherited. Left to itself pip resolves a
    # wheel for the machine doing the building, so staging this on a Mac put a
    # macOS `cryptography` inside a Windows runtime and said nothing — the kind
    # of thing that only surfaces on a user's desktop.
    add_cryptography(RUNTIME_DIR, ["win_amd64"])
    # Asked of the files rather than of pip's exit code: the compiled extension
    # is the part that has to be the Windows one, and it is the part a
    # host-resolved wheel gets wrong.
    binaries = sorted(p.name for p in RUNTIME_DIR.rglob("_rust.*"))
    if not any(name.endswith(".pyd") for name in binaries):
        raise SystemExit(
            "cryptography did not bring a Windows extension module; "
            f"found {binaries or 'nothing'}")
    installed = sorted(p.name for p in RUNTIME_DIR.glob("cryptography-*.dist-info"))
    say(f"runtime:  {installed[0] if installed else 'cryptography'} ({', '.join(binaries)})")
    say(f"runtime:  -> {RUNTIME_DIR.relative_to(ROOT)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", action="store_true",
                        help="also stage the app's private Python (needs network)")
    parser.add_argument("--target", default="",
                        help="the Rust target the runtime is for; this machine's when not given")
    parser.add_argument("--cache", default=str(TAURI / ".runtime-cache"),
                        help="where to keep the downloaded archive")
    parser.add_argument("--clean", action="store_true", help="remove everything staged")
    args = parser.parse_args()

    if args.clean:
        for directory in (CLI_DIR, BIN_DIR, RUNTIME_DIR):
            if directory.exists():
                shutil.rmtree(directory)
                say(f"removed {directory.relative_to(ROOT)}")
        return 0

    stage_cli()
    stage_shims()
    if args.runtime:
        target = args.target or host_target()
        if target == WINDOWS_TARGET:
            stage_runtime(Path(args.cache))
        elif target in UNIX_RUNTIMES:
            stage_unix_runtime(Path(args.cache), target)
        else:
            raise SystemExit(f"no pinned Python for {target}; known: {', '.join([WINDOWS_TARGET, *UNIX_RUNTIMES])}")
    # Whatever is staged is compiled, on every run: the build's own `beforeBuildCommand` runs this again without
    # `--runtime`, and copies the CLI afresh, so its compiled files are made again after that copy.
    python = staged_interpreter()
    if python is not None:
        folders = [CLI_DIR, RUNTIME_DIR / "lib/python3.12"] if python.name == "python3" else [CLI_DIR, RUNTIME_DIR]
        say(f"compiled: {precompile(python, folders)} modules, hash-checked, beside their sources")
    return 0


def staged_interpreter() -> Path | None:
    for candidate in (RUNTIME_DIR / "bin/python3", RUNTIME_DIR / "python.exe"):
        if candidate.is_file():
            return candidate
    return None


if __name__ == "__main__":
    raise SystemExit(main())
