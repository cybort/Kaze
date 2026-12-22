"""Package a locked target build with its dependency notices."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

NOTICE_PREFIXES = ("LICENSE", "COPYING", "NOTICE", "VOCAB-")


def crate_ident(crate):
    return crate["name"] + "-" + crate["version"]


def is_local_path_crate(crate):
    return not crate.get("source")


def should_stage_crate(crate):
    """Registry/git crates and local path crates other than the root `kaze` package."""
    if crate["name"] == "kaze" and is_local_path_crate(crate):
        return False
    return True


def iter_notice_files(crate_dir: Path):
    if not crate_dir.is_dir():
        return
    for file in crate_dir.iterdir():
        if file.is_file() and file.name.upper().startswith(NOTICE_PREFIXES):
            yield file


def stage_crate_notices(notices: Path, crate, extra_files=()):
    ident = crate_ident(crate)
    crate_dir = Path(crate["manifest_path"]).parent
    staged = False
    dest = notices / ident
    for file in iter_notice_files(crate_dir):
        dest.mkdir(exist_ok=True)
        shutil.copyfile(file, dest / file.name)
        staged = True
    for file in extra_files:
        src = Path(file)
        if src.is_file():
            dest.mkdir(exist_ok=True)
            shutil.copyfile(src, dest / src.name)
            staged = True
    return staged


def collect_workspace_notices(metadata, notices: Path, index, root: Path):
    for crate in metadata["packages"]:
        if not should_stage_crate(crate):
            continue
        ident = crate_ident(crate)
        print(ident, crate["license"], crate.get("repository"), file=index)
        extras = []
        if crate["name"] == "lexis-text-cipher":
            extras = [
                root / "crates" / "lexis-text-cipher" / "VOCAB-LICENSE.txt",
                root / "crates" / "lexis-text-cipher" / "VOCAB-NOTICE.md",
                root / "LICENSE",
            ]
        stage_crate_notices(notices, crate, extras)


def main():
    target = sys.argv[1]
    windows = "windows" in target
    binary = "kaze.exe" if windows else "kaze"
    root = Path.cwd()
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]
    ))
    version = next(p["version"] for p in metadata["packages"] if p["name"] == "kaze")
    name = f"kaze-v{version}-{target}"
    Path("packages").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / name
        stage.mkdir()
        shutil.copy2(Path("target") / target / "release" / binary, stage)
        for doc in ("LICENSE", "NOTICE", "README.md", "PYTHON.md"):
            shutil.copy2(doc, stage)
        notices = stage / "THIRD-PARTY"
        notices.mkdir()
        with (notices / "DEPENDENCIES.txt").open("w", encoding="utf-8") as index:
            collect_workspace_notices(metadata, notices, index, root)
        print(shutil.make_archive(str(Path("packages") / name), "zip" if windows else "gztar", tmp, name))


if __name__ == "__main__":
    main()
