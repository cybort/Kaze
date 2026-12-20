"""Package a locked target build with its dependency notices."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

target = sys.argv[1]
windows = "windows" in target
binary = "kaze.exe" if windows else "kaze"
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
        for crate in metadata["packages"]:
            if not crate["source"]:
                continue
            ident = crate["name"] + "-" + crate["version"]
            print(ident, crate["license"], crate["repository"], file=index)
            for file in Path(crate["manifest_path"]).parent.iterdir():
                if file.is_file() and file.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")):
                    (notices / ident).mkdir(exist_ok=True)
                    shutil.copyfile(file, notices / ident / file.name)
    print(shutil.make_archive(str(Path("packages") / name), "zip" if windows else "gztar", tmp, name))
