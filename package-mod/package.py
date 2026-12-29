import os
from pathlib import Path
import re
import zipfile


def package(root, name, dll, assets, game):
    if not re.fullmatch(r"[A-Za-z0-9][\w.+-]*", name, re.ASCII):
        raise ValueError("Invalid package name")
    if game and not re.fullmatch("[a-fA-F0-9]{64}", game):
        raise ValueError("Invalid game hash")

    def checked(source):
        path = root / source
        if ".." in Path(source).parts or Path(source).is_absolute() or path.is_symlink() or not path.is_file() or root not in path.resolve().parents:
            raise ValueError("Expected a workspace file")
        return path

    mod = checked(dll)
    if mod.suffix.lower() != ".dll" or mod.name.lower().startswith(("seapower-scripts", "unityengine", "assembly-csharp")):
        raise ValueError("Expected a mod DLL")
    entries = {mod.name: mod}
    names = {mod.name.lower()}
    if game:
        names.add("keel.ini")
    for line in assets.splitlines():
        if not line.strip():
            continue
        asset = checked(line.strip())
        key = asset.relative_to(root).as_posix()
        if key.lower() in names or asset.suffix.lower() in {".dll", ".exe", ".pdb"} or ".git" in asset.parts:
            raise ValueError("Duplicate name or non-asset file")
        names.add(key.lower())
        entries[key] = asset
    target = root / "release"
    if target.is_symlink():
        raise ValueError("Invalid output directory")
    target.mkdir(exist_ok=True)
    archive = target / (name + ".zip")
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as z:
        for key, file in sorted(entries.items()):
            z.write(file, key)
        if game:
            z.writestr("keel.ini", f"[GameVersions]\n{mod.name} = sha256:{game}\n")
    return archive.relative_to(root).as_posix()


if __name__ == "__main__":
    env = os.environ
    path = package(Path(env["GITHUB_WORKSPACE"]).resolve(), env["MOD_NAME"], env["MOD_DLL"], env["ASSETS"], env["GAME_HASH"])
    with open(env["GITHUB_OUTPUT"], "a") as out:
        print("path=" + path, file=out)
