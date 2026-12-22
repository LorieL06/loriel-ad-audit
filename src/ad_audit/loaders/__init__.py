from collections.abc import Iterable
from pathlib import Path

from ..errors import InputError
from ..model import Directory
from .jsonfile import parse_json
from .ldif import parse_ldif
from .normalize import to_principals

SUPPORTED = (".ldif", ".ldf", ".json")


def _expand(paths: Iterable[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            found = sorted(p for p in path.rglob("*") if p.suffix.lower() in SUPPORTED and p.is_file())
            if not found:
                raise InputError(f"{path}: no .ldif or .json files found")
            files.extend(found)
        elif path.is_file():
            files.append(path)
        else:
            raise InputError(f"{path}: file not found")
    return files


def load_text(text: str, source: str, directory: Directory, suffix: str) -> None:
    if suffix == ".json" or (suffix not in {".ldif", ".ldf"} and text.lstrip()[:1] in "[{"):
        domain, principals = parse_json(text, source)
        if domain and directory.name is None:
            directory.name = domain.lower()
    else:
        try:
            entries = parse_ldif(text)
        except InputError as exc:
            raise InputError(f"{source}: {exc}") from exc
        principals = to_principals(entries, source)
    for principal in principals:
        directory.add(principal)


def load_paths(paths: Iterable[Path], domain: str | None = None) -> Directory:
    directory = Directory(name=domain.lower() if domain else None)
    for path in _expand(paths):
        try:
            text = path.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError:
            try:
                text = path.read_text(encoding="utf-16")
            except UnicodeError as exc:
                raise InputError(f"{path}: file is neither UTF-8 nor UTF-16 text") from exc
        load_text(text, str(path), directory, path.suffix.lower())
    if not directory.principals:
        raise InputError("no users, groups or computers were found in the input")
    return directory
