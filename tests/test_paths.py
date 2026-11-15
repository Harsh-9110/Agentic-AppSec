from pathlib import Path

import pytest

from app.tools.paths import UnsafePathError, validate_changed_files


def test_changed_files_are_deduplicated_without_reordering(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.py").write_text("print('a')\n")
    (tmp_path / "b.py").write_text("print('b')\n")
    assert validate_changed_files(tmp_path, ["b.py", "src/a.py", "b.py"]) == [
        "b.py",
        "src/a.py",
    ]


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/etc/passwd",
        "../outside.py",
        "src/../outside.py",
        "src/./a.py",
        "./a.py",
        "src//a.py",
        "src/",
        "src\\a.py",
        "C:/a.py",
        "-o",
        "a\n.py",
        "a\x00.py",
        "a\x7f.py",
    ],
)
def test_invalid_repository_paths_fail_closed(tmp_path: Path, path: str) -> None:
    with pytest.raises(UnsafePathError):
        validate_changed_files(tmp_path, [path])


def test_symlink_file_and_parent_are_rejected(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "real/a.py").write_text("x = 1")
    (tmp_path / "link.py").symlink_to(tmp_path / "real/a.py")
    (tmp_path / "linked").symlink_to(tmp_path / "real", target_is_directory=True)
    for path in ("link.py", "linked/a.py"):
        with pytest.raises(UnsafePathError):
            validate_changed_files(tmp_path, [path])


def test_nonregular_or_missing_target_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "directory.py").mkdir()
    for path in ("directory.py", "missing.py", "directory.py/missing.py"):
        with pytest.raises(UnsafePathError):
            validate_changed_files(tmp_path, [path])


def test_missing_file_root_and_symlink_roots_are_rejected(tmp_path: Path) -> None:
    file_root = tmp_path / "file"
    file_root.write_text("x")
    link_root = tmp_path / "link"
    link_root.symlink_to(tmp_path, target_is_directory=True)
    for root in (tmp_path / "missing", file_root, link_root):
        with pytest.raises(UnsafePathError):
            validate_changed_files(root, [])


def test_resource_limits_are_enforced(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("12345")
    (tmp_path / "b.py").write_text("67890")
    with pytest.raises(UnsafePathError, match="Too many"):
        validate_changed_files(tmp_path, ["a.py", "b.py"], max_files=1)
    with pytest.raises(UnsafePathError, match="file exceeds"):
        validate_changed_files(tmp_path, ["a.py"], max_file_bytes=4)
    with pytest.raises(UnsafePathError, match="total size"):
        validate_changed_files(tmp_path, ["a.py", "b.py"], max_total_bytes=9)
    with pytest.raises(ValueError):
        validate_changed_files(tmp_path, [], max_files=0)
