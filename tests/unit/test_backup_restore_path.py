"""A snapshot manifest is data, not a trusted path list (#0000)."""

import pytest

from core.backup.restore import BackupError, _under_target


def test_a_relative_escape_is_refused(tmp_path):
    root = tmp_path / "staged"
    root.mkdir()
    with pytest.raises(BackupError, match="escapes the restore target"):
        _under_target(root, "../../../home/akclark/.ssh")


def test_an_absolute_path_is_stripped_and_confined(tmp_path):
    root = tmp_path / "staged"
    root.mkdir()
    assert _under_target(root, "/etc/hosts") == root / "etc/hosts"


def test_an_inside_path_resolves_symlinks_still_inside(tmp_path):
    root = tmp_path / "staged"
    (root / "sub").mkdir(parents=True)
    (root / "link").symlink_to("sub", target_is_directory=True)
    assert _under_target(root, "link/file") == root / "sub/file"


def test_a_symlink_escape_is_refused(tmp_path):
    root = tmp_path / "staged"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(BackupError, match="escapes the restore target"):
        _under_target(root, "link/file")


def test_a_plain_path_still_passes(tmp_path):
    root = tmp_path / "staged"
    root.mkdir()
    assert _under_target(root, "state/secrets.enc") == root / "state/secrets.enc"
