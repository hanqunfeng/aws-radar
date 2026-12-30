import importlib
from pathlib import Path

import pytest


def test_aws_radar_package_imports():
    package = importlib.import_module("aws_radar")
    from aws_radar.cli import build_parser

    assert package.__version__ == "1.0.0"
    assert build_parser().prog == "aws-radar"


def test_old_package_name_is_gone():
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("aws_ip_lookup")


def test_pyproject_exposes_only_aws_radar_script():
    text = Path("pyproject.toml").read_text(encoding="utf-8")
    assert 'name = "aws-radar"' in text
    assert 'aws-radar = "aws_radar.cli:main"' in text
    assert "aws-ip" not in text
    assert "aws_ip_lookup" not in text
    assert "aws-ip-lookup" not in text


def test_default_cache_path_uses_aws_radar_directory():
    from aws_radar.ranges import default_cache_path

    assert default_cache_path() == Path.home() / ".cache" / "aws-radar" / "ip-ranges.json"


def test_readme_does_not_advertise_legacy_aws_ip_command():
    text = Path("README.md").read_text(encoding="utf-8")
    assert "aws-ip" not in text
