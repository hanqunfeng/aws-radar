import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

COMPLETION = Path("completions/_aws-radar")
_ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_TOKEN_RE = re.compile(r"--[A-Za-z0-9-]*|[A-Za-z0-9][A-Za-z0-9._,-]*")
_ZSH_DRIVER = r"""
zmodload zsh/zpty
mark=$AWS_RADAR_COMP_MARK
setup=$AWS_RADAR_COMP_SETUP
rm -f "$mark"

drain_some() {
  local chunk
  while zpty -r -t radar chunk; do :; done
}

zpty radar zsh -f -i
sleep 0.8
drain_some
zpty -w radar "source $setup"
integer i=0
ok=0
while (( i++ < 150 )); do
  drain_some
  if [[ -f $mark ]]; then
    ok=1
    break
  fi
  sleep 0.1
done
if (( ! ok )); then
  print -u2 'zsh completion setup timed out'
  zpty -d radar
  exit 1
fi
drain_some
zpty -n -w radar "${AWS_RADAR_COMP_LINE}"$'\t'
sleep 1.2
buf=""
chunk=""
i=0
while (( i++ < 20 )); do
  if zpty -r -t radar chunk; then
    buf+="$chunk"
  else
    sleep 0.1
  fi
done
print -r -- "$buf"
zpty -d radar
"""
COMMANDS = [
    "lookup",
    "inventory",
    "merge-inventory",
    "audit-sg",
    "trace",
    "lb",
    "dns",
    "who-allows",
    "stale",
    "instance",
    "sg-users",
    "endpoint",
    "profiles",
]


def test_completion_script_lives_in_project_and_targets_aws_radar():
    text = COMPLETION.read_text(encoding="utf-8")
    assert text.startswith("#compdef aws-radar")
    for command in COMMANDS:
        assert command in text


def test_completion_script_covers_flags_profiles_regions_and_files():
    text = COMPLETION.read_text(encoding="utf-8")
    for flag in [
        "--profiles",
        "--profile",
        "--source-profile",
        "--regions",
        "--region",
        "--file",
        "--inventory",
        "--output",
        "--allowlist",
        "--whitelist",
    ]:
        assert flag in text
    assert "cn-north-1" in text
    assert "cn-northwest-1" in text
    assert "ap-northeast-1" in text
    assert ".aws/config" in text or ".aws/credentials" in text


def _parse_zsh_candidates(raw):
    text = _ANSI_RE.sub("", raw).replace("\b", "")
    found = []
    seen = set()
    for token in _TOKEN_RE.findall(text):
        parts = [token]
        if "," in token:
            parts.extend(part for part in token.split(",") if part)
        for part in parts:
            if part not in seen:
                seen.add(part)
                found.append(part)
    return found


def _zsh_candidates(cwd, home, words):
    """Load completions/_aws-radar in zsh and return candidates for the last word."""
    zsh = shutil.which("zsh")
    if zsh is None:
        pytest.skip("zsh is required for live completion tests")

    work = Path(cwd)
    home_dir = Path(home)
    mark = work / ".zsh-comp-mark"
    setup = work / ".zsh-comp-setup"
    setup.write_text(
        "\n".join(
            [
                'PS1="PROMPT> "',
                "unsetopt prompt_cr prompt_sp",
                f"HOME={home_dir}",
                f"fpath=({Path('completions').resolve()} $fpath)",
                "autoload -Uz compinit && compinit -u -D",
                'zstyle ":completion:*" menu no',
                'zstyle ":completion:*" list-prompt ""',
                f"cd {work}",
                f"print ready > {mark}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["HOME"] = str(home_dir)
    env["TERM"] = "xterm-256color"
    env["AWS_RADAR_COMP_MARK"] = str(mark)
    env["AWS_RADAR_COMP_SETUP"] = str(setup)
    env["AWS_RADAR_COMP_LINE"] = " ".join(words)
    result = subprocess.run(
        [zsh, "-f", "-c", _ZSH_DRIVER],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    if result.returncode != 0:
        raise AssertionError(
            "zsh completion driver failed:\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return _parse_zsh_candidates(result.stdout)


def _zsh_completion_output(cwd, home, words, menu_select=False):
    """Return raw Tab listing text for the last word."""
    zsh = shutil.which("zsh")
    if zsh is None:
        pytest.skip("zsh is required for live completion tests")

    work = Path(cwd)
    home_dir = Path(home)
    mark = work / ".zsh-comp-mark"
    setup = work / ".zsh-comp-setup"
    menu_line = (
        'zstyle ":completion:*:*:*:*:*" menu select'
        if menu_select
        else 'zstyle ":completion:*" menu no'
    )
    setup.write_text(
        "\n".join(
            [
                'PS1="PROMPT> "',
                "unsetopt prompt_cr prompt_sp",
                f"HOME={home_dir}",
                f"fpath=({Path('completions').resolve()} $fpath)",
                "autoload -Uz compinit && compinit -u -D",
                menu_line,
                'zstyle ":completion:*" list-prompt ""',
                f"cd {work}",
                f"print ready > {mark}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["HOME"] = str(home_dir)
    env["TERM"] = "xterm-256color"
    env["AWS_RADAR_COMP_MARK"] = str(mark)
    env["AWS_RADAR_COMP_SETUP"] = str(setup)
    env["AWS_RADAR_COMP_LINE"] = " ".join(words)
    result = subprocess.run(
        [zsh, "-f", "-c", _ZSH_DRIVER],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    if result.returncode != 0:
        raise AssertionError(
            "zsh completion driver failed:\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return _ANSI_RE.sub("", result.stdout).replace("\b", "")


def test_zsh_completion_offers_commands_flags_profiles_regions_and_files(tmp_path, monkeypatch):
    home = tmp_path / "home"
    aws_dir = home / ".aws"
    aws_dir.mkdir(parents=True)
    (aws_dir / "config").write_text(
        "[profile prod]\nregion = ap-northeast-1\n\n[profile staging]\nregion = ap-southeast-1\n",
        encoding="utf-8",
    )
    work = tmp_path / "work"
    work.mkdir()
    (work / "inventory.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))

    commands = _zsh_candidates(work, home, ["aws-radar", ""])
    lookup_flags = _zsh_candidates(work, home, ["aws-radar", "lookup", ""])
    flags = _zsh_candidates(work, home, ["aws-radar", "lookup", "--"])
    profiles = _zsh_candidates(work, home, ["aws-radar", "lookup", "--profiles", ""])
    partial = _zsh_candidates(work, home, ["aws-radar", "lookup", "--profiles", "prod,st"])
    regions = _zsh_candidates(work, home, ["aws-radar", "lookup", "--regions", ""])
    files = _zsh_candidates(work, home, ["aws-radar", "lookup", "--inventory", ""])

    assert "lookup" in commands
    assert "dns" in commands
    assert "--" in lookup_flags or "--profiles" in lookup_flags
    assert "--profiles" in flags
    assert "--inventory" in flags
    assert "prod" in profiles
    assert "staging" in profiles
    assert "staging" in partial
    assert "cn-north-1" in regions
    assert any(item.endswith("inventory.json") for item in files)


def test_zsh_completion_lists_command_descriptions_beside_command_names(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setenv("HOME", str(home))

    listing = _zsh_completion_output(work, home, ["aws-radar", ""], menu_select=True)
    lines = [line.rstrip() for line in listing.splitlines()]

    assert any("lookup" in line and "查询一个或多个 IP" in line for line in lines)
    assert any("inventory" in line and "导出所有账号和区域的完整快照" in line for line in lines)


def test_readme_documents_project_completion_script_and_symlink():
    text = Path("README.md").read_text(encoding="utf-8")
    assert "completions/_aws-radar" in text
    assert "~/.zfunc/_aws-radar" in text
    assert "ln -s" in text
