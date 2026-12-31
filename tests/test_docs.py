import re
import tomllib
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).parent.parent
TOLD = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
VERSION = TOLD["version"].split("+")[0]


def test_changelog():
    """最前面的是当前版本，每个版本都写全三项。"""
    parts = re.split(r"^## +", (ROOT / "CHANGELOG.md").read_text("utf-8"), flags=re.M)[1:]
    assert re.match(rf"{re.escape(VERSION)} - (\d{{4}}-\d{{2}}-\d{{2}}|未发布)\n", parts[0])
    for part in parts:
        assert re.findall(r"^\*\*(.+)\*\*$", part, re.M) == ["更新内容", "升级", "回退"], part.splitlines()[0]


def test_readme():
    """徽标服务读不到私有仓库，写的是固定数值，要和 pyproject.toml 一样。"""
    text, needs = unquote((ROOT / "README.md").read_text("utf-8")), dict(re.match(r"(\w+)>=([\d.]+)", x).groups() for x in TOLD["dependencies"])
    for name, value in {"版本": VERSION, "Python": TOLD["requires-python"].replace(">=", "≥ "), **{k: f"≥ {v}" for k, v in needs.items()}}.items():
        assert f"/badge/{name}-{value}-" in text
    assert f"sunlatch=={TOLD['version']}\n" in text
