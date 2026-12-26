"""日志打码：邮箱、IP 和看起来像密钥的内容不进日志。"""
import ipaddress
import logging
import re

_RULES = [
    (re.compile(r"(?i)\b(authorization|cookie|token|secret|password|key)(\"?\s*[=:]\s*\"?)(?:bearer\s+)?[^\s\"&,;]+"), r"\1\2***"),
    # 一连串能当邮箱名的字一次吃完，后面不是邮箱就原样放回，多长都只看一遍
    (re.compile(r"[\w.+-]++(@[\w-]++(?:\.[\w-]++)++)?+"), lambda hit: "***@***" if hit[1] else hit[0]),
    (re.compile(r"\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b"), r"\1.\2.*.*"),
]


_COLONS = re.compile(r"(?i)(?<![\w:])[0-9a-f:]++(?![\w:])")


def _ipv6(hit: re.Match) -> str:
    """12:30:45 这样的时间也带冒号，真能当地址解析的才打码。"""
    try:
        ipaddress.IPv6Address(hit.group())  # 太长的它自己会拒绝
        return "[ipv6]"
    except ValueError:
        return hit.group()


def redact(text: str) -> str:
    for pattern, to in _RULES:
        text = pattern.sub(to, text)
    return _COLONS.sub(_ipv6, text)


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg, record.args = redact(record.getMessage()), None
        return True
