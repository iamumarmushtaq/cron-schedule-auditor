"""cron-schedule-auditor: explain every crontab schedule in plain English and flag risky or broken jobs."""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys

__version__ = "0.1.0"

MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
DAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]
MONTH_DAYS = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
MONTH_NAMES = ["January", "February", "March", "April", "May", "June", "July",
               "August", "September", "October", "November", "December"]
DAY_NAMES = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

# name, low, high, aliases
FIELDS = [
    ("minute", 0, 59, None),
    ("hour", 0, 23, None),
    ("day-of-month", 1, 31, None),
    ("month", 1, 12, {n: i + 1 for i, n in enumerate(MONTHS)}),
    ("day-of-week", 0, 7, {n: i for i, n in enumerate(DAYS)}),
]
SPECIAL = {
    "@reboot": "once at boot",
    "@yearly": "at 00:00 on January 1st", "@annually": "at 00:00 on January 1st",
    "@monthly": "at 00:00 on day 1 of every month",
    "@weekly": "at 00:00 every Sunday",
    "@daily": "at 00:00 every day", "@midnight": "at 00:00 every day",
    "@hourly": "every hour at :00",
}
ENV_LINE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
TMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
PIPE_TO_SHELL = re.compile(
    r"\b(curl|wget|fetch)\b[^|;&]*\|\s*(sudo\s+)?(\S*/)?(ba|da|z|k|fi)?sh\b"  # curl URL | sh
    r"|\b(ba|da|z|k)?sh\s+(-c\s+[\"']?\$\(|<\(\s*)(curl|wget)\b"  # sh -c "$(curl URL)" / bash <(curl URL)
)
ABS_PATH = re.compile(r"""(?:^|[\s=<>|;&'"(`])(/[^\s'";|&<>()`]+)""")
SCRIPT_EXT = re.compile(r"\.(sh|bash|py|pl|rb|php|js)$")
SEVERITY_ORDER = {"error": 0, "high": 1, "medium": 2, "low": 3}


class FieldError(ValueError):
    pass


def _value(token: str, name: str, low: int, high: int, aliases: dict | None) -> int:
    t = token.lower()
    if aliases and t in aliases:
        return aliases[t]
    if not t.isdigit():
        raise FieldError(f"{name} value {token!r} is not a number")
    v = int(t)
    if not low <= v <= high:
        raise FieldError(f"{name} value {v} is out of range {low}-{high}")
    return v


def expand_field(text: str, index: int) -> list[int]:
    """Expand one cron field into the sorted list of values it matches. Raises FieldError."""
    name, low, high, aliases = FIELDS[index]
    values: set[int] = set()
    for item in text.split(","):
        if not item:
            raise FieldError(f"{name} field {text!r} has an empty list item")
        base, _, step_s = item.partition("/")
        step = 1
        if step_s:
            if not step_s.isdigit() or int(step_s) == 0:
                raise FieldError(f"{name} step {step_s!r} must be a positive number")
            step = int(step_s)
        if base == "*":
            start, end = low, high
        elif "-" in base:
            a, _, b = base.partition("-")
            start, end = _value(a, name, low, high, aliases), _value(b, name, low, high, aliases)
            if start > end:
                raise FieldError(f"{name} range {base!r} runs backwards")
        else:
            start = _value(base, name, low, high, aliases)
            end = high if step_s else start
        values.update(range(start, end + 1, step))
    if index == 4 and 7 in values:  # 7 is another way to write Sunday
        values.discard(7)
        values.add(0)
    return sorted(values)


def _join(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _runs(values: list[int]) -> list[tuple[int, int]]:
    runs: list[tuple[int, int]] = []
    for v in values:
        if runs and v == runs[-1][1] + 1:
            runs[-1] = (runs[-1][0], v)
        else:
            runs.append((v, v))
    return runs


def _list(values: list[int], fmt, through: str = " through ") -> str:
    parts = []
    for a, b in _runs(values):
        parts.append(fmt(a) if a == b else f"{fmt(a)}{through}{fmt(b)}" if b - a > 1 else f"{fmt(a)} and {fmt(b)}")
    return _join(parts)


def _window(hours: list[int]) -> str:
    runs = _runs(hours)
    if len(runs) == 1:
        return f"from {runs[0][0]:02d}:00 to {runs[0][1]:02d}:59"
    return "during hours " + _list(hours, lambda h: f"{h:02d}", "-")


def _step(text: str) -> int | None:
    m = re.fullmatch(r"\*/(\d+)", text)
    return int(m.group(1)) if m else None


def describe(fields: list[str]) -> str:
    """Plain-English description of a validated five-field schedule."""
    m_t, h_t, dom_t, mon_t, dow_t = fields
    mins, hours, doms, mons, dows = (expand_field(f, i) for i, f in enumerate(fields))
    all_m, all_h = len(mins) == 60, len(hours) == 24
    hh = lambda h: f"{h:02d}:00"  # noqa: E731

    if all_m and all_h:
        when = "every minute"
    elif all_m:
        when = f"every minute {_window(hours)}"
    elif _step(m_t) and all_h:
        when = f"every {_step(m_t)} minutes"
    elif _step(m_t):
        when = f"every {_step(m_t)} minutes {_window(hours)}"
    elif all_h:
        when = "every hour at " + _join([f":{m:02d}" for m in mins])
    elif _step(h_t) and len(mins) <= 4:
        when = f"every {_step(h_t)} hours at " + _join([f":{m:02d}" for m in mins])
    elif len(mins) * len(hours) <= 6:
        when = "at " + _join([f"{h:02d}:{m:02d}" for h in hours for m in mins])
    elif len(mins) == 1 and len(_runs(hours)) == 1:
        when = f"at :{mins[0]:02d} every hour from {hh(hours[0])} to {hh(hours[-1])}"
    elif len(mins) == 1:
        when = f"at :{mins[0]:02d} past {_list(hours, hh, '-')}"
    else:
        when = f"at minutes {_list(mins, str, '-')} past {_list(hours, hh, '-')}"

    day_bits = []
    dom_all, dow_all = len(doms) == 31, len(dows) == 7
    if not dom_all:
        st = _step(dom_t)
        day_bits.append(f"every {st} days" if st else
                        f"on day{'s' if len(doms) > 1 else ''} {_list(doms, str)} of the month")
    if not dow_all:
        day_bits.append("on " + _list(dows, lambda d: DAY_NAMES[d]))
    if day_bits:
        when += " " + " or ".join(day_bits)  # cron ORs day-of-month and day-of-week
    elif when.startswith("at "):
        when += " every day"
    if len(mons) != 12:
        st = _step(mon_t)
        when += f" every {st} months" if st else " in " + _list(mons, lambda m: MONTH_NAMES[m - 1])
    return when


def _never_runs(fields: list[str]) -> bool:
    """True when day-of-week is unrestricted and no chosen day exists in any chosen month (e.g. Feb 31)."""
    if len(expand_field(fields[4], 4)) != 7:
        return False
    doms, mons = expand_field(fields[2], 2), expand_field(fields[3], 3)
    return min(doms) > max(MONTH_DAYS[m - 1] for m in mons)


def _first_word(command: str) -> str:
    words = command.split()
    while words and ENV_LINE.match(words[0]) and "=" in words[0]:
        words = words[1:]  # FOO=bar cmd
    return words[0].strip("'\"") if words else ""


def _is_world_writable(path: str) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    return (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)) and bool(st.st_mode & 0o002)


def check_command(command: str) -> list[tuple[str, str, str]]:
    """Findings for one job command as (severity, code, message)."""
    out = []
    first = _first_word(command)
    if first and not first.startswith(("/", "~", "$")):
        if "/" in first:
            out.append(("medium", "relative-path",
                        f"'{first}' is a relative path; cron starts jobs in the home directory, not where you tested"))
        elif SCRIPT_EXT.search(first):
            out.append(("medium", "bare-script",
                        f"'{first}' has no directory; use the full path so cron runs the script you expect"))
    if PIPE_TO_SHELL.search(command):
        out.append(("high", "pipe-to-shell",
                    "downloads code and pipes it straight into a shell; pin a file and verify its checksum instead"))
    seen = set()
    for path in ABS_PATH.findall(command):
        path = path.rstrip(".,")
        if path in seen:
            continue
        seen.add(path)
        if _is_world_writable(path):
            out.append(("high", "world-writable", f"{path} is world-writable on this machine; any local user can change it"))
        elif path.startswith(TMP_DIRS) or path.rstrip("/") + "/" in TMP_DIRS:
            out.append(("medium", "temp-path",
                        f"{path} is in a shared temp directory; another user can pre-create or swap it"))
        elif _is_world_writable(os.path.dirname(path)) and not path.startswith("/dev/"):
            out.append(("high", "world-writable", f"{os.path.dirname(path)}/ is world-writable on this machine; "
                                                  f"anyone can replace {os.path.basename(path)}"))
    if re.search(r"(?<!\\)%", command):
        out.append(("low", "unescaped-percent",
                    "unescaped % is turned into a newline by cron and cuts the command short; write \\% instead"))
    return out


def audit(text: str, system: bool = False) -> dict:
    jobs: list[dict] = []
    findings: list[dict] = []
    env: dict[str, str] = {}

    def add(line: int, sev: str, code: str, msg: str) -> None:
        findings.append({"line": line, "severity": sev, "code": code, "message": msg})

    lines = text.splitlines()
    for no, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        env_m = ENV_LINE.match(line)
        if env_m and not line.startswith("@"):
            env[env_m.group(1)] = env_m.group(2).strip().strip("'\"")
            continue
        parts = line.split(None, 1 if line.startswith("@") else 5)
        if line.startswith("@"):
            key = parts[0].lower()
            if key not in SPECIAL:
                add(no, "error", "invalid-schedule", f"unknown shortcut {parts[0]!r}")
                continue
            schedule, rest, when = parts[0], parts[1] if len(parts) > 1 else "", SPECIAL[key]
            fields = None
        else:
            if len(parts) < 6:
                add(no, "error", "invalid-schedule", "expected 5 time fields followed by a command")
                continue
            fields, rest = parts[:5], parts[5]
            schedule = " ".join(fields)
            try:
                when = describe(fields)
            except FieldError as exc:
                add(no, "error", "invalid-field", str(exc))
                continue
        user = None
        if system:
            user_cmd = rest.split(None, 1)
            if len(user_cmd) < 2:
                add(no, "error", "invalid-schedule", "system crontab line needs a user column and a command")
                continue
            user, rest = user_cmd
        command = rest.strip()
        if not command:
            add(no, "error", "invalid-schedule", "no command after the schedule")
            continue
        jobs.append({"line": no, "schedule": schedule, "user": user, "command": command, "explanation": when})
        if fields and _never_runs(fields):
            add(no, "error", "never-runs", f"day {fields[2]} never occurs in the selected month(s), so this job never runs")
        if not system and _first_word(command) == "root":
            add(no, "low", "user-column", "command starts with 'root'; this looks like /etc/crontab format, try --system")
        if fields and len(expand_field(fields[0], 0)) == 60:
            add(no, "low", "every-minute", "runs every minute; check it is cheap and cannot pile up on itself")
        if user == "root":
            add(no, "low", "runs-as-root", "runs as root; use a dedicated low-privilege user if the job allows it")
        for sev, code, msg in check_command(command):
            add(no, sev, code, msg)

    if jobs and "PATH" not in env:
        add(0, "low", "no-path", "no PATH= line; cron's default PATH is minimal (often /usr/bin:/bin) "
                                 "so bare commands may not be found")
    if jobs and text and not text.endswith("\n") and lines and jobs[-1]["line"] == len(lines):
        add(len(lines), "medium", "no-final-newline", "file does not end with a newline; many cron daemons "
                                                      "silently skip the last line")
    findings.sort(key=lambda f: (f["line"], SEVERITY_ORDER[f["severity"]]))
    return {"format": "system" if system else "user", "env": env, "jobs": jobs, "findings": findings}


def _short(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 3] + "..."


def render(rep: dict, source: str) -> str:
    out = [f"{source}: {len(rep['jobs'])} jobs ({rep['format']} crontab format)", ""]
    width = min(max([len(j["explanation"]) for j in rep["jobs"]] + [10]), 64)
    uw = max([len(j["user"] or "") for j in rep["jobs"]] + [0])
    for j in rep["jobs"]:
        who = f"{j['user']:<{uw}}  " if uw else ""
        out.append(f"  L{j['line']:<3} {_short(j['explanation'], 64):<{width}}  {who}{_short(j['command'], 42)}")
    fs = rep["findings"]
    counts = {s: sum(f["severity"] == s for f in fs) for s in SEVERITY_ORDER}
    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n)
    out += ["", f"Findings: {len(fs)}" + (f" ({summary})" if summary else "")]
    for f in fs:
        where = f"L{f['line']}" if f["line"] else "file"
        out.append(f"  {where:<5} {f['severity']:<6} {f['code']:<17} {f['message']}")
    if not fs:
        out.append("  none")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cron-schedule-auditor", description=__doc__)
    p.add_argument("crontab", help="crontab file (save yours with `crontab -l > my.cron`), or - for stdin")
    p.add_argument("--system", action="store_true",
                   help="system format with a user column (/etc/crontab, /etc/cron.d/*); automatic for those paths")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        if a.crontab == "-":
            text = sys.stdin.read()
        else:
            with open(a.crontab, encoding="utf-8", errors="replace", newline="") as fh:
                text = fh.read()
    except OSError as exc:
        print(f"cron-schedule-auditor: {exc}", file=sys.stderr)
        return 2
    system = a.system or a.crontab == "/etc/crontab" or a.crontab.startswith("/etc/cron.d/")
    rep = audit(text, system)
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        print(render(rep, "stdin" if a.crontab == "-" else a.crontab))
    return 1 if rep["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
