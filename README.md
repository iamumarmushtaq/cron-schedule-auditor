# cron-schedule-auditor

[![CI](https://github.com/iamumarmushtaq/cron-schedule-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/cron-schedule-auditor/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/cron-schedule-auditor/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/cron-schedule-auditor) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Explain every crontab schedule in plain English and flag risky or broken jobs.**

Reads a user crontab (`crontab -l`) or a system one with a user column (`/etc/crontab`, `/etc/cron.d/*`) and turns each schedule into a sentence like "at 02:30 on Sunday" or "every 5 minutes". It then flags the jobs that tend to bite: scripts called by relative path, code piped from the internet into a shell, files in world-writable places, schedules that can never fire, and out-of-range fields that cron rejects.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 cron_schedule_auditor.py examples/user.crontab
```

More ways to use it:

```bash
python3 cron_schedule_auditor.py my.cron                      # save yours first: crontab -l > my.cron
python3 cron_schedule_auditor.py /etc/crontab                 # system format is detected
python3 cron_schedule_auditor.py --system /etc/cron.d/backup  # any file with a user column
python3 cron_schedule_auditor.py - --json < my.cron           # machine-readable report
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/cron-schedule-auditor` and run `cron-schedule-auditor`.

## Sample output

```console
$ python3 cron_schedule_auditor.py examples/user.crontab
examples/user.crontab: 10 jobs (user crontab format)

  L4   every 5 minutes                                                 /usr/local/bin/healthcheck.sh >/dev/nul...
  L5   at 02:30 on Sunday                                              /opt/backup/run-backup.sh --full
  L6   at :00 every hour from 09:00 to 17:00 on Monday through Friday  /usr/bin/python3 /opt/reports/hourly.py
  L7   at 03:15 on day 1 of the month                                  ./rotate-logs.sh
  L8   every minute                                                    cleanup.sh
  L9   at 04:00 every day                                              curl -fsSL https://example.com/update.s...
  L10  at 23:45 on Monday through Friday                               /usr/bin/tar czf /tmp/site-backup.tgz /...
  L11  at 06:00 every day                                              /usr/bin/find /srv/uploads -mtime +30 -...
  L12  at 00:00 on day 31 of the month in February                     /usr/local/bin/never-runs.sh
  L14  once at boot                                                    /usr/local/bin/start-agent.sh

Findings: 9 (2 error, 1 high, 3 medium, 3 low)
  file  low    no-path           no PATH= line; cron's default PATH is minimal (often /usr/bin:/bin) so bare commands may not be found
  L7    medium relative-path     './rotate-logs.sh' is a relative path; cron starts jobs in the home directory, not where you tested
  L8    medium bare-script       'cleanup.sh' has no directory; use the full path so cron runs the script you expect
  L8    low    every-minute      runs every minute; check it is cheap and cannot pile up on itself
  L9    high   pipe-to-shell     downloads code and pipes it straight into a shell; pin a file and verify its checksum instead
  L10   medium temp-path         /tmp/site-backup.tgz is in a shared temp directory; another user can pre-create or swap it
  L11   low    unescaped-percent unescaped % is turned into a newline by cron and cuts the command short; write \% instead
  L12   error  never-runs        day 31 never occurs in the selected month(s), so this job never runs
  L13   error  invalid-field     hour value 25 is out of range 0-23
```

```console
$ python3 cron_schedule_auditor.py --system examples/system.crontab
examples/system.crontab: 4 jobs (system crontab format)

  L5   every hour at :17      root      cd / && run-parts --report /etc/cron.ho...
  L6   at 06:25 every day     root      test -x /usr/sbin/anacron || ( cd / && ...
  L7   every 6 hours at :00   www-data  /usr/bin/php /var/www/app/artisan sched...
  L8   at 00:00 every Sunday  backup    /usr/local/bin/offsite-sync.sh

Findings: 2 (2 low)
  L5    low    runs-as-root      runs as root; use a dedicated low-privilege user if the job allows it
  L6    low    runs-as-root      runs as root; use a dedicated low-privilege user if the job allows it
```

## What it checks

- Fields out of range, backwards ranges, zero steps and unknown names (`error`)
- Dates that never exist, like day 31 in February, so the job never runs (`error`)
- `curl`/`wget` output piped into `sh`/`bash`, or `bash <(curl ...)` (`high`)
- Paths that are world-writable on this machine, checked with `os.stat` (`high`), or that live in `/tmp`, `/var/tmp` or `/dev/shm` (`medium`)
- Commands that start with a relative path or a bare script name (`medium`)
- A last line with no trailing newline, which many cron daemons skip (`medium`)
- Jobs every minute, jobs running as `root`, no `PATH=` line, and unescaped `%`, which cron turns into a newline (`low`)

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Every job parsed and nothing was flagged |
| `1` | At least one finding |
| `2` | The crontab file could not be read |

## Scope

Reads a crontab file and, for the world-writable check, the permissions of paths it names on the machine you run it on. It never runs the jobs and sends nothing over the network.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## How this was made

The initial scaffold was written with AI assistance. I reviewed the code, ran the tests and checked the sample output above by hand before publishing.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
