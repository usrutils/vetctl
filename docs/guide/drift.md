<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Drift

Each full scan stores a baseline in its report. The next scan compares against
it and reports what appeared:

| New since the last scan | Severity |
|-------------------------|----------|
| account with UID 0 | critical |
| SUID or SGID binary | high |
| `authorized_keys` entry | high |
| user account | medium |
| cron job | medium |
| systemd unit | medium |
| listening port | via the [`surface`](modules.md#surface) module |

The first scan only learns the baseline.

## What a file finding shows

Findings about a new or changed file (cron jobs, systemd units, SUID
binaries, `authorized_keys`) carry the file's modification and inode change
times (RFC 3339), owner and mode, in the text and in the evidence. This
dates the change instead of leaving the whole window since the last scan.

For a user crontab under `/var/spool/cron`, the matching `crontab` audit
lines from the journal (`BEGIN EDIT`, `REPLACE`, `END EDIT`, `DELETE`)
around the modification time are included when journald is available. They
name who edited whose crontab.

Cron and unit findings also show what changed: the whole content of a new
file, or a diff against the previous scan for a changed one (up to 40
lines). For this the scan keeps a copy of each cron file up to 64 KiB in its
report. Files that look like they hold secrets (private keys, lines such as
`PASSWORD=`) are never kept or shown. A report from an older version has no
copies, so the first change after an upgrade says no earlier copy is stored.

```text
MEDIUM cron job changed: /var/spool/cron/crontabs/alice

  /var/spool/cron/crontabs/alice was changed since the last scan. Cron is a common way to make malware persistent.

  Modified 2026-12-30T04:12:09Z, inode changed 2026-12-30T04:12:09Z, owner alice (UID 1000), mode -rw-------.

  Journal:
  2026-12-30T04:11:49Z crontab: (root) BEGIN EDIT (alice)
  2026-12-30T04:12:09Z crontab: (root) REPLACE (alice)

  Changes since the last scan:
   # m h dom mon dow command
   0 3 * * * /home/alice/backup.sh
  +*/5 * * * * /tmp/.x
```

## vetctl diff

`vetctl diff` compares the last two full scans: new and resolved findings,
and items added to or removed from every tracked list.

```console
$ vetctl diff
Comparing 2026-12-10T04-17-02 with 2026-12-11T04-17-09
+ 7d2e1a activity HIGH     new SUID binary /usr/local/bin/helper
- 3c4d5e vulns    HIGH     curl 8.5.0: CVE-2024-YYYY
+ activity.suid            path=/usr/local/bin/helper mode=-rwsr-xr-x
+ surface.ports            tcp/8080 node
```

Compare any two scans with `--from` and `--to` (IDs from `vetctl history`).

## Real time

Drift in SUID binaries, `authorized_keys` and cron can also be caught as it
happens by the [watcher](watcher.md).
