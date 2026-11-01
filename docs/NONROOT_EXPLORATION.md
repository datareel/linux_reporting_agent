# drra: non-root mode and attack detection (exploration)

Status: exploration only, 2026-11-01, branch `nonroot-explore` (local, not
pushed). No code changed. Tested on drworkstation2 (RHEL 10.2, dnf 4.20)
with agent 1.1 built in the work tree and run as `datareel` (uid 2589).

Two questions from dougg:

1. Can the agent run from a normal user account and report all it can
   without admin access?
2. Can it check for failed logins that look like break-in attempts, and
   look for web and other attacks using a weekly CVE check?

---

## Part 1: running as a non-root user

### What was run

```
make                                     # as datareel, no install
./drra -c <scratch>/drra.ini report      # paths all under the scratch dir
./drra -c <scratch>/drra_scan.ini scan   # source=csaf, local VEX index file
```

The ini pointed `report_dir`, `data_dir`, `log_file`, `[hooks] dir` and
`[uploads] dir/spool_dir` at a scratch folder and `[https] host` at
127.0.0.1:9. `drra report` prints the report and never sends or registers,
so it is already the dry run. No upload was attempted.

Caveat: `datareel` is in `wheel`, and on this host `/run/log/journal` has
an ACL for `wheel` and `adm`. A plain user (not wheel/adm/systemd-journal)
would not see the system journal. The table says which results depend on
that.

Results:

* The report finished, rc=0, 3,206 lines. It took 3 min 24 s, almost all
  of it `dnf makecache` building a private 206 MB metadata cache in
  `/var/tmp/dnf-datareel-*` (non-root dnf 4 never uses `/var/cache/dnf`
  for downloads).
* Every section was present. Compared with the root fixture
  `tests/fixtures/web1_linux_report_agent.txt` the differences were:
  `UPDATES check=failed` (no `pending_count`/`update` lines), `HOOKS
  skipped`, no `product_serial`, no `sshd_*` keys. Everything else had the
  same keys.
* `UPDATES` failed because `dnf -C` (cache only) as non-root switches to
  the system cache dir `/var/cache/dnf` and then cannot write a missing
  `.solv` file there (`cannot create temporary file:
  /var/cache/dnf/cuda-rhel10-x86_64.solv...`, also `epel.solv` with cuda
  disabled). Without `-C` the same user gets 169 updates and 183 security
  advisories from its own cache, in 8 s once the cache exists. RHEL CDN
  repos work as a user because `/etc/pki/entitlement/*.pem` is 0644.
* `drra scan` with `source=csaf` worked as the user: 46 advisories (1
  critical, 39 important), 220 CVEs, 7,057 unfixed, 9 s. The dnf
  updateinfo merge step hit the same `-C` error, so advisories newer than
  the VEX files would be missed.

### Check by check

| Section / check | Non-root? | What fails and why | Workaround without root | How the report should flag it |
|---|---|---|---|---|
| SYSTEM: os, kernel, hostname, machine-id, timezone, virt | Yes | - | - | - |
| SYSTEM: vendor, product, bios, asset tag | Yes | - | - | - |
| SYSTEM: DMI product_serial | No | `/sys/class/dmi/id/product_serial` is 0400 root; the key is left out silently | None short of root (a root oneshot could copy it to a readable file once at boot) | `serial_status=unavailable reason="needs root"` |
| IP ADDRESS | Yes | - | - | - |
| PERFORMANCE (/proc/stat, meminfo, uptime, process count) | Yes | `hidepid=` on /proc would lower process_count | - | `process_count_scope=own` if /proc is mounted with hidepid |
| DISK USAGE | Yes | Mounts the user cannot stat are skipped | - | - |
| NETWORK (/proc/net/dev, /sys/class/net) | Yes | - | - | - |
| USERS (utmp) | Yes | `/run/utmp` is world readable | - | - |
| ACCOUNTS (getpwent) | Yes | passwd only; the agent does not read /etc/shadow today | - | If password age/lock checks are added later: unavailable without root |
| SECURITY: selinux | Yes | `/sys/fs/selinux/enforce` is world readable | - | - |
| SECURITY: firewalld state + default zone | Yes | `systemctl is-active` and `firewall-cmd --get-default-zone` are allowed for users (polkit lets anyone query) | - | - |
| SECURITY: nftables_rules (when firewalld is not running) | **No, false WARNING** | `nft list ruleset` needs CAP_NET_ADMIN; the agent counts an empty output as 0 rules, and linux/security then says "has no firewall" | None without privilege (a root timer could write the rule count to a file) | `nftables_status=unavailable reason="needs root"`, no `nftables_rules` key; plugin shows UNKNOWN for the firewall item |
| SECURITY: auditd, sshd, dnf-automatic state | Yes | systemctl is-active works as a user | - | - |
| SECURITY: auditd rules (auditctl -s/-l) | No | Not collected today; needs CAP_AUDIT_CONTROL | - | - |
| SECURITY: fips | Yes | - | - | - |
| SECURITY: sshd -T (PermitRootLogin, PasswordAuthentication, port) | **No, silent** | `sshd -T` needs the host keys and `/etc/ssh/sshd_config` (0600) and `sshd_config.d/` (0700); the keys are left out and the plugin prints `?` | Read-only ACL on sshd_config and sshd_config.d (`setfacl -m u:drra:r`), then parse the files (sshd -T still needs host keys, so the agent would need its own parser of Include + first-match rules) | `sshd_status=unavailable reason="needs root"` |
| FAILED SERVICES | Yes | `systemctl list-units --failed` works as a user | - | - |
| UPDATES: last install, kernels, reboot_required | Yes | `rpm -q` reads the rpmdb (world readable); `needs-restarting -r` works as a user | - | - |
| UPDATES: dnf makecache | Works, slow | Builds a per-user cache in /var/tmp (206 MB, 3.5 min first time, kept per updates_refresh_hours) | Point `cachedir` at `~/.cache/drra/dnf` so it is not cleaned by tmpfiles; or rely on root's dnf-makecache.timer (see next row) | `metadata_source=user_cache` |
| UPDATES: dnf -C check-update | **No, ERROR** | `-C` as non-root uses /var/cache/dnf and fails writing .solv files | Drop `-C` for non-root and pass `--setopt=cachedir=~/.cache/drra/dnf` (tested: works, 8 s) | `check=ok` once fixed; on failure `check=failed` as now |
| VULNERABILITIES: CSAF/VEX index (download or local file) + rpmvercmp | Yes | Tested: 46 advisories, same as root would get from the rpmdb | - | - |
| VULNERABILITIES: dnf updateinfo merge / source=dnf | **No, WARNING** | Same `-C` problem | Same fix as check-update | - |
| VULNERABILITIES: OpenSCAP OVAL (RHEL 8/9) | Expected yes (not run here: RHEL 10 has no OVAL) | `oscap oval eval` rpminfo probes only read the rpmdb; the feed download goes to data_dir | - | - |
| COMPLIANCE (oscap xccdf, SSG profile) | **Partial** | Many rules read root-only files (/etc/shadow, sshd_config, audit rules, /etc/sudoers, grub.cfg); oscap reports them as error/notchecked, and some file permission rules can come out as fail | Do not run compliance in user mode, or run it and report `rules_error` separately | `status=unavailable reason="needs root"` (recommended: skip) |
| INSTALLED PACKAGES | Yes | rpmdb is world readable | - | - |
| HOOKS | **No, skipped** | Hook dir and files must be owned by uid 0 | In user mode accept files owned by the agent's own uid (not group/world writable), the same rule uploads.cpp already uses | `skipped ... reason=` as now |
| Upload hooks (uploads.d, spool) | Partly | uploads.cpp accepts files owned by root or the agent uid; the drra-upload group setup needs root and is skipped | Spool under ~/.local/state/drra/spool | - |
| Agent key, registration, report, log | Yes with -c | Defaults are /etc/drra, /var/lib/drra, /var/log/drra; the ini default is the compiled-in `/etc/drra/drra.ini` | XDG defaults when euid != 0 (see design) | - |
| Delivery https | Yes | Outgoing HTTPS only | - | - |
| Delivery cifs / scp | Yes | Credential and key files must be the user's own (0600) | Paths under ~/.config/drra | - |
| Failed-login / break-in checks (new, part 2) | Depends | System journal needs `systemd-journal`, `adm` or `wheel` (ACL on /run/log/journal); /var/log/secure is 0600 root; /var/log/btmp 0660 root:utmp | Add the agent user to `systemd-journal` (read-only, the standard answer) | `status=unavailable reason="needs systemd-journal group"` |
| Web attack log scan (new, part 2) | Depends | /var/log/httpd is 0700 root | `setfacl -m u:drra:rx /var/log/httpd` + default ACL, or logrotate `create 0640 root drra` | `status=unavailable reason="cannot read /var/log/httpd"` |

Summary: 13 of the 14 report areas give a full or nearly full answer as
a normal user. Two need a code fix to stop wrong results (nftables false
"no firewall" warning, dnf `-C`), two are silent gaps (sshd settings, DMI
serial), and compliance should be skipped.

### Proposed design: `--user` mode

**Detection.** User mode is on when `geteuid() != 0` (or `drra --user`,
or `[agent] mode=user`). It never tries anything that needs privilege, so
there are no permission errors to sort out afterwards.

**Paths** (only defaults; any ini value still wins):

| Item | root (now) | user mode |
|---|---|---|
| ini file | /etc/drra/drra.ini | `$XDG_CONFIG_HOME/drra/drra.ini` (~/.config/drra/drra.ini) |
| key, cert, registration, scan results | /var/lib/drra | `$XDG_STATE_HOME/drra` (~/.local/state/drra) |
| report_dir | /var/lib/drra | ~/.local/state/drra |
| log_file | /var/log/drra/drra.log | ~/.local/state/drra/drra.log |
| hooks dir | /etc/drra/report.d | ~/.config/drra/report.d |
| uploads dir / spool | /etc/drra/uploads.d, /var/spool/drra/uploads | ~/.config/drra/uploads.d, ~/.local/state/drra/spool |
| cifs credentials, scp key, known_hosts | /etc/drra, /var/lib/drra | ~/.config/drra |
| dnf cache | /var/cache/dnf | `$XDG_CACHE_HOME/drra/dnf` (~/.cache/drra/dnf) |

`drra config` already prints the settings in use; add `mode=user` and the
resolved paths. `drra init --user` would write the ini with mode 0600.

**Running it.** Two ways, both documented:

1. *User systemd unit* (no admin at all, if lingering is allowed):
   `~/.config/systemd/user/drra.service` with `ExecStart=%h/bin/drra run`
   (or /usr/bin/drra), `Nice=10`, `IOSchedulingClass=idle`; `systemctl
   --user enable --now drra`. To keep it running when the user is logged
   out: `loginctl enable-linger $USER`. On RHEL that is allowed for your
   own account by default polkit policy for an active local session; over
   SSH it may need an admin once. Fallback without systemd: a `crontab`
   entry `*/15 * * * * drra once`.
2. *System unit with a dedicated user* (admin installs once, agent then
   runs with no privilege): `drra-user.service` with `User=drra`,
   `Group=drra`, `SupplementaryGroups=systemd-journal`,
   `StateDirectory=drra`, `LogsDirectory=drra`, `CacheDirectory=drra`,
   `ConfigurationDirectory=drra`, `NoNewPrivileges=yes`,
   `ProtectSystem=strict`, `CapabilityBoundingSet=` (empty). This is the
   best fit for "least privilege" servers: same paths as today, no root
   code path at all. The RPM could ship it next to drra.service.

**Code changes** (all small, in the existing files):

* common.cpp: user-mode default paths; `-c` default from XDG.
* collect.cpp: in user mode skip `nft list ruleset` and `sshd -T` and
  write `*_status=unavailable reason="needs root"` instead; same for the
  DMI serial. Optional: parse sshd_config/sshd_config.d when readable.
* collect.cpp + scan.cpp: in user mode run dnf without `-C` and with
  `--setopt=cachedir=<cache dir>/dnf`; makecache into the same dir.
  (Also worth fixing for root: the cuda repo error shows that one broken
  repo makes `-C` fail for any user that lacks a fresh .solv.)
* hooks.cpp `UnsafeReason`: accept owner == geteuid() in user mode.
* scan.cpp: compliance scan returns `status=unavailable` in user mode.
* Report header: new line `PRIVILEGE: user` (or `root`) after
  `PLATFORM:`, and in SYSTEM `agent_user=<name>` and
  `agent_groups=systemd-journal,...` so the dashboard knows what the
  agent could see.

**Per-check marker.** One convention for every check the agent could not
do: `<check>_status=unavailable reason="needs root"` (key=value, same
style as the rest). The key the check would have written is left out, so
old DRSM plugins never read a fake 0.

**DRSM plugins that need changes** (DRSM repo is the main copy:
~/git/dr_system_monitor/plugins/linux/):

* `linux/security`: treat `nftables_status=unavailable` as UNKNOWN for
  the firewall item, not "has no firewall" (the one false WARNING today);
  print "sshd settings: not readable (agent runs as user)" when
  `sshd_status=unavailable` instead of `?`.
* `linux/checkin`: show `PRIVILEGE: user` as INFO in the detail list.
* `linux/updates`: no change (check=failed already handled); add INFO
  when `metadata_source=user_cache`.
* `linux/vulnerabilities`: no change for CSAF/OVAL/dnf; compliance
  `status=unavailable` must show INFO, not ERROR (check the current
  handling of unknown status values).
* `lra.sh` collector, `lra_report.sh`: parse and keep the `PRIVILEGE:`
  header (unknown header lines are ignored today, so old DRSM is safe).
* Server php: nothing; the key/registration flow does not care who runs
  the agent.

### OpenSCAP / dnf updateinfo without root

* CSAF/VEX (RHEL 10, and any release with the index): works unchanged.
  The index download goes to data_dir; rpm reads are fine. Tested.
* OVAL (RHEL 8/9): `oscap oval eval` only needs rpmdb reads and the feed
  file; expected to work unchanged (to confirm in a UBI 8/9 container
  with `--user 1000`). Memory use is the same (~800 MB peak), so the user
  needs no ulimit lower than that.
* dnf updateinfo: works once `-C` is dropped and cachedir is the agent's
  own. Cost: a private metadata cache (206 MB on this host) and one
  metadata download per refresh (the root dnf-makecache.timer cache
  cannot be shared: dnf 4 refuses to read it without writing .solv
  files). dnf 5 (RHEL 10 option, Fedora) behaves the same for non-root.
* Compliance (xccdf): skip in user mode.

### Effort

| Item | Estimate |
|---|---|
| Agent user mode: XDG paths, PRIVILEGE header, unavailable markers, dnf cachedir, hooks owner rule, compliance skip | 1.5 days |
| User systemd unit + `drra-user.service` (User=drra) in the RPM, docs page, `drra init --user` | 0.5-1 day |
| DRSM: linux/security, checkin, vulnerabilities, collector header, lra_test fixture for a user-mode report | 0.5-1 day |
| Test: plain user (not wheel) in UBI 8/9/10 containers, user unit with linger, upload to the local dashboard | 0.5 day |
| **Total** | **3-4 days** |

---

## Part 2: break-in attempts, web attacks, weekly CVE check

Nothing exists for this today in the Linux agent, the Windows agent or
the DRSM plugins (searched for failed password, btmp, fail2ban, 4625).

### 2a. Failed logins (new SECURITY EVENTS section)

Source: the systemd journal (`sd_journal` API or `journalctl -o json
--since=<last cursor>`), falling back to /var/log/secure when the journal
is not persistent. Keep the journal cursor in data_dir so each report
counts only new events, plus a rolling 24 h window.

Patterns (sshd / sshd-session, pam_unix, pam_faillock, sudo, su, gdm,
polkit, cockpit, vsftpd, dovecot, postfix sasl):

* `Failed password for (invalid user )?X from IP`
* `Invalid user X from IP`, `Connection closed by authenticating user ...
  [preauth]`, `Too many authentication failures`
* `pam_unix(...:auth): authentication failure; ... rhost=IP user=X`
* `pam_faillock ... Consecutive login failures for user X account
  temporarily locked`
* `sudo: X : N incorrect password attempts`, `FAILED SU`
* `Accepted (password|publickey) for X from IP` (successful logins from
  an IP that also failed = possible brute force success: ERROR)

Report lines:

```
SECURITY EVENTS:
status=ok source=journal window_hours=24
auth_failures=31 remote_failures=27 local_failures=4 invalid_users=19 lockouts=1
source_ip ip=203.0.113.7 failures=22 users=root,admin,test first=... last=... success_after_fail=0
user_target user=root failures=12
END SECURITY EVENTS
```

Local vs remote: a failure with `rhost=` / `from <ip>` is remote; gdm,
polkit and console failures without rhost are local (on drworkstation2
the last 30 days show 27 local polkit/gdm failures and 4 sshd failures,
all from ::1). Private address ranges can be listed separately so the
dashboard can warn only on internet sources.

DRSM `linux/logins` plugin: WARNING when remote failures in the window
pass a threshold (default 20) or one IP passes 10; ERROR on a successful
login from an IP that failed N times, on a lockout of root, or on
`PermitRootLogin yes` plus remote root failures. Trend metric
`auth_failures` for the trends page. Optional: note whether fail2ban or
sshd `PerSourcePenalties` (OpenSSH 9.8+, RHEL 10) is active.

Non-root: needs `systemd-journal` group (or adm/wheel ACL as here).
/var/log/secure fallback needs root or an ACL.

### 2b. Web and other attacks (new WEB ATTACKS section)

Source: access and error logs of httpd and nginx (paths from config,
default /var/log/httpd/*access_log, /var/log/nginx/access.log), read
from a saved byte offset (inode + offset, so rotation is handled).

Detections, counted per source IP and per rule:

* Exploit probes: path traversal (`../`, `%2e%2e`), `/etc/passwd`,
  `/.env`, `/.git/`, `wp-login.php`/`xmlrpc.php` on hosts without
  WordPress, `cgi-bin` shells, `/vendor/phpunit/.../eval-stdin.php`,
  `${jndi:` (Log4Shell), `/actuator`, `/HNAP1`, `/boaform`, command
  injection (`;wget`, `|sh`), SQL injection markers (`union select`,
  `' or 1=1`), XSS markers.
* Bursts: many 401/403 (password guessing on basic auth or app logins,
  including the DRSM dashboard and upload.php), many 404s from one IP
  (scanners), 5xx spikes after probes.
* mod_security audit log if present (counts by rule id).
* Optional: SELinux AVC denials for httpd_t, postfix SASL failures,
  dovecot auth failures, firewalld logged drops (`LogDenied=all`).

The rule list is a data file (`/usr/share/drra/web_rules.tsv`, override
in /etc/drra) so it can be updated without a new binary, and the weekly
CVE job (2c) can add rules for newly exploited CVEs.

Report: `rule=<id> hits=N ips=M cve=<CVE if known> sample="<url>"` and top
source IPs. DRSM `linux/webattacks` plugin: INFO for background scanner
noise (every internet host gets it), WARNING when a probe matches a CVE
that the VULNERABILITIES section says is still open on this host (for
example httpd RHSA-2026:89860 is open on drworkstation2 today), or when a
probe got a 200 back on a sensitive path.

### 2c. Weekly CVE check

What "weekly CVE check" can add on top of the daily VULNERABILITIES scan:

* **Known exploited CVEs (CISA KEV)**: the server's `vex_sync.php` (or a
  new `kev_sync.php`) fetches the CISA KEV JSON weekly (it changes a few
  times a week; daily is also cheap, ~1.5 MB) and serves it next to
  vex_index.php. The agent marks every CVE in its VULNERABILITIES list
  that is in KEV: `advisory ... kev=1 kev_added=2026-10-20` and a count
  `exploited=N`. DRSM raises these to ERROR whatever the severity,
  because they are being attacked now.
* **Web rule refresh**: the same weekly job pulls updated probe patterns
  for KEV entries that affect web software, so 2b looks for attacks on
  the newest exploited CVEs.
* **Weekly summary**: a weekly scan (`[scan] interval_hours=168` is
  already possible) is too slow for KEV; keep the daily scan and use the
  weekly job only for feeds and rules.

Non-root: KEV and rules are plain downloads; nothing needs root.

### Effort for part 2

| Item | Estimate |
|---|---|
| SECURITY EVENTS (journal + secure fallback, cursor state, local/remote, success-after-fail) + linux/logins plugin + tests | 2-3 days |
| WEB ATTACKS (log offsets, rule file, httpd/nginx, mod_security) + linux/webattacks plugin + tests | 3-4 days |
| KEV sync on the server, kev flag in VULNERABILITIES, DRSM ERROR + Vulnerabilities page column | 1-1.5 days |
| **Total** | **6-8.5 days** |

### Suggested order

1. Non-root fixes that also help root: dnf `-C` failure on broken repos,
   nftables false warning marker.
2. SECURITY EVENTS (most value for internet-facing hosts).
3. KEV flag (small, reuses the VEX server sync).
4. User mode (paths, unit, PRIVILEGE header, DRSM markers).
5. WEB ATTACKS.

Open questions for dougg:

* User mode as a user systemd unit with linger, a system unit with
  `User=drra`, or both?
* Thresholds for login failure warnings, and should private-network
  sources count?
* Which web logs matter (HostGator-hosted sites are not on hosts the
  agent runs on; the agent can only read logs of servers it is installed
  on).
