# port_watch

Port intrusion watch for RHEL 8, 9 and 10, since the last run:

- **Port scans and probes:** the packets the firewall denied, from the kernel log lines firewalld writes when it logs denied packets. They are counted per source address: packets, the ports tried, the protocols, and the first and last time. An address that tried `--scan` (10) or more ports in one run is a **scan**; fewer is a **probe**.
- **Listening ports:** the TCP and UDP sockets listening now (`ss -tulnp`), compared with the accepted list. A new listener, such as a backdoor or a service that should not be there, stays on the dashboard until `--accept-listeners` accepts it. A new listener that other hosts can reach (not on 127.0.0.1 or ::1) is an error.

port_watch changes no firewall setting.

## Denied packets must be logged

firewalld logs nothing about denied packets by default. port_watch reports `firewall_log_denied` (`off`, `unicast`, `all` ...), and with `off` it adds an INFO line and the dashboard warns, because scans cannot be seen. To turn the log on (it writes one kernel line per denied packet):

```
firewall-cmd --get-log-denied
sudo firewall-cmd --set-log-denied=unicast
```

Any LOG or nftables `log` rule that writes `SRC= DST= PROTO=` lines works too. On a cloud server (AWS, Azure ...) the provider's security group drops most traffic before it reaches the host, so the host log shows only what the security group lets through, usually the SSH port. Watch the SSH logins with [auth_watch](../auth_watch/README.md), and use the provider's flow logs for the rest.

## Output

CSV, one row per source address:

```
scope,source,packets,ports,protocols,ports_tried,first,last,kind
remote,203.0.113.66,18,18,TCP,tcp/21 tcp/22 tcp/23 tcp/25 tcp/80 ...,Nov 18 04:10:00,Nov 18 04:10:17,scan
remote,198.51.100.9,5,2,TCP+UDP,tcp/3389 udp/161,Nov 18 05:00:00,Nov 18 05:10:00,probe
trusted,10.0.0.20,1,1,TCP,tcp/9100,Nov 18 05:20:00,Nov 18 05:20:00,probe
```

`--format listeners` lists the listening sockets (`protocol,address,program,state`, with `new` or `accepted`). `--format lines` (and `--submit`) gives DRSM lines:

- `WARNING -` lines for each scan (the 10 busiest) and each new listening port;
- `INFO -` lines for closed accepted ports and for denied-packet logging that is off;
- `DETAIL` values: `denied_packets` and `denied_sources` (remote addresses), `scan_sources`, `top_source`, `top_source_packets`, `top_ports`, `trusted_denied`, `listeners`, `listeners_all_addresses`, `new_listeners`, `new_exposed_listeners`, `closed_listeners`, `firewall_log_denied`, `firewall_logging` (0 or 1), `lines_read`;
- the table of source addresses.

## Where it starts

The position is saved in `/var/lib/drra_utils/port_watch.state` (root) or `~/.local/state/drra_utils/port_watch.state`: the journal cursor of the kernel messages, or the inode and size of `/var/log/messages` (`--source messages`). After a log rotation, the rest of the rotated file is read first. The first journal run reads the last 24 hours. The accepted listening ports are in `<state>.listen` (mode 600), written on the first run and by `--accept-listeners`, never otherwise.

## Options

```
port_watch [--source auto|journal|messages] [--log FILE] [--input FILE]
           [--ss-input FILE] [--since TIME] [--state FILE] [--no-save]
           [--sudo] [--trusted LIST] [--scan N] [--accept-listeners]
           [--no-listeners] [--format csv|lines|listeners] [--out FILE]
           [--submit [--now] [--hook ID] [--drra PATH] [--drra-config INI]]
```

Root (or `--sudo`) is needed to read the kernel log, to see the programs behind the listening sockets, and to ask firewalld whether denied packets are logged.

## On the dashboard

```
# On the monitor host
cp -r utils/port_watch/drsm/uploads/port_watch <drsm>/plugins/uploads/

# On the agent host
sudo utils/install_util.sh port_watch --cron            # dry run
sudo utils/install_util.sh port_watch --cron --apply
sudo /usr/local/libexec/drra-utils/port_watch --submit --now
drra uploads
```

The cron file runs it every 15 minutes. The manifest warns on `scan_sources`, `new_listeners` or `firewall_logging == 0`, raises an error on `new_exposed_listeners`, and warns when the data is over 2 hours old. After a planned change (a new service), accept the listening ports:

```
sudo /usr/local/libexec/drra-utils/port_watch --accept-listeners --submit --now
```

## Test

```
utils/port_watch/tests/port_watch_test.sh
DRSM_DIR=~/git/dr_system_monitor utils/port_watch/tests/port_watch_test.sh   # also the manifest rules
```

The fixtures use documentation addresses (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24).
