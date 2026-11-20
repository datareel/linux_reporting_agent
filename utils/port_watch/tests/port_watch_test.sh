#!/bin/bash
# port_watch_test.sh
# Tests port_watch on fixture kernel lines and ss output: denied packets
# per source, scans, scopes, the saved position in a syslog file, the
# accepted listening ports (first run, a new listener, --accept-listeners)
# and the CSV, lines and listeners output. With DRSM_DIR set to a DRSM
# tree it also checks the manifest rules with DRSM's rule code.
#
# Usage: [KEEP=1] [DRSM_DIR=~/git/dr_system_monitor] utils/port_watch/tests/port_watch_test.sh
#
# No root, no network, no firewall change.

HERE=$(cd "$(dirname "$0")/.." && pwd)
PW="${HERE}/port_watch"
FIX="${HERE}/tests/fixtures"
T=$(mktemp -d)
function cleanup() {
    if [ "${KEEP}" == "" ]; then rm -rf "${T}"; else echo "Kept ${T}"; fi
}
trap cleanup EXIT
failures=0
function pass() { echo "PASS - $*"; }
function fail() { echo "FAIL - $*"; failures=$((failures + 1)); }
function expect() {
    if grep -qF -- "${3}" "${2}" 2> /dev/null; then pass "${1}"; else fail "${1}: '${3}' not in ${2}"; fi
}
function reject() {
    if grep -qF -- "${3}" "${2}" 2> /dev/null; then fail "${1}: '${3}' in ${2}"; else pass "${1}"; fi
}

# Denied packets
"${PW}" --input "${FIX}/kernel_denied.log" --ss-input "${FIX}/ss_base.txt" --trusted "10.0.0.0/8" > "${T}/pw.csv"
expect "csv header" "${T}/pw.csv" "scope,source,packets,ports,protocols,ports_tried,first,last,kind"
expect "scan row" "${T}/pw.csv" "remote,203.0.113.66,18,18,TCP,tcp/21 tcp/22 tcp/23"
expect "scan kind" "${T}/pw.csv" "Nov 18 04:10:00,Nov 18 04:10:17,scan"
expect "probe with two protocols" "${T}/pw.csv" "remote,198.51.100.9,5,2,TCP+UDP,tcp/3389 udp/161,Nov 18 05:00:00,Nov 18 05:10:00,probe"
expect "icmp" "${T}/pw.csv" "remote,198.51.100.30,1,1,ICMP,icmp,"
expect "trusted scope" "${T}/pw.csv" "trusted,10.0.0.20,1,1,TCP,tcp/9100"
reject "other kernel lines" "${T}/pw.csv" "audit"

"${PW}" --input "${FIX}/kernel_denied.log" --ss-input "${FIX}/ss_base.txt" --trusted "10.0.0.0/8" --format lines > "${T}/pw.lines"
expect "INFO line" "${T}/pw.lines" "denied packets from 3 addresses, 1 port scans"
expect "scan warning" "${T}/pw.lines" "WARNING - port scan from 203.0.113.66: 18 packets to 18 ports"
expect "denied_packets (remote only)" "${T}/pw.lines" "DETAIL denied_packets=24"
expect "scan_sources" "${T}/pw.lines" "DETAIL scan_sources=1"
expect "trusted_denied" "${T}/pw.lines" "DETAIL trusted_denied=1"
expect "top port" "${T}/pw.lines" "DETAIL top_ports=tcp/3389:5"
expect "table" "${T}/pw.lines" "UPLOAD columns|Scope|Source|Packets|Ports|Protocols|Ports tried|First|Last|Kind"
expect "listeners counted" "${T}/pw.lines" "DETAIL listeners=4"
expect "no new listener on the first look" "${T}/pw.lines" "DETAIL new_listeners=0"
"${PW}" --input "${FIX}/kernel_denied.log" --ss-input "${FIX}/ss_base.txt" --scan 20 --format lines > "${T}/pw2.lines"
expect "--scan limit" "${T}/pw2.lines" "DETAIL scan_sources=0"
"${PW}" --input "${FIX}/kernel_denied.log" --scan 0 > /dev/null 2> "${T}/err"
expect "--scan needs a number" "${T}/err" "--scan needs a number above 0"

# Saved position and the accepted listening ports
S="${T}/st"; mkdir -p "${S}"
head -10 "${FIX}/kernel_denied.log" > "${S}/messages"
"${PW}" --source messages --log "${S}/messages" --state "${S}/pw.state" --ss-input "${FIX}/ss_base.txt" --format lines > "${S}/run1"
expect "first run reads 10 lines" "${S}/run1" "DETAIL lines_read=10"
expect "accepted list saved" "${S}/pw.listen" "tcp|0.0.0.0:22|sshd"
if [ "$(stat -c %a "${S}/pw.listen")" == "600" ]; then pass "listen file mode 600"; else fail "listen file mode"; fi
tail -n +11 "${FIX}/kernel_denied.log" >> "${S}/messages"
"${PW}" --source messages --log "${S}/messages" --state "${S}/pw.state" --ss-input "${FIX}/ss_new.txt" --format lines > "${S}/run2"
expect "second run reads only the new lines" "${S}/run2" "DETAIL lines_read=15"
expect "new listener warning" "${S}/run2" "WARNING - new listening port tcp 0.0.0.0:4444 (nc), not in the accepted list"
expect "new_listeners" "${S}/run2" "DETAIL new_listeners=1"
expect "new_exposed_listeners" "${S}/run2" "DETAIL new_exposed_listeners=1"
"${PW}" --source messages --log "${S}/messages" --state "${S}/pw.state" --ss-input "${FIX}/ss_new.txt" --format listeners > "${S}/run3"
expect "listeners csv" "${S}/run3" "tcp,0.0.0.0:4444,nc,new"
expect "listeners csv accepted" "${S}/run3" "tcp,0.0.0.0:22,sshd,accepted"
expect "nothing new to read" "${S}/run3" "protocol,address,program,state"
"${PW}" --source messages --log "${S}/messages" --state "${S}/pw.state" --ss-input "${FIX}/ss_new.txt" --accept-listeners --format lines > "${S}/run4"
"${PW}" --source messages --log "${S}/messages" --state "${S}/pw.state" --ss-input "${FIX}/ss_base.txt" --format lines > "${S}/run5"
expect "after --accept-listeners: no new" "${S}/run5" "DETAIL new_listeners=0"
expect "closed listener" "${S}/run5" "INFO - accepted listening port tcp 0.0.0.0:4444 is closed"
grep -v '127.0.0.1:631' "${FIX}/ss_base.txt" > "${S}/ss_loop"
echo 'tcp   LISTEN 0      5          127.0.0.1:8125      0.0.0.0:*    users:(("statsd",pid=7000,fd=3))' >> "${S}/ss_loop"
"${PW}" --source messages --log "${S}/messages" --state "${S}/pw.state" --ss-input "${S}/ss_loop" --format lines > "${S}/run6"
expect "loopback listener is new" "${S}/run6" "DETAIL new_listeners=1"
expect "but not exposed" "${S}/run6" "DETAIL new_exposed_listeners=0"
"${PW}" --input "${FIX}/kernel_denied.log" --no-listeners --format lines > "${T}/nol"
reject "--no-listeners" "${T}/nol" "DETAIL listeners="

# Manifest rules with DRSM's rule code
if [ "${DRSM_DIR}" != "" ] && [ -f "${DRSM_DIR}/plugins/uploads/upload_probe.sh" ]; then
    eval "$(sed -n '/^function upload_rules()/,/^}/p' "${DRSM_DIR}/plugins/uploads/upload_probe.sh")"
    conf="${HERE}/drsm/uploads/port_watch/plugin.conf"
    crit=$(sed -n 's/^CRIT_IF="\(.*\)"/\1/p' "${conf}")
    warn=$(sed -n 's/^WARN_IF="\(.*\)"/\1/p' "${conf}")
    sed 's/^DETAIL \([^=]*\)=/UPLOAD value|\1|/' "${S}/run2" > "${T}/vals2"
    sed 's/^DETAIL \([^=]*\)=/UPLOAD value|\1|/' "${S}/run6" > "${T}/vals6"
    if upload_rules "${T}/vals2" "${crit}" | grep -q 'new_exposed_listeners'; then pass "rule: exposed listener is an error"; else fail "rule: exposed listener"; fi
    if upload_rules "${T}/vals6" "${crit}" | grep -q .; then fail "rule: loopback listener is not an error"; else pass "rule: loopback listener is not an error"; fi
    if upload_rules "${T}/vals6" "${warn}" | grep -q 'new_listeners'; then pass "rule: loopback listener warns"; else fail "rule: loopback listener warns"; fi
    if upload_rules "${T}/vals2" "${warn} or ${crit}" | grep -q '^BAD'; then fail "rules parse"; else pass "rules parse"; fi
else
    echo "SKIP - manifest rules: set DRSM_DIR to a DRSM tree"
fi

echo
if [ "${failures}" == "0" ]; then echo "All tests passed"; else echo "${failures} test(s) failed"; fi
[ "${failures}" == "0" ]
