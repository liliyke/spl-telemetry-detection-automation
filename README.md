# SPL Telemetry, Detection & Automation

50 Splunk SPL recipes for searching, hunting, and operationalizing detections on Splunk Enterprise. Most assume CIM-mapped data via the Splunk TAs (`Splunk_TA_windows`, `Splunk_TA_nix`, etc.); a few use raw sourcetypes.

Sections:
- **Telemetry** (1–20) — searches over wineventlog, syslog, JSON, CSV, CloudTrail, Suricata, Sysmon; tstats over data models.
- **Detection** (21–35) — failed-login burst, LSASS, encoded PowerShell, new admin, lateral SMB, mailbox forwarding, DGA, beacons.
- **Automation** (36–50) — savedsearches, alerts, ES correlations, REST API, HEC, RBA framework.

---

## Table of contents

| # | Recipe |
|---|---|
| 1 | [Basic search by index + sourcetype](#1-basic-search-by-index--sourcetype) |
| 2 | [Filter by EventCode](#2-filter-by-eventcode) |
| 3 | [Extract fields with rex](#3-extract-fields-with-rex) |
| 4 | [Parse JSON in an event](#4-parse-json-in-an-event) |
| 5 | [Parse CSV in an event](#5-parse-csv-in-an-event) |
| 6 | [Decode base64](#6-decode-base64) |
| 7 | [Bucket events with bin](#7-bucket-events-with-bin) |
| 8 | [Timechart of counts](#8-timechart-of-counts) |
| 9 | [eventstats for window-relative metrics](#9-eventstats-for-window-relative-metrics) |
| 10 | [streamstats for running totals](#10-streamstats-for-running-totals) |
| 11 | [Top N values](#11-top-n-values) |
| 12 | [tstats from an accelerated data model](#12-tstats-from-an-accelerated-data-model) |
| 13 | [Cross-source join](#13-cross-source-join) |
| 14 | [Use a lookup table](#14-use-a-lookup-table) |
| 15 | [inputlookup for a CSV](#15-inputlookup-for-a-csv) |
| 16 | [Sysmon EID 1 process_creation](#16-sysmon-eid-1-process_creation) |
| 17 | [WinEventLog:Security failures](#17-wineventlogsecurity-failures) |
| 18 | [Defender alerts](#18-defender-alerts) |
| 19 | [AWS CloudTrail authenticated calls](#19-aws-cloudtrail-authenticated-calls) |
| 20 | [Suricata eve.json](#20-suricata-evejson) |
| 21 | [Failed-login burst from one IP](#21-failed-login-burst-from-one-ip) |
| 22 | [LSASS access via Sysmon EID 10](#22-lsass-access-via-sysmon-eid-10) |
| 23 | [PowerShell -EncodedCommand and decoded preview](#23-powershell--encodedcommand-and-decoded-preview) |
| 24 | [New local admin (4720+4732 transaction)](#24-new-local-admin-47204732-transaction) |
| 25 | [Lateral SMB by user + host](#25-lateral-smb-by-user--host) |
| 26 | [Off-hours admin sign-ins](#26-off-hours-admin-sign-ins) |
| 27 | [WMI persistence triplet](#27-wmi-persistence-triplet) |
| 28 | [Mailbox forwarding rule](#28-mailbox-forwarding-rule) |
| 29 | [Rare process executions](#29-rare-process-executions) |
| 30 | [DGA via subdomain shape](#30-dga-via-subdomain-shape) |
| 31 | [Impossible-travel via iplocation](#31-impossible-travel-via-iplocation) |
| 32 | [Webshell content patterns](#32-webshell-content-patterns) |
| 33 | [Sudo NOPASSWD usage](#33-sudo-nopasswd-usage) |
| 34 | [Suspicious cron file creation](#34-suspicious-cron-file-creation) |
| 35 | [Outbound to new external IPs](#35-outbound-to-new-external-ips) |
| 36 | [Save as alert (basic)](#36-save-as-alert-basic) |
| 37 | [Notable event in Enterprise Security](#37-notable-event-in-enterprise-security) |
| 38 | [Adaptive Response to Slack](#38-adaptive-response-to-slack) |
| 39 | [Trigger via Splunk REST API](#39-trigger-via-splunk-rest-api) |
| 40 | [HEC programmatic ingestion](#40-hec-programmatic-ingestion) |
| 41 | [inputlookup as persistence cache](#41-inputlookup-as-persistence-cache) |
| 42 | [Macro definition](#42-macro-definition) |
| 43 | [Saved report scheduling](#43-saved-report-scheduling) |
| 44 | [Tags + eventtypes for normalization](#44-tags--eventtypes-for-normalization) |
| 45 | [Drilldown configuration in dashboard](#45-drilldown-configuration-in-dashboard) |
| 46 | [Summary indexing for performance](#46-summary-indexing-for-performance) |
| 47 | [Risk-Based Alerting (RBA) framework](#47-risk-based-alerting-rba-framework) |
| 48 | [Geomap visualization](#48-geomap-visualization) |
| 49 | [Adaptive thresholds via stats anomaly](#49-adaptive-thresholds-via-stats-anomaly) |
| 50 | [Compose alert + enrichment one-liner](#50-compose-alert--enrichment-one-liner) |

---

## Telemetry

### 1. Basic search by index + sourcetype

```spl
index=wineventlog sourcetype="WinEventLog:Security" earliest=-1h@h
| stats count
```

**Sample output:**
```
count
-----
14237
```

**Tuning:** always lead with `index=`. Without it, Splunk searches all indexes you're allowed to see — slow.

---

### 2. Filter by EventCode

```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
| table _time, user, src_ip
```

**Sample output:**
```
_time                  user    src_ip
2026-05-23 09:11:09   admin   185.220.101.34
```

**Tuning:** `EventCode=4625 OR EventCode=4624` for combined success+failure. Wrap multi-value in parens.

---

### 3. Extract fields with rex

```spl
index=apache sourcetype=access_combined
| rex field=_raw "\"(?<method>\w+)\s(?<uri>\S+)\s\S+\"\s(?<status>\d+)"
| where status >= 400
| table _time, src_ip, method, uri, status
```

**Sample output:**
```
_time                 src_ip          method  uri      status
2026-05-23 09:11:09  198.51.100.7   GET     /admin   401
```

**Tuning:** prefer `props.conf`/`transforms.conf` field extractions at index time for high-frequency searches — `rex` at search time is fine for ad-hoc.

---

### 4. Parse JSON in an event

```spl
index=app
| spath input=_raw
| table _time, user, source.ip, event.outcome
```

**Sample output:** flattened columns from the JSON.

**Tuning:** `spath` accepts a `path=` argument for surgical extraction: `| spath path="event.outcome" output=outcome`.

---

### 5. Parse CSV in an event

```spl
index=app sourcetype=csv_logins
| rex field=_raw "(?<ts>[^,]+),(?<user>[^,]+),(?<ip>[^,]+),(?<outcome>[^,]+)"
| where outcome="failure"
| table ts, user, ip
```

**Tuning:** for first-row-header CSV, you can use `extract` (key-value extractor) if you've configured it; otherwise `rex` is the fallback.

---

### 6. Decode base64

Requires the `base64` app or a custom `eval` macro. With the official Base64 app:

```spl
index=wineventlog sourcetype="WinEventLog:*" EventCode=4688
| rex field=CommandLine "(?i)-(?:enc|encodedcommand)\s+(?<b64>[A-Za-z0-9+/=]+)"
| where isnotnull(b64)
| eval decoded=base64decode(b64)
| table _time, user, decoded
```

**Tuning:** if the encoded value is UTF-16 LE (the PowerShell norm), the decoded text will have null-byte interleaving; some Base64 apps return clean strings.

---

### 7. Bucket events with bin

```spl
index=wineventlog EventCode=4625
| bin _time span=5m
| stats count by _time, src_ip
| sort - count
```

**Sample output:**
```
_time                  src_ip          count
2026-05-23 09:10:00   185.220.101.34  47
```

**Tuning:** `bin _time span=1m` for finer granularity; `1h` for daily-scale visualizations.

---

### 8. Timechart of counts

```spl
index=wineventlog EventCode=4625 earliest=-24h@h
| timechart span=15m count by src_ip useother=true limit=5
```

**Sample output:** line chart of failure counts per IP.

**Tuning:** `useother=true` rolls everything beyond the limit into an "OTHER" series — keeps the chart readable.

---

### 9. eventstats for window-relative metrics

```spl
index=wineventlog EventCode=4625
| eventstats avg(count) as avgFailures by src_ip
| where count > avgFailures * 3
```

**Sample output:** events where this minute's count is 3x the per-IP average.

**Tuning:** `eventstats` is like `stats` but doesn't collapse rows — each row keeps its original fields plus the aggregate. Useful for anomaly detection.

---

### 10. streamstats for running totals

```spl
index=auth ResultType="failure"
| sort _time
| streamstats count as running_failures by user
| where running_failures > 5
```

**Sample output:** events where the user has had > 5 prior failures in the current result set.

**Tuning:** `streamstats current=false` excludes the current row from the running calculation.

---

### 11. Top N values

```spl
index=wineventlog EventCode=4625
| top 10 src_ip
```

**Sample output:**
```
src_ip            count  percent
185.220.101.34    47     33.45
```

**Tuning:** `| rare 10 src_ip` for the opposite (least-common values). Pair with `usenull=false` to skip empties.

---

### 12. tstats from an accelerated data model

```spl
| tstats summariesonly=true count
    FROM datamodel=Authentication
    WHERE Authentication.action="failure"
    BY Authentication.src, Authentication.user
| rename Authentication.* AS *
```

**Sample output:**
```
src               user   count
185.220.101.34   admin  47
```

**Tuning:** `tstats` is 100x+ faster than raw search over data models. Always prefer it for big-data hunts.

---

### 13. Cross-source join

```spl
index=auth (EventCode=4720 OR EventCode=4732 TargetSid="S-1-5-32-544")
| transaction TargetUserName maxspan=5m
| where eventcount > 1 AND mvfind(EventCode, "4720") >= 0 AND mvfind(EventCode, "4732") >= 0
```

**Sample output:** transactions where both events appeared for the same user within 5 minutes.

**Tuning:** `transaction` is slow on large datasets — for production use a `stats values(EventCode) by user` and post-filter.

---

### 14. Use a lookup table

```spl
index=auth
| lookup geoip.csv ip OUTPUT country, city
| where country!="US"
```

**Sample output:**
```
_time         ip               country   city
...           185.220.101.34   Russia    Moscow
```

**Tuning:** the lookup file lives in `$SPLUNK_HOME/etc/apps/<app>/lookups/`. Reference by filename, no extension needed.

---

### 15. inputlookup for a CSV

```spl
| inputlookup my_iocs.csv
| where last_seen > now() - 86400*7
```

**Sample output:** rows from `my_iocs.csv` from the last 7 days.

**Tuning:** chain with `| join`: `index=dns | join hostname [|inputlookup my_iocs.csv]`.

---

### 16. Sysmon EID 1 process_creation

```spl
index=endpoint source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
    Image="*\\powershell.exe"
| table _time, host, Image, CommandLine, User
```

**Tuning:** `source="*Sysmon*"` for fuzzier matching when the exact source name varies between Sysmon versions.

---

### 17. WinEventLog:Security failures

```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
    Account_Domain!="ANONYMOUS LOGON"
| table _time, host, Account_Name, Source_Network_Address, Failure_Reason
```

**Sample output:**
```
_time                 host    Account_Name  Source_Network_Address  Failure_Reason
2026-05-23 09:11:09  DC01    admin         185.220.101.34          0xC000006A
```

**Tuning:** `Failure_Reason` is the substatus code; consult the [MS reference table](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) to decode.

---

### 18. Defender alerts

```spl
index=defender sourcetype="defender:alerts"
| where severity in ("High", "Medium")
| table _time, host, alertName, severity, mitre
```

**Sample output:**
```
_time                 host          alertName            severity  mitre
2026-05-23 09:11:09  WIN10-LAB-02  LSASS access         High      T1003.001
```

**Tuning:** Defender index naming varies by app — `defender_endpoint`, `defender_xdr`, `mde`. Adjust to your environment.

---

### 19. AWS CloudTrail authenticated calls

```spl
index=aws sourcetype=aws:cloudtrail eventSource=iam.amazonaws.com
    eventName IN (CreateUser, CreateAccessKey, AttachUserPolicy, PutUserPolicy)
| table _time, userIdentity.userName, sourceIPAddress, eventName, requestParameters.userName
```

**Sample output:**
```
_time                 userIdentity.userName  sourceIPAddress  eventName        requestParameters.userName
2026-05-23 09:11:09  ci-deployer            198.51.100.7    CreateUser        ci-helper-2
```

**Tuning:** for Org-Trail-aggregated indexes, add `recipientAccountId` to project for cross-account visibility.

---

### 20. Suricata eve.json

```spl
index=ids sourcetype=suricata
| spath
| where event_type="alert" AND alert.severity<=2
| table _time, src_ip, dest_ip, alert.signature
```

**Tuning:** `eve.json` is line-delimited JSON — Splunk's JSON parser handles it; just confirm `KV_MODE=json` in props.conf.

---

## Detection

### 21. Failed-login burst from one IP

```spl
index=auth EventCode=4625 earliest=-1h@h
| stats count as failures, dc(Account_Name) as users by Source_Network_Address
| where failures > 10 AND users > 5
| sort - failures
```

**Sample output:**
```
Source_Network_Address  failures  users
185.220.101.34          47        12
```

**Tuning:** the dual threshold filters out user-typo cases (1 user, many retries). `dc()` is more expensive than `count()` — use `tstats` if running often.

---

### 22. LSASS access via Sysmon EID 10

```spl
index=endpoint sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
    TargetImage="*\\lsass.exe"
    (GrantedAccess="0x1410" OR GrantedAccess="0x1010" OR GrantedAccess="0x1438")
    SourceImage!="*\\MsMpEng.exe"
    SourceImage!="*\\MsSense.exe"
    SourceImage!="*\\WmiPrvSE.exe"
| table _time, host, SourceImage, GrantedAccess
```

**Sample output:**
```
_time                host          SourceImage                              GrantedAccess
2026-05-23 09:11:09 WIN10-LAB-02  C:\Users\public\downloads\update.exe    0x1410
```

**Tuning:** keep the benign-callers list in a lookup CSV (`benign_lsass_callers.csv`) for easier maintenance.

---

### 23. PowerShell -EncodedCommand and decoded preview

```spl
index=endpoint EventCode IN (1,4688)
    (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| regex CommandLine="(?i)\s-(?:enc|encodedcommand|e|ec)\s+[A-Za-z0-9+/=]{16,}"
| rex field=CommandLine "(?i)-(?:enc|encodedcommand|e|ec)\s+(?<b64>[A-Za-z0-9+/=]+)"
| eval decoded=base64decode(b64)
| eval decoded_preview=substr(decoded, 1, 200)
| table _time, host, User, decoded_preview
```

**Sample output:**
```
_time                host          User              decoded_preview
2026-05-23 09:11:09 WIN10-LAB-02  CORP\jdoe        $s=New-Object Net.WebClient;$s.DownloadString(...
```

**Tuning:** requires a base64 decoder macro. If yours returns UTF-8 instead of UTF-16, strip null bytes from `decoded` with `replace(decoded, "\0", "")`.

---

### 24. New local admin (4720+4732 transaction)

```spl
index=wineventlog sourcetype="WinEventLog:Security" (EventCode=4720 OR (EventCode=4732 Target_Sid="S-1-5-32-544"))
| transaction host Target_Account_Name maxspan=5m mvlist=true
| where mvcount(EventCode)=2
| table _time, host, Target_Account_Name, EventCode
```

**Sample output:**
```
_time                host           Target_Account_Name  EventCode
2026-05-23 09:11:09 FILESERVER-04  aetest_4823          [4720, 4732]
```

**Tuning:** `transaction` is slow over big datasets. For production use the stats-based approach in #13.

---

### 25. Lateral SMB by user + host

```spl
index=wineventlog EventCode=4624 Logon_Type=3 earliest=-24h@h
| stats dc(host) as host_count, values(host) as hosts by Account_Name
| where host_count > 10
| sort - host_count
```

**Sample output:**
```
Account_Name  host_count  hosts
admin         23          ["fileserver01","fileserver02","web01",...]
```

**Tuning:** allowlist your IT admin accounts via inputlookup join.

---

### 26. Off-hours admin sign-ins

```spl
index=wineventlog EventCode=4624 Logon_Type IN (2,10) earliest=-1d@d
| eval hour=tonumber(strftime(_time,"%H"))
| where hour < 7 OR hour > 19
| search Account_Name IN (`admin_users()`)
| table _time, host, Account_Name, Source_Network_Address
```

**Sample output:**
```
_time                host    Account_Name   Source_Network_Address
2026-05-23 03:11:09 DC01    CORP\admin     10.0.4.27
```

**Tuning:** `admin_users()` is a macro returning a `|inputlookup admin_users.csv`. Far easier to maintain than hardcoded lists.

---

### 27. WMI persistence triplet

```spl
index=endpoint sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational"
    (EventCode=19 OR EventCode=20 OR EventCode=21)
| stats values(EventCode) as eids, values(_time) as times by host, User
| eval has_all = if(mvfind(eids,"19")>=0 AND mvfind(eids,"20")>=0 AND mvfind(eids,"21")>=0, "yes","no")
| where has_all="yes"
```

**Sample output:**
```
host          User              eids          times
WIN10-LAB-02  CORP\jdoe         [19,20,21]    [...]
```

**Tuning:** add `| where (mvindex(times,-1) - mvindex(times,0)) < 300` to require all three within 5 minutes.

---

### 28. Mailbox forwarding rule

```spl
index=o365 Operation IN (New-InboxRule, Set-InboxRule)
| spath input=Parameters
| eval forwardTo=coalesce('ForwardingSmtpAddress', 'ForwardTo', 'RedirectTo')
| where isnotnull(forwardTo) AND match(forwardTo, "@(?!yourdomain\.com|onmicrosoft\.com)")
| table _time, UserId, ClientIP, forwardTo
```

**Sample output:**
```
_time                UserId             ClientIP        forwardTo
2026-05-23 11:09:42 cfo@corp.com       185.220.101.34  hr-archive@protonmail.com
```

**Tuning:** add a search clause against finance/legal mailbox UserIds for higher severity targeting.

---

### 29. Rare process executions

```spl
index=endpoint EventCode=1 earliest=-30d@d
| stats dc(host) as host_count, latest(_time) as latest by Image
| where host_count = 1 AND latest > now() - 86400
```

**Sample output:**
```
Image                                       host_count  latest
C:\Users\public\downloads\update.exe        1           2026-05-23 09:11:09
```

**Tuning:** require `host_count=1` over a long window (30d) to define "rare," then time-filter to recent runs only.

---

### 30. DGA via subdomain shape

```spl
index=dns
| eval label=mvindex(split(query,"."),0)
| eval label_len=len(label)
| eval entropy=`shannon_entropy(label)`
| where label_len > 12 AND entropy > 3.7
| stats count, dc(label) as labels by src_ip, base_dom
| where labels > 25
```

**Tuning:** `shannon_entropy` isn't built into SPL. Use a Splunk app (DGA detection) or compute it in a Python custom command and bring into your search via `| script`.

---

### 31. Impossible-travel via iplocation

```spl
index=auth ResultType=success earliest=-1d@d
| iplocation src_ip
| sort 0 Account_Name, _time
| streamstats current=false last(Country) as prevCountry, last(_time) as prevTime by Account_Name
| where Country!=prevCountry AND tonumber(_time-prevTime)/3600 < 24
| table _time, Account_Name, prevCountry, Country, src_ip
```

**Sample output:**
```
_time                Account_Name   prevCountry  Country  src_ip
2026-05-23 09:11:09 jdoe@corp.com  US           Russia   185.220.101.34
```

**Tuning:** Splunk's `iplocation` uses MaxMind GeoLite2 — accurate enough for country-level. For finer-grained add `Region`, `City`, and `lat`/`lon` then compute distance via custom command.

---

### 32. Webshell content patterns

```spl
index=files path="/var/www/*"
| where match(content, "(?i)(eval|assert|system|exec|passthru|shell_exec)\s*\(")
| table _time, host, path
```

**Sample output:**
```
_time                host       path
2026-05-23 09:11:09 web01      /var/www/html/uploads/help.php
```

**Tuning:** require multiple indicators in one file (`match(content, "eval") AND match(content, "base64_decode")`) — single matches alone are too noisy.

---

### 33. Sudo NOPASSWD usage

```spl
index=os sourcetype=linux_secure (sudo OR sudo:) "NOPASSWD"
| table _time, host, user, message
```

**Sample output:**
```
_time                host    user   message
2026-05-23 09:11:09 web01   jdoe   COMMAND=/usr/bin/cat /etc/shadow ; PWD=/tmp ; USER=root ; COMMAND was ALLOWED via NOPASSWD
```

**Tuning:** legitimate sudoers entries are file-defined. Audit NOPASSWD additions to `/etc/sudoers*` via file integrity monitoring.

---

### 34. Suspicious cron file creation

```spl
index=os (sourcetype=linux_audit OR sourcetype=osquery_results)
    (path="/etc/cron.d/*" OR path="/etc/crontab" OR path="/var/spool/cron/*")
    action IN (created, updated)
| table _time, host, path, content
```

**Sample output:**
```
_time                host    path                            content
2026-05-23 09:11:09 web01   /etc/cron.d/adversary-emu-test  * * * * * root /bin/date >> /tmp/aemu_marker
```

**Tuning:** osquery's `file_events` table is the cleanest source here. If you don't have osquery, use auditd watches.

---

### 35. Outbound to new external IPs

```spl
index=netflow direction=outbound earliest=-1d@d
| eval external = if(cidrmatch("10.0.0.0/8", dest_ip) OR cidrmatch("192.168.0.0/16", dest_ip) OR cidrmatch("172.16.0.0/12", dest_ip), "no", "yes")
| where external="yes"
| stats earliest(_time) as first_seen, count by src, dest_ip
| join dest_ip [search index=netflow earliest=-30d@d direction=outbound | stats values(_time) by dest_ip]
| eval is_new = if(first_seen > relative_time(now(), "-1d@d"), "yes", "no")
| where is_new="yes"
| table src, dest_ip, count, first_seen
```

**Tuning:** maintain a "known-external" set as an inputlookup for performance.

---

## Automation

### 36. Save as alert (basic)

Run a search, click **Save As → Alert**. Settings I usually use:

- Trigger: Number of results > 0
- Trigger when: Per-result (for individual alerts) or Once (for digests)
- Cron Schedule: `*/15 * * * *`
- Throttle: 1 hour per `host,Image`

**Tuning:** for high-frequency alerts, throttle aggressively or you'll get paged 50x per hour.

---

### 37. Notable event in Enterprise Security

In ES, save as a **Correlation Search** with a notable-event adaptive response. The notable becomes a row in the Incident Review dashboard.

Key fields to set:
- `source`, `severity`, `urgency`
- `risk_object_type`, `risk_object`
- `threat_object_type`, `threat_object`

```spl
... your search ...
| eval risk_object_type="user", risk_object=user
| eval threat_object_type="ip", threat_object=src_ip
```

**Tuning:** the risk/threat objects feed Risk-Based Alerting (RBA) — they're the linkage between rules and entities.

---

### 38. Adaptive Response to Slack

Configure a Slack webhook in **Apps → Slack Notification Alert → Configure**, then save your search as alert with action `Send to Slack`.

Or use the alert action JSON directly:

```spl
... your search ...
| sendalert slack_webhook param.channel="#soc" param.message="Alert: $result.host$"
```

**Tuning:** include result fields via `$result.field_name$` interpolation.

---

### 39. Trigger via Splunk REST API

Start a search from outside Splunk:

```bash
curl -k -u admin:pass -X POST "https://splunk:8089/services/search/jobs" \
     -d 'search=search index=wineventlog EventCode=4625 earliest=-1h@h | stats count by src_ip' \
     -d 'output_mode=json' \
     -d 'exec_mode=blocking'
```

Then:

```bash
curl -k -u admin:pass "https://splunk:8089/services/search/jobs/<sid>/results?output_mode=json"
```

**Tuning:** for long-running searches use `exec_mode=normal` and poll the job status via `/services/search/jobs/<sid>`.

---

### 40. HEC programmatic ingestion

```bash
curl -k "$SPLUNK_HEC_URL/services/collector/event" \
     -H "Authorization: Splunk $TOKEN" \
     -d '{"event":{"rule_id":"R1","host":"lab"},"sourcetype":"py_detector"}'
```

**Tuning:** for batched ingest concatenate with newlines: `event1\nevent2\n...`. HEC's max payload is 1 MB per request.

---

### 41. inputlookup as persistence cache

Use a CSV lookup to dedupe alerts across runs:

```spl
... your search ...
| join id [|inputlookup seen_alerts.csv | fields id]
| where NOT match(id, ".*")    # invert match for NOT-seen
| outputlookup append=true seen_alerts.csv
```

**Tuning:** be careful with append+inputlookup race conditions in concurrent searches. For high-volume, use a KV Store collection instead.

---

### 42. Macro definition

In `macros.conf`:

```ini
[admin_users]
definition = (Account_Name="admin" OR Account_Name IN (`load_admin_csv`))

[load_admin_csv()]
definition = [| inputlookup admin_users.csv | fields user | rename user as Account_Name]
```

Call from any search:

```spl
index=auth `admin_users` Logon_Type IN (2,10)
```

**Tuning:** macros with `()` are parameterized — like functions. Without `()` they're text substitution.

---

### 43. Saved report scheduling

Saved searches can be scheduled with cron and have their results emailed:

```ini
[saved_searches.conf]
[Daily auth failures]
search = index=wineventlog EventCode=4625 | stats count by src_ip
cron_schedule = 0 8 * * *
action.email = 1
action.email.to = soc@yourdomain.com
action.email.format = html
```

**Tuning:** use `action.email.inline = 1` to embed results in the email body rather than as attachment.

---

### 44. Tags + eventtypes for normalization

Define an eventtype for "any failed login" across sources:

```ini
[eventtypes.conf]
[failed_auth]
search = (EventCode=4625) OR (sourcetype=linux_secure "Failed password") OR (sourcetype=cisco:ios "%SEC_LOGIN-4-LOGIN_FAILED")
```

Tag it:

```ini
[tags.conf]
[eventtype=failed_auth]
authentication = enabled
failure = enabled
```

Search across all sources:

```spl
tag=authentication tag=failure
```

**Tuning:** CIM-aligning your eventtypes makes data models work — and tstats over data models is dramatically faster.

---

### 45. Drilldown configuration in dashboard

In Simple XML:

```xml
<chart>
    <search>
        <query>index=wineventlog EventCode=4625 | timechart count</query>
    </search>
    <drilldown>
        <link target="_blank">
            search?q=index=wineventlog EventCode=4625 _time>=$row._time$
        </link>
    </drilldown>
</chart>
```

**Tuning:** for clean drilldowns, use the modern Dashboard Studio (JSON-based) — easier to compose conditional drilldowns.

---

### 46. Summary indexing for performance

Schedule a daily aggregate into a summary index:

```spl
index=wineventlog EventCode=4625 earliest=-1d@d latest=-0d@d
| stats count by src_ip
| collect index=summary_failed_logins sourcetype=summary_4625
```

Then search the summary directly:

```spl
index=summary_failed_logins sourcetype=summary_4625
| stats sum(count) as total by src_ip
```

**Tuning:** combine with `tstats` over a data model for the absolute fastest hunts. Summary indexing pays back ~5-10x on repeated queries.

---

### 47. Risk-Based Alerting (RBA) framework

In ES, every notable contributes to a per-entity risk score via a Risk Modifier:

```spl
... your search ...
| eval risk_score=20, risk_object_type="user", risk_object=user
| eval threat_object_type="ip", threat_object=src_ip
| `risk_modifier`
```

The `risk_modifier` macro stores the contribution. A separate aggregation correlation search adds up risk per user over 24h and creates a notable when the total exceeds a threshold.

**Tuning:** RBA dramatically reduces alert fatigue — a single low-fidelity rule contributes to risk; an actual incident only fires when many low-fidelity rules add up.

---

### 48. Geomap visualization

```spl
index=auth ResultType=failure
| iplocation src_ip
| where isnotnull(lat) AND isnotnull(lon)
| stats count by lat, lon, City, Country
| geom geo_countries featureIdField=Country
```

**Sample output:** a map with bubble markers sized by count.

**Tuning:** for country-level, `geom geo_countries`; for city-level, use a per-coord points layer in Dashboard Studio.

---

### 49. Adaptive thresholds via stats anomaly

```spl
index=wineventlog EventCode=4625 earliest=-30d@d
| timechart span=1h count
| eventstats avg(count) as avg, stdev(count) as stdev
| where count > avg + (3 * stdev)
```

**Sample output:** hours where the failure count is > 3 standard deviations above the 30-day average.

**Tuning:** Splunk also has the `anomalydetection` command for richer ML-based anomaly detection (`| anomalydetection method=zscore`).

---

### 50. Compose alert + enrichment one-liner

```spl
index=wineventlog EventCode=4625 earliest=-1h@h
| stats count as failures, dc(Account_Name) as users, values(Account_Name) as sample_users by Source_Network_Address
| where failures > 10 AND users > 5
| iplocation Source_Network_Address
| lookup threat_intel_ips ip as Source_Network_Address OUTPUT badness, source as ti_source
| eval risk_score=failures + (users * 5) + coalesce(badness, 0)
| sort - risk_score
| table Source_Network_Address, Country, City, ti_source, failures, users, sample_users, risk_score
```

**Sample output:**
```
Source_Network_Address  Country  City     ti_source  failures  users  sample_users        risk_score
185.220.101.34          Russia   Moscow   firehol    47        12     ["admin","root"...] 157
```

**Tuning:** this is the typical shape of a production ES correlation search — threshold + filter + GeoIP + TI lookup + risk computation, all in one pipeline.

---

## License

MIT. See [LICENSE](LICENSE).
