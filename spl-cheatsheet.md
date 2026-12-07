# SPL Cheat Sheet

Queries written and used during the investigations in this repo, grouped by purpose. All BOTS v1 data is from 2016, so set the time range to **All time** (or add `earliest=0`).

## Orientation
```spl
| tstats count where index=botsv1 by sourcetype | sort - count
```
Table of contents of the evidence: every log type and its event count. `tstats` is fast because it reads index metadata instead of raw events.

```spl
| rest /services/data/indexes/botsv1 | table title totalEventCount currentDBSizeMB minTime maxTime
```
Troubleshooting: confirms an index exists, its size and its date range.

## Find who is talking to whom
```spl
index=botsv1 imreallynotbatman.com sourcetype=stream:http
| stats count by src_ip, dest_ip | sort - count
```
Top talkers. Outliers with huge request counts are scanners or brute force tools.

## Identify tools from the User-Agent
```spl
index=botsv1 sourcetype=stream:http src_ip=40.80.148.42
| stats count by http_user_agent | sort - count
```

## IDS alerts for a source
```spl
index=botsv1 sourcetype=suricata src_ip=40.80.148.42
| stats count by alert.signature | sort - count | head 10
```

## What software a site runs
```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70
| stats count by uri_path | sort - count | head 20
```

## Brute force detection and the winning password
```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST uri_path="/joomla/administrator/index.php" form_data=*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| stats count values(src_ip) as src_ip by password
| sort - count
```
The password used twice (by the guessing tool and then by the attacker) is the one that worked.

**Tip:** quote any value that contains special characters such as `=`:
```spl
index=botsv1 sourcetype=stream:http form_data="*passwd=batman*" | table _time src_ip http_user_agent
```

## File uploads, including fields missing from large events
```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST part_filename{}=*
| rex "\"src_ip\":\"(?<attacker_ip>[^\"]+)\""
| rex "\"uri_path\":\"(?<upload_path>[^\"]+)\""
| table _time attacker_ip upload_path part_filename{}
```
Automatic extraction gives up on very large events. `rex` against the raw event still works.

## First seen and last seen
```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 (src_ip=40.80.148.42 OR src_ip=23.22.63.114)
| stats count min(_time) as first_seen max(_time) as last_seen by src_ip
| convert ctime(first_seen) ctime(last_seen)
```

## Outbound traffic from a server
```spl
index=botsv1 sourcetype=stream:http src_ip=192.168.250.70
| stats count by dest_ip, site, uri_path | sort - count
```
Servers should mostly receive connections. Anything they start is worth a look.

## Sysmon without the add-on (raw XML with rex)
```spl
index=botsv1 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" "3791.exe"
| rex "<EventID>(?<EventID>\d+)</EventID>"
| where EventID="1"
| rex "Name=['\"]Image['\"]>(?<Image>[^<]+)<"
| rex "Name=['\"]ParentImage['\"]>(?<ParentImage>[^<]+)<"
| rex "Name=['\"]CommandLine['\"]>(?<CommandLine>[^<]+)<"
| rex "Name=['\"]Hashes['\"]>(?<Hashes>[^<]+)<"
| table _time Image ParentImage CommandLine Hashes
```
Sysmon EventIDs: **1** process created, **3** network connection, **5** process ended, **7** image (DLL) loaded, **11** file created.

```spl
index=botsv1 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" "3791.exe"
| rex "<EventID>(?<EventID>\d+)</EventID>"
| where EventID="3"
| rex "Name=['\"]Image['\"]>(?<Image>[^<]+)<"
| rex "Name=['\"]DestinationIp['\"]>(?<DestinationIp>[^<]+)<"
| rex "Name=['\"]DestinationPort['\"]>(?<DestinationPort>[^<]+)<"
| table _time Image DestinationIp DestinationPort
```

## Command reference
| Command | Use |
|---|---|
| `stats count by field` | Summarize events into a table |
| `sort - count` | Sort descending |
| `head N` | Keep the first N rows |
| `table a b c` | Show chosen fields as columns |
| `rex` | Extract a new field with a regular expression |
| `where` | Filter on a field you created |
| `values(field)` | List the distinct values in each group |
| `min(_time)` / `max(_time)` | First and last seen |
| `convert ctime()` | Make timestamps readable |
