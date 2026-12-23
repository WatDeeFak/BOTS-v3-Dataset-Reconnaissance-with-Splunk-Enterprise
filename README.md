# BOTS v3 Dataset Reconnaissance with Splunk Enterprise

**A Hands-on SIEM Data Discovery and Telemetry Assessment Lab**

![Project](https://img.shields.io/badge/Project-Hands--on%20SIEM-1f6feb) ![Platform](https://img.shields.io/badge/Platform-Splunk%20Enterprise-65a30d) ![Dataset](https://img.shields.io/badge/Dataset-BOTS%20v3-7c3aed) ![Activities](https://img.shields.io/badge/Activities-6-0a7ea4) ![Difficulty](https://img.shields.io/badge/Difficulty-Introductory%20to%20Intermediate-f59e0b)

> A six-activity reconnaissance of the BOTS v3 security dataset: event volume, sourcetypes, hosts, sources, time distribution, field structure, and selected data-quality characteristics.

---

## Project Overview

Before threat hunting or investigating alerts, a SOC analyst needs to understand the telemetry available in the SIEM. This project uses **Splunk Enterprise** and the **Boss of the SOC (BOTS) v3** dataset to practice that first step: dataset reconnaissance.

The investigation is organized into six activities. It starts with a high-level inventory and gradually moves toward raw-event inspection and field-quality assessment across AWS CloudTrail, Windows Security, DNS, and Linux Security logs.

**Project objective:** build an evidence-backed baseline of what the dataset contains, how its events are organized, which fields are available, and which limitations should be considered before subsequent investigations.

### Investigation roadmap

![BOTS v3 investigation roadmap](evidence/00-investigation-roadmap.png)

### Skills practiced

- Splunk Search Processing Language (SPL)
- Dataset reconnaissance and telemetry inventory
- `stats`, `eventstats`, `timechart`, `fieldsummary`, `eval`, `case`, `rex`, and `strftime`
- Host, source, and sourcetype analysis
- Raw-event and extracted-field validation
- Windows Security Event ID familiarization
- DNS, AWS CloudTrail, and Linux security-log interpretation
- Field coverage, missing-field, and metadata consistency assessment
- Evidence-based technical documentation

## Lab Environment

| Component | Details |
|---|---|
| SIEM | Splunk Enterprise |
| Dataset | BOTS v3 |
| Index | `botsv3` |
| Search language | SPL |
| Time scope | `earliest=0` / All Time in the recorded searches |
| Investigation type | Dataset reconnaissance; no attack or compromise is claimed |

## Table of Contents

1. [Activity 1 — Dataset Overview](#activity-1--dataset-overview)
2. [Activity 2 — Sourcetype Identification](#activity-2--sourcetype-identification)
3. [Activity 3 — Host Identification](#activity-3--host-identification)
4. [Activity 4 — Source Identification](#activity-4--source-identification)
5. [Activity 5 — Timeline Analysis](#activity-5--timeline-analysis)
6. [Activity 6 — Field and Data Structure Analysis](#activity-6--field-and-data-structure-analysis)
7. [Overall Findings and Limitations](#overall-findings-and-limitations)
8. [Repository Structure](#repository-structure)

---

# Activity 1 — Dataset Overview

### Objective

Establish the initial dataset baseline: total events, unique hosts, unique sources, unique sourcetypes, and the earliest and latest event timestamps.

### SPL query

```spl
index=botsv3 earliest=0
| stats count as total_events
    dc(host) as unique_hosts
    dc(source) as unique_sources
    dc(sourcetype) as unique_sourcetypes
    min(_time) as first_event
    max(_time) as last_event
| convert ctime(first_event) ctime(last_event)
```

### Observed result

The initial overview search returned:

| Metric | Observed value |
|---|---:|
| Total events | 1,944,092 |
| Unique hosts | 30 |
| Unique sources | 1,003 |
| Unique sourcetypes | 107 |

The first and last timestamps were later examined in Activity 5. A separate set of later searches returned a different event total; that discrepancy is documented in [Overall Findings and Limitations](#overall-findings-and-limitations).

### What I learned

- `count` measures events in the search result; `dc(field)` counts distinct field values.
- `host`, `source`, and `sourcetype` represent different dimensions of an event and should not be treated as interchangeable.
- Establishing a baseline helps identify scope differences when later searches return different totals.

### Evidence

![Initial dataset overview showing events, hosts, sources, and sourcetypes](evidence/01-dataset-overview.png)

---

# Activity 2 — Sourcetype Identification

### Objective

Identify the event types available in the dataset and determine which sourcetypes contribute the largest event volumes.

### SPL — full sourcetype inventory

```spl
index=botsv3 earliest=0
| stats count as event_count by sourcetype
| sort - event_count
```

### SPL — top 15 sourcetypes

```spl
index=botsv3 earliest=0
| stats count as event_count by sourcetype
| sort - event_count
| head 15
```

### Observed result

The exported inventory contains **107 sourcetypes**. The leading entries are:

| Rank | Sourcetype | Events |
|---:|---|---:|
| 1 | `syslog` | 283,976 |
| 2 | `stream:ip` | 227,872 |
| 3 | `osquery:results` | 219,997 |
| 4 | `stream:dns` | 218,456 |
| 5 | `stream:udp` | 157,960 |
| 6 | `winhostmon` | 129,679 |
| 7 | `aws:cloudwatchlogs` | 115,145 |
| 8 | `aws:cloudwatchlogs:vpcflow` | 97,448 |
| 9 | `stream:tcp` | 84,031 |
| 10 | `osquery:info` | 83,961 |
| 11 | `cisco:asa` | 80,192 |
| 12 | `wineventlog:security` | 46,469 |
| 13 | `stream:mysql` | 42,541 |
| 14 | `aws:rds:audit` | 35,192 |
| 15 | `stream:http` | 24,191 |

### What I learned

- A sourcetype classifies the type or format of incoming event data.
- The same sourcetype can be associated with multiple sources, and a source can be associated with more than one sourcetype.
- Ranking sourcetypes by event count helps identify the telemetry categories that dominate the dataset.

### Evidence

![Splunk sourcetype inventory showing the first page of results](evidence/02-sourcetype-inventory.png)

![Top 15 sourcetypes visualized as a horizontal bar chart](evidence/02-sourcetype-top15-chart.png)

---

# Activity 3 — Host Identification

### Objective

Identify the systems represented in the dataset, compare event volumes by host, and inspect the sourcetypes associated with each host.

### SPL — host inventory

```spl
index=botsv3 earliest=0
| stats count as event_count
    dc(sourcetype) as sourcetype_count
    values(sourcetype) as sourcetypes
    by host
| sort - event_count
```

### Observed result from exported host inventory

The exported host inventory contains **30 hosts**. The five highest-volume hosts in that CSV are:

| Host | Events | Sourcetypes |
|---|---:|---:|
| `hoth` | 382,718 | 40 |
| `serverless` | 247,791 | 5 |
| `gacrux.i-0920036c8ca91e501` | 175,345 | 34 |
| `mars.i-08e52f8b5a034012d` | 158,512 | 32 |
| `bstoll-l` | 101,918 | 21 |

### What I learned

- The `host` field identifies the system associated with an event in Splunk metadata.
- `dc(sourcetype)` measures the number of distinct sourcetypes associated with a host.
- `values(sourcetype)` helps review which telemetry types are associated with each host.
- Event totals must be compared using the same search scope and export. The host-inventory screenshot and CSV export do not reconcile with every later overall-count search; this is retained as an unresolved scope/count discrepancy rather than hidden.

### Evidence

![Host inventory search with host counts and dataset reconciliation columns](evidence/03-host-inventory-query.png)

Supporting export: [`data/host-inventory.csv`](data/host-inventory.csv).

---

# Activity 4 — Source Identification

### Objective

Identify the recorded data sources, measure their event volumes, and understand the relationship between `source` and `sourcetype`.

### SPL — source inventory

```spl
index=botsv3 earliest=0
| stats count as event_count
    dc(sourcetype) as sourcetype_count
    values(sourcetype) as sourcetypes
    by source
| sort - event_count
```

### SPL — source and sourcetype mapping

```spl
index=botsv3 earliest=0
| stats count as event_count
    dc(host) as host_count
    by source sourcetype
| sort - event_count
```

### SPL — identify sources mapped to multiple sourcetypes

```spl
index=botsv3 earliest=0
| stats count as event_count
    dc(sourcetype) as sourcetype_count
    values(sourcetype) as sourcetypes
    by source
| where sourcetype_count > 1
| sort - sourcetype_count - event_count
```

### Observed result

- **1,003 unique sources** in the exported source/sourcetype mapping.
- **1,100 source/sourcetype combinations** in the mapping export.
- **94 sources** were associated with more than one sourcetype.
- The mapping CSV event-count sum is **1,944,092**.

Examples of high-volume sources:

| Source | Events |
|---|---:|
| `/var/log/osquery/osqueryd.results.log` | 219,356 |
| `/var/log/syslog` | 203,740 |
| `stream:ip` | 185,548 |
| `stream:dns` | 175,094 |
| `stream:udp` | 151,498 |
| `PerfmonMk:Process` | 139,828 |
| `lambda:DNS` | 115,145 |
| `lambda:vpcflowlogs:us-west-1` | 97,448 |
| `udp:514` | 80,192 |
| `cisconvmflowdata` | 78,459 |

One multi-sourcetype example was `code42://frothly_code42_input`, which was associated with five Code42 sourcetypes: `code42:api`, `code42:computer`, `code42:org`, `code42:security`, and `code42:user`.

### What I learned

- A source describes the recorded origin or input identifier of an event. It may be a file path, network input name, URL-like value, or another input identifier.
- A source-to-sourcetype relationship is not necessarily one-to-one.
- Grouping by both fields creates a more precise mapping than reviewing either field in isolation.

### Evidence

![Top sources by event volume](evidence/04-source-top15.png)

![Source-to-sourcetype mapping result](evidence/04-source-sourcetype-pairs.png)

![Examples of sources associated with multiple sourcetypes](evidence/04-multi-sourcetype-source-examples.png)

Supporting exports: [`data/source-top15.csv`](data/source-top15.csv) and [`data/source-sourcetype-mapping.csv`](data/source-sourcetype-mapping.csv).

---

# Activity 5 — Timeline Analysis

### Objective

Determine the earliest and latest event timestamps, calculate the elapsed time between them, and inspect actual daily event distribution.

### SPL — dataset time coverage

```spl
index=botsv3 earliest=0
| stats count as total_events
    min(_time) as first_event
    max(_time) as last_event
| eval duration_seconds=last_event-first_event
| eval duration_days=round(duration_seconds/86400,2)
| convert ctime(first_event) ctime(last_event)
```

### SPL — daily event distribution

```spl
index=botsv3 earliest=0
| eval event_date=strftime(_time,"%Y-%m-%d")
| stats count as daily_events
    min(_time) as first_event
    max(_time) as last_event
    by event_date
| convert ctime(first_event) ctime(last_event)
| sort event_date
```

### Observed result from timeline searches

| Metric | Result |
|---|---|
| Search event total | 2,083,056 |
| Earliest event | 2018-08-20 04:00:03 |
| Latest event | 2019-09-19 18:10:50 |
| Elapsed duration | 395.59 days |
| Events on 2018-08-20 | 2,083,055 |
| Events on 2019-09-19 | 1 |

The daily `stats` validation returned two dates with events. The intervening dates did not appear in that grouped output because they had no events under `_time`. The `timechart` view displayed zero-valued daily buckets between the active dates.

### What I learned

- `min(_time)` and `max(_time)` identify the temporal boundaries of the result set.
- `timechart span=1d` creates daily buckets and can display zero-event intervals.
- `strftime()` with `stats ... by event_date` returns only calendar dates that actually contain events.
- A long time range does not prove continuous telemetry coverage. The observed distribution was highly concentrated on one date, with one event on the final date.

### Evidence

![Earliest and latest timestamps and elapsed dataset duration](evidence/05-time-coverage.png)

![Daily timechart showing the event concentration and zero-event dates](evidence/05-timechart-daily-distribution.png)

![Daily stats validation showing only two dates with events](evidence/05-two-active-dates.png)

---

# Activity 6 — Field and Data Structure Analysis

### Objective

Understand the fields available in the dataset, inspect representative raw events, validate extracted fields, and assess selected data-quality characteristics.

## Task 6.1 — Global Field Inventory

### SPL

```spl
index=botsv3 earliest=0
| fieldsummary
| sort - count
```

### Observed result

The global `fieldsummary` search displayed **2,048 field rows**. The output included:

| Column | Meaning |
|---|---|
| `field` | Field name |
| `count` | Number of events with a value for the field |
| `distinct_count` | Number of distinct values reported |
| `is_exact` | Whether the distinct-count result is exact |
| `max`, `min`, `mean`, `stdev` | Numeric summary statistics where applicable |
| `numeric_count` | Number of numeric values |
| `values` | Example/distinct values and their frequencies, subject to limits |

**Important:** `is_exact=0` means the distinct count should not be treated as exact. For example, the global field summary showed `source` with a `distinct_count` of 500 and `is_exact=0`, while the earlier `dc(source)` overview reported 1,003 unique sources. The field-summary value cap must be considered when interpreting `distinct_count` and `values`.

### Evidence

![Global fieldsummary output showing 2,048 field rows and field statistics](evidence/06-global-field-inventory.png)

## Task 6.2 — Raw Event and Field Validation

Four telemetry categories were inspected. The purpose was to compare the original event content with the fields Splunk extracted, not to claim that every event has every possible field.

### AWS CloudTrail

Observed sourcetype: `aws:cloudtrail` — **6,571 events**.

Fields inspected included `eventName`, `eventSource`, `eventTime`, `awsRegion`, `sourceIPAddress`, `userAgent`, `userIdentity.type`, `userIdentity.arn`, `requestParameters`, `responseElements`, and `requestID`.

The sampled events included EC2 and KMS API activity and both `IAMUser` and `AssumedRole` identity types. A sampled `RevokeSecurityGroupIngress` event contained request parameters referencing UDP port 11211 and broad IPv4/IPv6 CIDR ranges. This was retained as an observation for possible later review, not classified as a confirmed security finding.

![AWS CloudTrail raw event inspection](evidence/06-aws-cloudtrail-raw-event.png)

![AWS CloudTrail extracted fields in Splunk](evidence/06-aws-cloudtrail-extracted-fields.png)

Supporting sample: [`data/aws-cloudtrail-sample-events.csv`](data/aws-cloudtrail-sample-events.csv).

### Windows Security

Observed sourcetype: `WinEventLog:Security` — **46,469 events**, **61 Event IDs**, and **9 hosts** in the exported inventory.

The highest-volume Event IDs were:

| Event ID | Task category in export | Events | Hosts |
|---:|---|---:|---:|
| 5156 | Filtering Platform Connection | 11,501 | 1 |
| 4689 | Process Termination | 7,446 | 8 |
| 4688 | Process Creation | 7,427 | 8 |
| 4673 | Sensitive Privilege Use | 4,122 | 8 |
| 5157 | Filtering Platform Connection | 4,109 | 1 |
| 4670 | Authorization Policy Change | 3,618 | 8 |
| 4957 | MPSSVC Rule-Level Policy Change | 1,811 | 6 |
| 4985 | File System | 1,382 | 4 |
| 4663 | Kernel Object Registry Removable Storage | 1,239 | 7 |
| 4659 | File System | 865 | 3 |

Additional Event IDs observed in the export include 4624 (successful logon), 4625 (failed logon), 4648 (explicit credentials), 4672 (special privileges assigned to a logon), and 4776 (credential validation). Event ID and task-category labels should be used with the event message and context; a category alone does not establish malicious activity.

The sample inspection included Event ID 4688 (process creation) and Event ID 4689 (process termination). The uploaded sample-event CSV contains a matching 4688/4689 `findstr.exe` process pair with PID `0x185c`; a separate 4689 sample shows `NETSTAT.EXE` with PID `0x2c4`.

![Windows Security Event ID 4688 process-creation event](evidence/06-windows-security-event-4688.png)

![Windows Security Event ID 4689 process-termination event](evidence/06-windows-security-event-4689.png)

![Windows Security Event ID inventory](evidence/06-windows-eventid-inventory.png)

Supporting exports: [`data/windows-security-eventid-inventory.csv`](data/windows-security-eventid-inventory.csv) and [`data/windows-security-sample-events.csv`](data/windows-security-sample-events.csv).

### DNS telemetry

Observed sourcetype: `stream:dns` — **218,456 events**.

Fields inspected included `src_ip`, `src_port`, `dest_ip`, `dest_port`, `query`, `query_type`, `reply_code`, `reply_code_id`, `message_type`, `transport`, `protocol_stack`, `response_time`, `bytes`, and `ttl`.

A sampled event showed a query for `splunk.froth.ly`, query type `A`, destination port `53`, UDP transport, and response code `NoError`. `A` requests an IPv4 address; `AAAA` requests an IPv6 address. The DNS record `ttl` is expressed in seconds and is distinct from the IP packet TTL.

![DNS raw event and expanded parsed fields](evidence/06-dns-raw-event-and-parsed-fields.png)

![DNS extracted-field table](evidence/06-dns-extracted-field-table.png)

### Linux Security

Observed sourcetype: `linux_secure` — **350 events**, **5 hosts**, and **5 process values** in the exported field summary. The source was `/var/log/secure`.

| Process | Events |
|---|---:|
| `sshd` | 295 |
| `useradd` | 24 |
| `groupadd` | 18 |
| `sudo` | 7 |
| `runuser` | 6 |

The SSH samples included pre-authentication disconnects and an invalid-user message. The `[preauth]` marker indicates activity before authentication completed; it does not by itself prove a failed-password event or successful login.

The PID check returned 337 events with a PID and 13 without one. The 13 no-PID events were seven `sudo` and six `runuser` messages. In the inspected raw messages, those formats did not include a PID, so their absence was not treated as confirmed parsing failure.

A separate hostname comparison extracted the hostname from each raw syslog header and compared it with Splunk's `host` metadata. All 350 events had a parsed raw hostname, and all five mappings differed literally from the Splunk host value. This is a hostname naming discrepancy; it does not independently prove incorrect host attribution.

![Linux Security SSH raw event and parsed metadata](evidence/06-linux-ssh-raw-event.png)

![Linux Security field inventory](evidence/06-linux-field-inventory.png)

![Linux Security PID coverage: 337 events with PID and 13 without](evidence/06-linux-pid-coverage.png)

![The 13 Linux Security events without an extracted PID](evidence/06-linux-events-without-pid.png)

## Task 6.3 — Field Coverage and Data Quality Assessment

The final task used three SPL searches to evaluate selected field coverage, missing core-field candidates, and Linux hostname consistency.

### SPL 1 — Selected field coverage

```spl
index=botsv3 earliest=0
(sourcetype="aws:cloudtrail"
 OR sourcetype="WinEventLog:Security"
 OR sourcetype="stream:dns"
 OR sourcetype="linux_secure")
| stats count as total_events
    count(eventName) as aws_eventName
    count(eventSource) as aws_eventSource
    count(sourceIPAddress) as aws_sourceIPAddress
    count(awsRegion) as aws_awsRegion
    count(EventCode) as win_EventCode
    count(ComputerName) as win_ComputerName
    count(TaskCategory) as win_TaskCategory
    count(src_ip) as dns_src_ip
    count(dest_ip) as dns_dest_ip
    count(query) as dns_query
    count(query_type) as dns_query_type
    count(reply_code) as dns_reply_code
    count(transport) as dns_transport
    count(process) as linux_process
    count(pid) as linux_pid
    by sourcetype
| sort sourcetype
```

### Selected field coverage results

| Sourcetype | Field | Present events | Total events | Coverage |
|---|---|---:|---:|---:|
| `WinEventLog:Security` | `EventCode` | 46,469 | 46,469 | 100.00% |
| `WinEventLog:Security` | `ComputerName` | 46,469 | 46,469 | 100.00% |
| `WinEventLog:Security` | `TaskCategory` | 46,469 | 46,469 | 100.00% |
| `aws:cloudtrail` | `eventName` | 6,558 | 6,571 | 99.80% |
| `aws:cloudtrail` | `eventSource` | 6,546 | 6,571 | 99.62% |
| `aws:cloudtrail` | `sourceIPAddress` | 6,564 | 6,571 | 99.89% |
| `aws:cloudtrail` | `awsRegion` | 6,539 | 6,571 | 99.51% |
| `linux_secure` | `process` | 350 | 350 | 100.00% |
| `linux_secure` | `pid` | 337 | 350 | 96.29% |
| `stream:dns` | `src_ip` | 179,844 | 218,456 | 82.33% |
| `stream:dns` | `dest_ip` | 187,167 | 218,456 | 85.68% |
| `stream:dns` | `query` | 26,539 | 218,456 | 12.15% |
| `stream:dns` | `query_type` | 3,086 | 218,456 | 1.41% |
| `stream:dns` | `reply_code` | 171,917 | 218,456 | 78.70% |
| `stream:dns` | `transport` | 175,094 | 218,456 | 80.15% |

These percentages describe the selected fields only. In particular, the low DNS `query` and `query_type` counts are not automatically evidence of a parsing problem; their availability can depend on event subtype and structure.

![Field coverage matrix for AWS, Windows, DNS, and Linux telemetry](evidence/06-field-coverage-matrix.png)

### SPL 2 — Missing selected core-field candidates

```spl
index=botsv3 earliest=0
(sourcetype="aws:cloudtrail"
 OR sourcetype="WinEventLog:Security"
 OR sourcetype="stream:dns"
 OR sourcetype="linux_secure")
| eval missing_core=case(
    sourcetype="aws:cloudtrail"
      AND (isnull(eventName) OR eventName=""
      OR isnull(eventSource) OR eventSource=""
      OR isnull(awsRegion) OR awsRegion=""),
      "Missing AWS core fields",
    sourcetype="WinEventLog:Security"
      AND (isnull(EventCode)
      OR isnull(ComputerName) OR ComputerName=""),
      "Missing Windows core fields",
    sourcetype="stream:dns"
      AND (isnull(src_ip) OR src_ip=""
      OR isnull(dest_ip) OR dest_ip=""
      OR isnull(transport) OR transport=""),
      "Missing DNS core fields",
    sourcetype="linux_secure"
      AND (isnull(process) OR process=""
      OR isnull(host) OR host=""),
      "Missing Linux core fields",
    true(),
      "Core fields present"
)
| stats count as event_count
    by sourcetype missing_core
| sort sourcetype missing_core
```

### Missing core-field classification

| Sourcetype | Classification | Events |
|---|---|---:|
| `WinEventLog:Security` | Core fields present | 46,469 |
| `aws:cloudtrail` | Core fields present | 6,515 |
| `aws:cloudtrail` | Missing AWS core fields | 56 |
| `linux_secure` | Core fields present | 350 |
| `stream:dns` | Core fields present | 175,094 |
| `stream:dns` | Missing DNS core fields | 43,362 |

`Missing core fields` means at least one selected field was null or empty. It does not mean the event itself is absent, that raw data is missing, or that parsing has failed. DNS query and query-type fields were deliberately not treated as mandatory core fields in this classification.

![Missing selected core-field assessment](evidence/06-missing-core-field-assessment.png)

### SPL 3 — Linux raw hostname and Splunk host comparison

```spl
index=botsv3 earliest=0 sourcetype=linux_secure
| rex field=_raw "^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?<raw_hostname>\S+)\s+"
| eval raw_hostname=coalesce(raw_hostname,"__NOT_PARSED__")
| eval host_alignment=case(
    raw_hostname="__NOT_PARSED__", "No raw hostname parsed",
    isnull(host) OR host="", "Splunk host missing",
    lower(raw_hostname)=lower(host), "Match",
    true(), "Raw hostname differs from Splunk host"
)
| stats count as event_count
    by host raw_hostname host_alignment
| sort - event_count
```

### Observed hostname mappings

| Splunk host | Hostname in raw log | Events |
|---|---|---:|
| `mars.i-08e52f8b5a034012d` | `ip-172-31-12-76` | 222 |
| `gacrux.i-0920036c8ca91e501` | `ip-172-16-0-178` | 67 |
| `gacrux.i-0cc93bade2b3cba63` | `ip-172-16-0-145` | 21 |
| `gacrux.i-06fea586f3d3c8ce8` | `ip-172-16-0-127` | 20 |
| `gacrux.i-09cbc261e84259b54` | `ip-172-16-0-13` | 20 |

The raw hostname was parsed for all 350 events. All five raw-hostname mappings differed literally from the corresponding Splunk `host` values. An authoritative asset inventory or input configuration would be needed to establish whether the names refer to the same assets.

![Linux raw hostname compared with Splunk host metadata](evidence/06-linux-hostname-consistency.png)

### What I learned from Activity 6

- `fieldsummary` is useful for discovering fields, but `distinct_count` must be interpreted with `is_exact` and value limits.
- Raw-event inspection is necessary to distinguish source-data absence from extraction limitations.
- Windows Event IDs describe different audit activities; Event ID alone is not proof of an incident.
- DNS telemetry contains different event structures, so some fields are conditional.
- PID availability in Linux logs depends on the original message format.
- Splunk metadata and hostnames embedded in raw logs can follow different naming conventions.
- A data-quality assessment should state what was measured, what was not measured, and what remains unverified.

---

# Overall Findings and Limitations

## Key findings

1. The exported inventories identify **107 sourcetypes**, **30 hosts**, and **1,003 sources**.
2. The source/sourcetype export contains **1,100 combinations**, with **94 sources** associated with multiple sourcetypes.
3. The timeline search returned an elapsed range of **395.59 days**, but the `stats` date check returned events on only two dates: 2018-08-20 and 2019-09-19.
4. The global field inventory contained **2,048 field rows**.
5. Windows Security inventory contained **61 Event IDs** across **9 hosts**.
6. The selected field-coverage assessment found strong coverage for the selected Windows, AWS, and Linux fields, while several DNS fields had lower availability.
7. The Linux review identified 13 events without an extracted PID and five raw-hostname/Splunk-host mappings that differed literally.

## Event-total reconciliation note

The recorded searches and exports produced two different overall event totals:

- **1,944,092** in the initial overview and in the exported host, sourcetype, and source/sourcetype inventories. The event-count sums in those three CSV exports equal 1,944,092.
- **2,083,056** in later timeline, global-field-summary, and selected host-inventory search screenshots.

The difference is **138,964 events**. The available evidence does not establish why those searches and exports produced different totals. There is also a host-level discrepancy: the exported `host-inventory.csv` reports `bstoll-l` with 101,918 events, while the separate host-grouping screenshot shows `BSTOLL-L` with 240,882 events. The host screenshot also reports a 2,083,056 grouped total. These results must not be merged as if they were a single reconciled inventory. The source top-15 export also contains an `event_share_pct` denominator of 2,083,056, while the full source/sourcetype mapping sums to 1,944,092. Therefore, the exported source percentages should not be treated as reconciled shares of the 1,944,092 inventory total.

This project preserves both reported values and labels them by the search/export where they were observed. A final canonical count would require rerunning the searches with an identical index scope, time range, search mode, and field constraints, then reconciling the grouped totals.

## Assessment boundaries

- Field coverage percentages apply only to the explicitly selected fields.
- Missing selected core fields are candidates for further inspection, not proof of parsing failure.
- Hostname differences are naming discrepancies, not proof of incorrect host attribution.
- Observed log messages and API activity are not classified as security incidents without additional context.
- The timeline range should not be interpreted as continuous telemetry coverage.

---

# Repository Structure

```text
botsv3-dataset-reconnaissance/
├── README.md
├── evidence/
│   ├── 00-investigation-roadmap.png
│   ├── 01-dataset-overview.png
│   ├── 02-sourcetype-inventory.png
│   ├── 02-sourcetype-top15-chart.png
│   ├── 03-host-inventory-query.png
│   ├── 04-source-top15.png
│   ├── 04-source-sourcetype-pairs.png
│   ├── 04-multi-sourcetype-source-examples.png
│   ├── 05-time-coverage.png
│   ├── 05-timechart-daily-distribution.png
│   ├── 05-two-active-dates.png
│   └── 06-... (field, raw-event, and data-quality evidence)
└── data/
    ├── sourcetype-full-inventory.csv
    ├── sourcetype-top15.csv
    ├── host-inventory.csv
    ├── source-top15.csv
    ├── source-sourcetype-mapping.csv
    ├── windows-security-eventid-inventory.csv
    ├── global-field-inventory.csv
    ├── field-coverage-assessment.csv
    ├── missing-field-assessment.csv
    ├── aws-cloudtrail-sample-events.csv
    └── windows-security-sample-events.csv
```

## How to use this repository

1. Read the six activities in order to follow the reconnaissance workflow.
2. Review the SPL queries and compare them with the embedded Splunk screenshots.
3. Use the CSV files in `data/` as supporting exports; check the reconciliation note before using aggregate totals.
4. Treat the evidence as an investigation record, not as proof of a confirmed attack.

## Conclusion

This hands-on project established a structured baseline of BOTS v3 using Splunk Enterprise. It covered dataset volume, sourcetypes, hosts, sources, event timestamps, raw-event structure, field extraction, and selected data-quality checks across AWS, Windows, DNS, and Linux telemetry.

The result is a reconnaissance reference for the next learning phase: **Authentication Investigation**. The inventory and field observations can guide later searches for logon activity, failed authentication, identity usage, privileged activity, and session behavior.

---

**Disclaimer:** This is an educational lab using the BOTS v3 dataset. Findings are limited to the searches, samples, screenshots, and exports documented here. An unusual value, missing field, or metadata difference is not by itself proof of malicious activity.
