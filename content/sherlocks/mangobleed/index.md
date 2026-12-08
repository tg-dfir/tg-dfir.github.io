---
title: "HTB Sherlock: MangoBleed"
date: 2026-12-07
draft: false
description: "Triage of a compromised secondary MongoDB server from a UAC collection: CVE-2025-14847 (MongoBleed), a flood of connections, an SSH login, and a look at the WiredTiger files an attacker would be after."
categories: ["sherlocks"]
tags: ["htb", "sherlock", "linux", "mongodb", "cve-2025-14847", "uac", "wtmp", "auth.log"]
---

```text
[sherlock]   MangoBleed
[host]       mongodbsync (secondary MongoDB server)
[artifacts]  UAC triage collection
[cve]        CVE-2025-14847 "MongoBleed"
```

## Intro

Scenario:

> You were contacted early this morning to handle a high-priority incident involving a suspected compromised server. The host, mongodbsync, is a secondary MongoDB server. According to the administrator, it's maintained once a month, and they recently became aware of a vulnerability referred to as MongoBleed. As a precaution, the administrator has provided you with root-level access to facilitate your investigation.
>
> You have already collected a triage acquisition from the server using UAC. Perform a rapid triage analysis of the collected artifacts to determine whether the system has been compromised, identify any attacker activity (initial access, persistence, privilege escalation, lateral movement, or data access/exfiltration), and summarize your findings with an initial incident assessment and recommended next steps.

It looks like a typical web server intrusion. The first question is asking what CVE was exploited, but I won't know until I find the MongoDB version. If I had to guess what user was responsible, I would guess the actual mongo user itself, because that's how these things typically go. A web server gets exploited, the attacker runs as that user in their initial access shell, then they try to escalate from there. I went ahead and guessed Task 3, the attacker IP, based on that info.

![wtmp records showing mongoadmin logging in from 65.0.76.43](wtmp-logins.png)

## The Connection Flood

Then, using that same IP, Task 4 asked what the earliest confirmed event was. I checked out the `mongod.log` file, and the first entry is at `2025-12-29T05:25:52.743+00:00` for an accepted connection. Additionally, Task 5 asks how many accepted connections there were. I think it's worded strangely, because it accepted the answer for the total number of connections accepted and ended, which was `75260`. But if you filter for just accepted, it's `37630`.

## Hands on Keyboard

Task 6 asks when the user likely got hands-on-keyboard access. That would be at `2025-12-29 05:40:03`, which is when this was generated in the `auth.log`:

```text
Accepted keyboard-interactive/pam for mongoadmin from 65.0.76.43 port 46062 ssh2
```

## What the Attacker Was After

Task 8 asks what directory the attacker was interested in. I checked in the `mongod.log`, and it seems to be `/var/lib/mongodb`. I suppose the reasoning is that you can assume if an attacker got that far, it's a full compromise of all stored database data and authentication credentials. `/var/lib/mongodb` holds the raw storage engine files directly on disk, so read or write access bypasses MongoDB's network auth and role-based access controls.

This is where I'm learning something, because I never finished a proper computer science degree. MongoDB doesn't store a single database file. Instead, its WiredTiger storage engine breaks everything into dozens of interlocking `.wt` files (one per collection and one per index) alongside shared catalog metadata. We can actually see WiredTiger entries in the `bodyfile.txt`:

| Modified (UTC) | Accessed (UTC) | Changed (UTC) | Born (UTC) | Path |
|---|---|---|---|---|
| 2025-12-29 05:16:58 | 2025-12-29 05:11:48 | 2025-12-29 05:16:58 | 2025-12-29 05:11:48 | `/var/lib/mongodb/collection-4-914848041129764209.wt` |
| 2025-12-29 05:17:59 | 2025-12-29 05:11:48 | 2025-12-29 05:17:59 | 2025-12-29 05:11:48 | `/var/lib/mongodb/index-6-914848041129764209.wt` |
| 2025-12-29 05:16:59 | 2025-12-29 05:11:48 | 2025-12-29 05:16:59 | 2025-12-29 05:11:48 | `/var/lib/mongodb/_mdb_catalog.wt` |
| 2025-12-29 05:17:59 | 2025-12-29 05:11:48 | 2025-12-29 05:17:59 | 2025-12-29 05:11:48 | `/var/lib/mongodb/sizeStorer.wt` |
| 2025-12-29 05:16:58 | 2025-12-29 05:11:48 | 2025-12-29 05:16:58 | 2025-12-29 05:11:48 | `/var/lib/mongodb/WiredTigerHS.wt` |
| 2025-12-29 05:17:59 | 2025-12-29 05:11:48 | 2025-12-29 05:17:59 | 2025-12-29 05:11:48 | `/var/lib/mongodb/index-3-914848041129764209.wt` |
| 2025-12-29 06:06:59 | 2025-12-29 05:11:48 | 2025-12-29 06:06:59 | 2025-12-29 05:11:48 | `/var/lib/mongodb/WiredTiger.wt` |
| 2025-12-29 05:16:59 | 2025-12-29 05:11:48 | 2025-12-29 05:16:59 | 2025-12-29 05:11:48 | `/var/lib/mongodb/collection-0-914848041129764209.wt` |
| 2025-12-29 05:16:59 | 2025-12-29 05:11:48 | 2025-12-29 05:16:59 | 2025-12-29 05:11:48 | `/var/lib/mongodb/index-1-914848041129764209.wt` |
| 2025-12-29 05:17:59 | 2025-12-29 05:11:48 | 2025-12-29 05:17:59 | 2025-12-29 05:11:48 | `/var/lib/mongodb/collection-2-914848041129764209.wt` |
| 2025-12-29 05:16:58 | 2025-12-29 05:11:48 | 2025-12-29 05:16:58 | 2025-12-29 05:11:48 | `/var/lib/mongodb/index-5-914848041129764209.wt` |

## Version and CVE

Another task asked for the version. I had to do some PowerShell to hunt that down, and I suppose in UAC collections you can find it in `live_response/packages` under `dpkg_-l.txt`.

![dpkg -l output listing mongodb-org-server 8.0.16](dpkg-mongodb-version.png)

`8.0.16` is it.

I answered the first task last: what vulnerability is being exploited here? Well, if you Google `Mongo 8.0.16 vulnerability`, you get a quick answer:

MongoDB **8.0.16** is affected by **CVE-2025-14847 ("MongoBleed")**, a critical unauthenticated heap memory disclosure flaw (CVSS 8.7) in `zlib` wire-protocol decompression, along with several authenticated and feature-specific vulnerabilities across 8.0.x releases prior to later patches.

**Key Vulnerabilities Affecting MongoDB 8.0.16**

**CVE-2025-14847 (MongoBleed), Critical / High (CVSS 8.7):** An unauthenticated remote attacker sending a crafted compressed message with an inflated `uncompressedSize` header and malformed BSON can leak uninitialized heap memory, potentially exposing credentials, session tokens, keys, or other in-memory data, without authenticating. Affects **8.0.0 through 8.0.16** and is listed in CISA's Known Exploited Vulnerabilities (KEV) catalog.

A PoC for the vuln can be found [here](https://github.com/joe-desimone/mongobleed).

## Lessons Learned

Interestingly enough, the only real indicators are at the network level, or just an extremely high volume of connections starting and ending with no clear session. This room also taught me a bit more about Mongo that I wasn't already familiar with. The primary target in Mongo for data exfil would be the `collection-*.wt` files, which contain the actual BSON documents for a single collection. Here is a full collection of what would be pilfered in terms of the WiredTiger files. I will try to read through and remember these for the future:

| File / Pattern | Role in MongoDB | Forensic & Security Significance |
|---|---|---|
| **`collection-*.wt`** | Stores the actual BSON documents for a single collection (one file per collection). | **Primary target for data exfiltration.** Reading or copying these files gives an attacker the raw database records. |
| **`index-*.wt`** | Stores B-tree indexes for collections to speed up queries. | Contains copies of indexed field values (e.g., usernames, emails, IDs), making them secondary sources of sensitive data. |
| **`WiredTiger.wt`** | The storage engine's own master metadata table: every table and file WiredTiger manages, plus their checkpoint info. | Needed to open the other `.wt` files with WiredTiger tools. MongoDB collection names live in `_mdb_catalog.wt`. |
| **`WiredTiger.turtle`** | Bootstraps the storage engine by holding the current root metadata and checkpoint pointer for `WiredTiger.wt`. | Updated every time MongoDB takes a checkpoint (by default, every 60 seconds). |
| **`journal/WiredTigerLog.*`** | Write-Ahead Log (WAL) recording all recent write operations between checkpoints for crash recovery. | Captures recent inserts, updates, and deletes in near real-time before they are flushed to `.wt` files. |
| **`WiredTiger.lock`** | Prevents multiple `mongod` instances from mounting and corrupting the same data directory simultaneously. | Timestamp reflects when the `mongod` daemon last started. |
| **`_mdb_catalog.wt`** | MongoDB's internal catalog storing collection options, validation rules, and index specifications, plus the mapping from each collection and index name to its `.wt` file. | Required to easily map `collection-12--345.wt` back to a human-readable name like `users` or `payments`. Updated when collections or indexes are created, modified, or dropped. |
