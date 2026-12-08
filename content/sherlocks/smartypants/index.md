---
title: "HTB Sherlock: SmartyPants"
date: 2026-12-08
draft: false
description: "A fileserver breach worked almost entirely out of the SmartScreen Debug log: tool downloads, document access, MEGAsync exfil, File Shredder and a cleared Security log."
categories: ["sherlocks"]
tags: ["htb", "sherlock", "windows", "evtx", "smartscreen", "evtxecmd", "exfiltration", "anti-forensics"]
---

```text
[sherlock]   SmartyPants
[host]       Dutch's standalone Windows fileserver
[artifacts]  Windows event logs (.evtx)
[key log]    Microsoft-Windows-SmartScreen/Debug
```

<img src="smartypants-badge.png" alt="SmartyPants Sherlock badge" width="120">

## Intro

Scenario:

> Forela's CTO, Dutch, stores important files on a separate Windows system because the domain environment at Forela is frequently breached due to its exposure across various industries. On 24 January 2025, our worst fears were realised when an intruder accessed the fileserver, installed utilities to aid their actions, stole critical files, and then deleted them, rendering them unrecoverable. The team was immediately informed of the extortion attempt by the intruders, who are now demanding money. While our legal team addresses the situation, we must quickly perform triage to assess the incident's extent.
>
> Note from the manager: We enabled SmartScreen Debug Logs across all our machines for enhanced visibility a few days ago, following a security research recommendation. These logs can provide quick insights, so ensure they are utilised.

This challenge seems to be purely focused around event logs. I'm using EvtxECmd to parse these. I would have much preferred plaso and a custom flattener I use, but one of my tools wasn't cooperating, so I'll just put up with it.

## The First Tool

The task says the attacker downloaded tooling to help them, and asks what the first tool they downloaded was. I was a bit perplexed because my event log output wasn't much help, so I checked out the hint. It told me to check out the Windows SmartScreen Debug logs, which I have never used before. Sure enough, there were a bunch of Event ID 1003 records. The first download out of `Downloads` is WinRAR, at `2025-01-24 10:17:14`:

```text
C:\Users\Dutch\Downloads\winrar-x64-701.exe
```

Part of why my output looked unhelpful: EvtxECmd has no map for this channel, so the `PayloadData` columns come out empty and everything is crammed into the raw `Payload` JSON. Once you dig into that column, it's all there.

### EID 1003

Every single SmartScreen record in this collection is **Event ID 1003** in the `Microsoft-Windows-SmartScreen/Debug` log. Each one carries a JSON blob, and the `$type` field tells you what kind of record it is:

| `$type` | What it gives you |
|---|---|
| `isFileSupported` | The full path and size of a file the user opened or ran through the GUI |
| `onAllowedZoneCheck` | File name, hash, size, the verb (`open`), and Authenticode signer info when the file is signed |
| `applicationLookup` / `lookup` / `checkReputation` | SmartScreen going out to check the reputation of a freshly downloaded executable |
| `uriLookup` / `dom` | URL checks |

The `isFileSupported` check is what makes this so useful for DFIR: it fires for **both executables and non-executable files** (PDFs, text files, Office documents), so you get proof of a user opening documents too.

Key details:

- **Log path:** `Applications and Services Logs > Microsoft > Windows > SmartScreen > Debug` (`Microsoft-Windows-SmartScreen%4Debug.evtx`).
- **Default status:** disabled by default. It has to be turned on explicitly, e.g. `wevtutil sl Microsoft-Windows-SmartScreen/Debug /e:true`, or via Group Policy.
- **Trigger mechanism:** it only fires on GUI-driven file access or execution (double-clicking in Explorer, a Start Menu shortcut, etc.). Whatever gets run from inside PowerShell or `cmd.exe` doesn't show up. Launching `cmd.exe` itself from the GUI *does* get logged, which you can see in this collection at `10:20:35`.
- **User SID and timestamp:** every record has the SID of the user and a UTC timestamp.

The [Hack The Box SmartScreen blog post](https://www.hackthebox.com/blog/smartscreen-logs-evidence-execution) also covers **Event ID 1000**, which carries the URL source (from the Mark of the Web), the file name and SmartScreen's enforcement status. It's worth pairing all of this with LNK files or Prefetch to build a full execution and file-access timeline. In this collection, though, there were no 1000s, only 1003s.

## Everything.exe

Another task asks the following:

> They then proceeded to download and then execute the portable version of a tool that could be used to search for files on the machine quickly and efficiently. What was the full path of the executable?

Once again, it directs us to the SmartScreen Debug logs. The answer is one of the few binaries in there:

```text
C:\Users\Dutch\Downloads\Everything.exe
```

It is the main executable for [Everything](https://www.voidtools.com/support/everything/installing_everything/), a free desktop search utility for Windows made by voidtools that finds files and folders by name almost instantly. It was executed at `2025-01-24 10:17:33`.

I'm a bit confused because there is, as far as I can tell, not a single other log out of what was provided that mentions it. Of course, if I had more artifacts I could have found it eventually, but I wish they gave us just a bit more here.

## The Stolen Files

Next, it asks us what files they got hold of. You can also see that in the debug logs:

```text
2025-01-24 10:19:00  C:\Users\Dutch\Documents\2025- Board of directors Documents\Ministry Of Defense Audit.pdf
2025-01-24 10:19:19  C:\Users\Dutch\Documents\2025- Board of directors Documents\2025-BUDGET-ALLOCATION-CONFIDENTIAL.pdf
```

## Exfil

The next task asks what cloud utility they used to exfil, again in the same log set: `MEGAsync`. The installer `MEGAsyncSetup64.exe` came down at `10:20:05`, and `MEGAsync.exe` was executed at `2025-01-24 10:22:19`.

## Covering Tracks

The last questions concern the attacker covering their tracks. It wants to know what they used to destroy the files, and when the Security log was cleared.

The first answer is **File Shredder** (`file_shredder_setup.exe` at `10:26:40`, then `C:\Program Files\File Shredder\Shredder.exe` at `10:27:09`). It's a free Windows desktop app released under the GNU license, with five shredding algorithms and an integrated disk wiper for unused space.

As for when they cleared the log, that fires an **EID 1102** in the Security log, which happened at `2025-01-24 10:28:41`. The System log got cleared right after, with an EID 104 at `10:28:46`.

## Timeline

| Time (UTC) | Event |
|---|---|
| 2025-01-24 10:17:14 | `winrar-x64-701.exe` downloaded and run |
| 2025-01-24 10:17:33 | `Everything.exe` executed from Downloads |
| 2025-01-24 10:19:00 | `Ministry Of Defense Audit.pdf` opened |
| 2025-01-24 10:19:19 | `2025-BUDGET-ALLOCATION-CONFIDENTIAL.pdf` opened |
| 2025-01-24 10:20:05 | `MEGAsyncSetup64.exe` run |
| 2025-01-24 10:21:05 | WinRAR opened again |
| 2025-01-24 10:22:19 | `MEGAsync.exe` executed |
| 2025-01-24 10:26:40 | `file_shredder_setup.exe` run |
| 2025-01-24 10:27:09 | `Shredder.exe` executed |
| 2025-01-24 10:28:41 | Security log cleared (EID 1102) |
| 2025-01-24 10:28:46 | System log cleared (EID 104) |

## IOCs

| Type | Value |
|---|---|
| File | `C:\Users\Dutch\Downloads\winrar-x64-701.exe` |
| File | `C:\Users\Dutch\Downloads\Everything.exe` |
| File | `C:\Users\Dutch\Downloads\MEGAsyncSetup64.exe` |
| File | `C:\Users\Dutch\AppData\Local\MEGAsync\MEGAsync.exe` |
| File | `C:\Users\Dutch\Downloads\file_shredder_setup.exe` |
| File | `C:\Program Files\File Shredder\Shredder.exe` |
| SID | `S-1-5-21-3088055692-629932344-1786574096-1003` (Dutch) |

## Lessons Learned

I suppose the idea is that we can detect activity and intent even without using what would be considered the "core" logs, and that even though the attacker tried to cover their tracks, we were able to piece together what happened. Clearing Security and System did nothing to the SmartScreen Debug log. I would imagine these logs are rarely enabled; I know that I personally haven't seen this enabled before. Overall a fairly okay exercise.
