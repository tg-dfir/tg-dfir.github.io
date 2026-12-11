---
title: "HTB Sherlock: Reaper"
date: 2026-12-10
draft: false
description: "An NTLM relay caught in a pcap and a Security log: LLMNR poisoning of a mistyped share name, Arthur.Kyle's auth relayed to Forela-Wkstn001, and the IP/workstation mismatch that tripped the SIEM."
categories: ["sherlocks"]
tags: ["htb", "sherlock", "windows", "pcap", "ntlm-relay", "llmnr", "nbns", "smb", "evtx", "impacket"]
---

```text
[sherlock]   Reaper
[domain]     forela.local
[artifacts]  ntlmrelay.pcapng, Security.evtx
[attack]     LLMNR poisoning -> NTLM relay (ntlmrelayx)
```

<img src="reaper-badge.png" alt="Reaper Sherlock badge" width="160">

## Intro

Scenario:

> Our SIEM alerted us to a suspicious logon event which needs to be looked at immediately. The alert details were that the IP Address and the Source Workstation name were a mismatch. You are provided a network capture and event logs from the surrounding time around the incident timeframe. Correlate the given evidence and report back to your SOC Manager.

## Pcap and Security File

The only evidence we've been given is a pcap and `Security.evtx`. Initially looking at the pcap file, a few things stand out. It's called `ntlmrelay.pcapng`, so I have an idea of where this might be going. In the middle of the pcap, there's a massive wall of ARPs going from `172.17.79.135` to seemingly every IP on the subnet (509 ARP requests from that one host). This is indicative of an ARP sweep, which can reveal devices that have firewalls or that are blocking ICMP. However, it only works on the local subnet it's on. A device, if online, will respond with its MAC address.

There's some TCP action over SMB going out, regular v1 along with v2. I also see there is an NBNS query and response, along with LLMNR, which tells me there's probably some funny business going on. I'll dig in and see if I can work these out; I'm not the greatest with pcaps.

It looks like our domain is `forela.local` and our machine is `Forela-Wkstn001`. The Security log seems to just have scheduled tasks created, logons, share access, etc.

## Finding the Workstations

First task: `What is the IP Address for Forela-Wkstn001?` TLX will be making short work of this one:

![TLX filtering the pcap for "forela": a DHCP request from 172.17.79.129 for host Forela-Wkstn001](tlx-forela-search.png)

`172.17.79.129` is it. For the second workstation, it isn't quite as easy. The hint tells us to check NBNS to find the IP. There are a few candidates, so I dug in to see why this was the answer. The hex in some of these responses shows the DC may be sitting at the `172.17.79.4` address, leaving `.136` as an option:

![NBNS response from 172.17.79.4 listing DC01 and FORELA](nbns-dc01.png)

There's also this interesting response to `.135` from `.1` that mentions a PK-DEV-JSTARK:

![NBNS response from 172.17.79.1 listing PK-DEV-JSTARK and WORKGROUP](nbns-pk-dev-jstark.png)

Eventually, after enough digging around, I found my answer in the SMB2 stream:

![SMB2 stream 325 from 172.17.79.136 to 172.17.79.135 with NTLMSSP auth for FORELA\arthur.kyle from FORELA-WKSTN002](smb2-stream-325.png)

It reveals the source IP being `.136` going to the `.135`, with `FORELA-WKSTN002` and `arthur.kyle` right there in the NTLMSSP blob. So Forela-Wkstn002 is `172.17.79.136`.

My first read was that Workstation 2 was the relay: it was sending all the NBNS and LLMNR, it had a ton of the crazy SMB2 traffic, and even some Kerberos and HTTP. It turned out to be the other way around. The queries coming from `.136` are the victim asking the network who a name belongs to, and `.135` is the one answering them.

## Who Done It

The next task asks whose hash got stolen, and the answer is `arthur.kyle`. I just assumed this based on the previous evidence. As for what IP is responsible, it's going to be that `.135`, since clearly that's the bad actor here.

It then asked what share path the victim tried to browse to. I had a bit of trouble with this one. I was looking for bad activity from the `.135`, and I followed the SMB2 stream to see what was going on. I saw the IPC share and the Wkstn001 IP address, so I assumed the answer was `\\172.17.79.129\IPC$`, but that was wrong. I checked the hint, and it said to look for a bad network name.

It turned out I was thinking about it the wrong way, and TLX also failed me, since my SMB2 decoder only reads command names and request/response. It's not Wireshark after all... for now. Because this is a relay, the share I want comes from the victim. Workstation 2 (`.136`) kept trying to connect to `\\DC01\Trip` on the DC (`.4`), and every attempt came back with `STATUS_BAD_NETWORK_NAME` (`0xc00000cc`), because that share doesn't exist.

## How the Relay Worked

The next task asks what source port the attacker logged in from. At this point we go over to the Security logs, and we're looking for an `arthur.kyle` logon. We know the target is Wkstn001. The `LogonProcessName` is `NtLmSsp` because the logon that was used was, in fact, NTLM.

Apparently what was going on here, which I didn't inherently pick up on, is that Arthur typed in `D` as a server name somewhere. The pcap shows the whole chain:

1. `.136` asks the DNS server for `D.forela.local` and gets back `No such name`.
2. With DNS failing, Windows falls back to broadcasting the name over NBNS and LLMNR (`224.0.0.252`).
3. `.135` answers the LLMNR query and claims to be `D`.
4. `.136` connects to `.135` for `\\D\IPC$`. There's no `cifs/D` SPN, so Kerberos isn't an option and Windows quietly falls back to NTLM, which is exactly what the attacker was counting on.
5. `.135` relays Arthur's NTLM authentication to Wkstn001 (`.129`) and connects to `\\172.17.79.129\IPC$` as him.

Since I don't often look at packet captures day to day, it's good for me to see this. Anyway, the answer is `40252`, the source port `.135` used for the relayed session to `.129:445`. The logon ID is right there with it: `0x64A799`.

The next question asks what the mismatch is, and that's `FORELA-WKSTN002, 172.17.79.135`. The workstation name in the event comes from the relayed NTLM message, so it says Wkstn002, but the IP is the attacker's `.135` (Wkstn002 is really `.136`). That's exactly the mismatch the SIEM alerted on. As for the time of the logon, it's `2024-07-31 04:55:16`.

```text
EventID         4624
TargetUserName  arthur.kyle
WorkstationName FORELA-WKSTN002
IpAddress       172.17.79.135
IpPort          40252
LogonType       3
LogonProcess    NtLmSsp
AuthPackage     NTLM
TargetLogonId   0x64A799
```

The last question asks what share was accessed as part of the authentication process by the attacker's malicious tool. That's going to be `\\*\IPC$` (EID 5140, same logon ID), which is what Impacket's `ntlmrelayx` connects to on the target.

## Timeline

| Time (UTC) | Event |
|---|---|
| 2024-07-31 04:53:40 | `.135` sends NBNS queries to `.1`, `.129` and `.4`, mapping out the hosts |
| 2024-07-31 04:55:13 | `.136` fails DNS for `D.forela.local`, broadcasts LLMNR/NBNS for `D`, and `.135` answers |
| 2024-07-31 04:55:13 | `arthur.kyle` (FORELA-WKSTN002) authenticates to `.135` over SMB with NTLM |
| 2024-07-31 04:55:13 | `.135:40252` relays the auth to `.129:445` and connects to `IPC$` |
| 2024-07-31 04:55:16 | EID 4624 on Wkstn001: arthur.kyle, FORELA-WKSTN002, 172.17.79.135, logon ID `0x64A799` |
| 2024-07-31 04:55:16 | EID 5140: `\\*\IPC$` accessed under the same logon ID |
| 2024-07-31 04:55:28 | `.136` tries `\\DC01\Trip` on the DC and gets `STATUS_BAD_NETWORK_NAME` |

## IOCs

| Type | Value |
|---|---|
| Attacker IP | `172.17.79.135` |
| Victim account | `FORELA\arthur.kyle` |
| Victim host | `FORELA-WKSTN002` (`172.17.79.136`) |
| Relay target | `FORELA-WKSTN001` (`172.17.79.129`) |
| Poisoned name | `D` (LLMNR/NBNS) |
| Logon | EID 4624, source port `40252`, logon ID `0x64A799` |

## Lessons Learned

It's always hard to get motivated to look at pcaps. In a real network, most of the time you have firewall logs, event logs, things like Security Onion, Zeek, etc., and at some point some of this stuff is going to get caught. And of course, if you're in a big enough organization, you will 100% have XDR/EDR solutions that will give you more than enough of an idea of what happened. That being said, there's a place for these types of exercises, and I'm far enough along in my blue team career that looking at these for a while doesn't faze me. It's somewhat difficult to realize when to switch off the pcaps and go back to logs or other artifacts.
