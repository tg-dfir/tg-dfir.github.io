---
title: "HTB Sherlock: Dream Job"
date: 2026-12-06
draft: false
description: "A detour on one question: how the Operation Dream Job malware used time-based checks to dodge sandboxes, and what that looks like in a disassembler."
categories: ["sherlocks"]
tags: ["htb", "sherlock", "threat-intel", "malware", "sandbox-evasion", "windows-api"]
---

```text
[sherlock]   Dream Job
[category]   threat intelligence
[detour]     sandbox evasion via time-based checks
```

## Intro

This Sherlock is clearly designed to give you an idea of what it's like to be in threat intelligence. Because this box is clearly a "find me the answers" room, I decided to take a detour on a specific question while Claude dug up the rest. This one caught my eye:

> What technique did the malware use to avoid detection in a sandbox?

**Answer:** `Time Based Checks`

## Time As An Evasion Method

The specific answer is that they utilized `GetSystemTimeAsFileTime`, which is a Windows API function exported by `Kernel32.dll`. It typically reads the current system time directly from the `KUSER_SHARED_DATA` memory structure mapped into user mode. Since nearly every normal Windows binary imports it or calls it, it doesn't stand out by itself. It gets interesting when it's paired with `GetTickCount`, `RDTSC`, or other timing checks. `GetTickCount` returns the milliseconds elapsed since system start, up to 49.7 days.

Sandboxes only get a few minutes for each sample. Malware writers learned to wait it out with a long sleep function, so sandboxes started hooking `Sleep` and skipping or shortening the delay. This is apparently where the weakness lies. Adversaries can potentially identify a sandbox accelerating time by sampling and calculating the expected value for an environment timestamp before and after execution of a sleep function.

Here's roughly how it works:

1. Read the clock with `GetSystemTimeAsFileTime` + `GetTickCount`
2. Call `Sleep(n)`
3. Read the clock again
4. Compare how much time actually passed with `n`

On a real host, the elapsed time is at least `n`. If the sandbox skipped the sleep, the clock shows almost no time passed, and the malware exits. Reading two different clocks makes it pretty hard to beat. A sandbox that fakes one but not the other is caught. If you think about it, there are also other ways time can tell you you're in a sandbox. If there's very low uptime, that suggests a fresh machine, possibly for malware analysis. Additionally, code instructions that trap to a hypervisor or debugger take longer, so it can pick up on that too.

## Other Evasion Tactics Used In Dream Job

In the case of `DRATzarus`, the custom RAT from the Operation Dream Job campaign, it also did cheap checks like `IsDebuggerPresent`, which is another Windows API function (`BOOL IsDebuggerPresent()`) that checks whether the current process is running under a user-mode debugger. It's like defense in depth, except evasion in depth.

## Real World Application

As we know, an import of `GetSystemTimeAsFileTime` is pretty much worthless by itself. I had Claude draft a real-world scenario of how this might look without going too high-level; I don't play in a disassembler all day.

---

Say you open a binary `I7xftb3.exe` in Ghidra, check the imports, and click through the cross-references from `GetSystemTimeAsFileTime` to the function that calls it. The listing looks like this:

```asm
; I7xftb3.exe :: FUN_140001a40

140001a40  sub     rsp, 38h
140001a44  lea     rcx, [rsp+20h]               ; &start
140001a49  call    GetSystemTimeAsFileTime      ; ◄ TELL 1: read clock...
140001a4f  mov     ecx, 2710h                   ;   10000 ms
140001a54  call    Sleep                        ;   ...nap 10 seconds...
140001a5a  lea     rcx, [rsp+28h]               ; &end
140001a5f  call    GetSystemTimeAsFileTime      ;   ...read clock again

140001a65  mov     rax, [rsp+28h]               ; end
140001a6a  sub     rax, [rsp+20h]               ; end - start
140001a6f  cmp     rax, 5F5E100h                ; ◄ TELL 2: is it ≥ 10 seconds?
140001a75  jb      short bail                   ;   no → bail

140001a77  call    FUN_140002210                ;   yes → decrypt payload, call C2...
140001a7c  add     rsp, 38h
140001a80  ret

bail:
140001a81  xor     ecx, ecx
140001a83  call    ExitProcess                  ; ◄ TELL 3: quietly exit with code 0
```

**Tell 1: the clock read, sleep, clock read sandwich (lines a49 to a5f).** The program reads the clock, sleeps, and reads the clock again, all in a few lines. Normal programs almost never time their own sleep. The only reason to do it is to check whether the sleep really happened.

**Tell 2: the subtraction and comparison (lines a6a to a6f).** The code computes end minus start and compares the result to `0x5F5E100`. That's 100,000,000 in 100-nanosecond units, which is exactly 10 seconds and matches the `Sleep(10000)` above it. The program is asking whether 10 seconds really passed. It's the same 10 seconds in different units: milliseconds for `Sleep`, 100-ns ticks for FILETIME.

**Tell 3: the branch to a silent exit (lines a75 and a83).** If too little time passed, the code jumps to `ExitProcess(0)` and quietly leaves, with no crash and no error. If enough time passed, it calls `FUN_140002210`, which is where the real behavior lives. Rename that function `real_payload` and analyze it next.

To read it in one line: "Take a 10-second nap. If the clock says I didn't really nap, someone's fast-forwarding me, so leave quietly."

---

This is just barely within my realm of understanding. I will no doubt have to get an MCP set up. I have done TCM Security's malware course, but I'm not confident in my ability to find stuff like this.

## Other Resources

- [ClearSky: Operation Dream Job campaign report (PDF)](https://www.clearskysec.com/wp-content/uploads/2020/08/Dream-Job-Campaign.pdf)
- [MITRE ATT&CK: Operation Dream Job (C0022)](https://attack.mitre.org/campaigns/C0022/)
