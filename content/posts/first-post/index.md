---
title: "First Post"
date: 2026-12-05
draft: false
description: "Why this blog exists, and an intro to TLX, the DFIR tool I'm building and use in my investigations."
tags: ["meta", "tlx", "tools"]
Toc: false
---

The purpose of this blog is to show my commitment to constantly exposing myself to new material in the blue team space. I am both a SOC analyst and a DFIR analyst by trade, but I am still only a few years into my cybersecurity career. I will post here occasionally, assuming I can find the time. I will likely create my own notes for tasks in Obsidian along with my screenshots and evidence, then use Claude to somewhat automate the spell-check/quality of life before uploading things here. I have no doubt that many of the easy/very easy Sherlocks and labs will be well beneath my level, but that doesn't mean I can't learn anything from them. I will try to provide insights from my own experience in the field where possible, and hopefully, through insights from AI and putting in reps, I can become a better analyst.

A secondary objective of mine is to improve a tool I am working on that I use during my investigations. It's called TLX (short for TimeLine eXplorer), and the purpose of it is to build on everything Eric Zimmerman did with his EZ Tools. The idea is to make it a DFIR analyst's one-stop shop for postmortem analysis. It can view SQLite databases, PCAPs, normal CSVs, system hives, TXT files, JSON objects, RDP bitmap caches, OST/PST files, and more. It is totally written in Go, and it can process huge amounts of data relatively quickly. It features ways to mask and strip identifying data, it can export reports from objects highlighted in tabs, and it can also automatically recognize many relevant event logs and what actions are being taken. Needless to say, it's very handy, and you will almost certainly see it all of the time in my posts.

![TLX v1.23.0 start screen](tlx-start-screen.png)
