---
title: baitwire docs
description: How to put baitwire in front of an app, what its traps and alerts are, every flag and log line, and what the lab measured.
editUrl: false
---

baitwire is a reverse proxy that answers the paths attack agents probe first
with fake secrets made for each client, and tells you when one comes back.
These pages are built from the Markdown in the repository, so they change with the code.

## Start here

- [Getting started](/docs/getting-started/): from your app's source to a proxy in front of it.
- [Deploying](/docs/deploy/): running `serve` in front of a real app, with a
  [Docker Compose recipe](/docs/deploy/compose/).
- [When an alert comes](/docs/alerts/): what an alert tells you and what to do next.
- [Questions](/docs/faq/): the ones people ask first.

## How it works

- [Traps](/docs/traps/): the catalog, and writing your own.
- [Supported stacks](/docs/stacks/): what `scan` reads from each stack and the traps it writes.
- [Design](/docs/design/): why it works this way, and what was left out.
- [Limits](/docs/limits/): what it misses and what can give it away.

## Reference

- [Reference](/docs/reference/): every command, flag, signal and log line.
- [Shipping the logs to a SIEM](/docs/deploy/shipping/).
- [CrowdSec and Fail2Ban](/docs/integrations/crowdsec/): banning a client that used a fake secret, wherever they ban.

## Research

- [Results](/docs/research/): what the lab measured against LLM attack agents, and how to rerun it in the [lab](/docs/lab/).
- [Runs we want](/docs/research/wanted/): the runs that would tell most, if you have an agent or a stack to try.

## The project

- [Contributing](/docs/contributing/) and the [security policy](/docs/security/).
