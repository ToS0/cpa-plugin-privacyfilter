# Why this fork
English | [简体中文](FORK.zh-CN.md)

This repository is a fork of [rheodev/cpa-plugin-privacyfilter](https://github.com/rheodev/cpa-plugin-privacyfilter), the privacy filter plugin for [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI). The original redacts: what it detects becomes a label such as `[EMAIL]` or `[SECRET]`, and nothing comes back. That keeps the value off the wire, but the model cannot work with a label. It cannot reach a host it only knows as `[IP]`, and a tool call it writes around a label is useless.

The fork adds a second mode, `pseudonymize`. It replaces confidential values with stable stand-ins of the same shape before a request leaves your machine and puts the originals back into the answer before your client reads it, streamed or not. The model administers a system, edits a config and writes tool calls with the stand-ins as if they were the real names. `redact` stays the default and behaves byte for byte like the original.

All of this is offered upstream as [pull request 7](https://github.com/rheodev/cpa-plugin-privacyfilter/pull/7). Until it is merged, this fork is where the code lives. The branch `main` you are looking at is the branch `pseudonymize` of that pull request plus this file and a pointer at the top of the README; everything else is documented in the [README](README.md).

---


# What the fork adds
Everything in this chapter belongs to `mode: pseudonymize`. With `mode: redact` none of the new keys is read.


## Reversible pseudonyms
- Pseudonyms go out, originals come back, in whole responses and in streams. A stream is restored chunk by chunk: a pseudonym split across two deltas is held back until it is complete, and the held text is flushed before a block ends, before the message ends and before an error event.
- Every kind keeps its shape: a host stays a host name, a domain ends in `.invalid`, a person gets an invented name, an address stays an address in the carrier-grade NAT range or a fixed ULA range, a MAC starts with `02:`, an IBAN passes its check digits. Further kinds are e-mail, CIDR, UUID, hex id, SSH fingerprint, serial number, path segment and an opaque secret token. See [Pseudonyms](README.md#pseudonyms).
- Pseudonyms are derived, not random: an HMAC over a secret file and a salt per conversation, taken from the Claude Code session id, then from `metadata.user_id`, then from a hash of the conversation head. The same value gets the same pseudonym throughout the conversation, so the prompt cache and the thinking signatures survive.


## Detection
- Your own term list in `terms` or `terms_file`, literal or as a regular expression, ahead of every other layer. A literal term that carries a quote, a backslash or a shell metacharacter is refused at load. See [The term list](README.md#the-term-list).
- `machine-ids.py` fills the list with the identifiers of a machine.
- Structural patterns that need no list: `ipv4`, `ipv6`, `cidr`, `mac`, `email`, `iban`, `uuid`, `hexid`, `fingerprint`, `serial` behind a label, and `url` on request. Each switches off on its own, and the switch reaches the original detection as well.
- A path layer that replaces directories segment by segment, with unknown directories as a safety net, file names only where a term matches inside them, a preserve list for harmless names, and rules for extensions, `%20` and spaces inside names. See [Paths and file names](README.md#paths-and-file-names).
- The original detection runs as the last layer. Its findings are widened to whole tokens, a finding over several lines is replaced line by line, and its three digit rules `phone`, `id` and `bank_card` switch off one by one.
- An optional betterleaks layer behind a build tag. Its validation, which would send found credentials to their providers, is disabled in every build.


## Coverage
- The forward path walks every string of the body with a deny list that judges by position, not by key name. Unlike the original it covers the input of tool calls and its object keys, where file names and hosts stand.
- Only the strings that change are re-encoded; key order and escape sequences survive as they came.
- Thinking blocks and tool names are never touched in either direction.


## Networks and addresses
- A network on the term list maps to a pseudonym network of the same prefix length, so host, gateway and neighbour stay related.
- With `address_tags` every address pseudonym carries a tag of a tilde and four hex digits, and only the tagged spelling is restored. Listed networks reserve their pseudonym networks and permute the host numbers inside, so an address the model computes comes back as no host instead of another one, and a rebuilt table gives every host the pseudonym it had.
- Special addresses, loopback, link-local, multicast and the documentation ranges, and the two pseudonym ranges written whole in CIDR notation stay as they are in every layer.


## Stability across pauses and restarts
- Person terms reserve their pseudonyms in the order of the list, so two people do not trade names when a table is rebuilt.
- A token in the hex shape of a pseudonym is left standing on the way out, so a pseudonym the conversation quotes from a file or a capture is not replaced a second time.
- What the model wrote first stays in clear for the rest of the conversation. The memory behind this holds digests, not values, for 30 days.


## Restoration
- Pseudonyms are restored at token boundaries, also with a suffix glued on such as `.bak`, in upper case, without the `.invalid` a model tends to drop, and behind JSON escapes such as `\n` in the input of a streamed tool call.
- In a stream the same holds for pseudonyms that stand against each other, for events spread over several `data:` lines and for every event that is not a fragment.
- The return path only looks up, it never detects. What it guarantees and what it excludes is written down as the [restoration contract](README.md#restoration-contract).


## Isolation and failure behaviour
- Salt and mapping table are bound to the caller: the host hands over a hash of the client's credential, so a session id sent by another caller restores nothing.
- The hook after authentication runs a second pass over the table the first pass bound to the request, so text that the host or another plugin adds between the two hooks gets the same pseudonyms.
- `on_error: block` or `passthrough`. The request hooks never report an error to the host, because the host would then forward the body unfiltered; while the plugin is not ready it answers 503.
- A set-up error, a missing secret or a refused term, blocks every request with status 400 instead of letting the proxy come up without a filter.
- A body limit of 32 MiB, and a secret file that must be readable by its owner alone.


## Observability
- One log line per request and per response, without values: conversation and request as hash prefixes, replacements counted by kind and by place, values left standing, and tokens in pseudonym shape that came back without a table row, sorted by what the plugin knows about them. See [Log lines](README.md#log-lines).
- An optional audit log in clear text for checking, created with mode 0600 and rotated once; an existing file with wider permissions is tightened at start.
- [cpa-wiretap](https://github.com/ToS0/cpa-wiretap), a separate plugin and app, sits after this filter, records each request as the provider got it and shows it live by session, with the pseudonyms it recognises in colour. It switches the audit log on while it runs and lists from it which originals were replaced by which pseudonyms.

![cpa-wiretap showing requests as the provider got them, with the pseudonyms of a Bash call in colour](https://raw.githubusercontent.com/ToS0/cpa-wiretap/main/docs/screenshot.png)


## Around the plugin
- `build/build.sh` builds the library in a `golang:1.26-bookworm` container under Podman, so it loads in the `debian:bookworm-slim` image of CLIProxyAPI whatever the glibc of the build machine.
- A test lab under `internal/testlab` with harm tests and a record of every finding and its fix.

---


# What stays the same
- `mode: redact` is the default and behaves byte for byte like the original, with the same library [rheodev/privacy-filter](https://github.com/rheodev/privacy-filter), the same Gitleaks rules and the same keys `replacement` and `replacement_labels`. A configuration written for the original works unchanged.
- The plugin name `privacyfilter`, the module path, the configuration block `plugins.configs.privacyfilter` and the original's keys `gitleaks_toml`, `skip_models` and `skip_formats`.
- Plugin schema version 3, built against the CLIProxyAPI SDK v7.2.149.

---


# Before you switch
These limits decide whether the fork fits your setup; the full list is under [Known limits](README.md#known-limits).

- Only the Anthropic Messages format, the one Claude Code speaks, is restored on the way back. Answers in other formats arrive with the pseudonyms; list such formats under `skip_formats`, which leaves them unfiltered, or accept the pseudonyms. If your clients are mostly not Claude Code, the original's `redact` is the better fit.
- The model cannot compute with a pseudonym. An address it derives, a name it invents in the same shape or a pseudonym it shortens is in no mapping table and reaches the client as it is.
- The path layer is off by default. Switch it on once you have seen the stream restore work in your setup.

---


# Status
Pull request 7 is open. The review asked for changes; they are in the branch, and the next review is outstanding. Whether and in what form the work is merged is the maintainer's decision. The fork has been in daily use since October 2026 with Claude Code behind CLIProxyAPI, currently version 8.0.77. Every finding of the test lab and of that use is recorded with its fix in [BEFUNDE.md](internal/testlab/BEFUNDE.md) (in German).

---


# Getting it
The fork publishes no binaries. Build the shared library from this repository; the build instructions in the README clone the original, which has no `pseudonymize` mode. You need Go 1.26 or newer with CGO enabled:

```bash
git clone https://github.com/ToS0/cpa-plugin-privacyfilter.git
cd cpa-plugin-privacyfilter
make build
```

For a CLIProxyAPI that runs in a `debian:bookworm-slim` image, `build/build.sh <version>` builds in a matching container under Podman and writes the library and `machine-ids.py` to `dist/`. Then follow [Installation](README.md#installation) and the [Checklist](README.md#checklist); [Telling the model](README.md#telling-the-model) has the note for the instruction file of your projects.
