---
name: mayi
description: Use the user's secrets (API keys, tokens, passwords) in commands, and sign in to websites with the user's logins, without ever seeing the values, through the `mayi` CLI. Use whenever a command needs a credential, when an environment variable holding a secret is missing, when a website in your browser asks you to sign in, or when the user mentions Mayi. Never ask the user to paste a secret or password into the conversation if Mayi is available.
---

# Using secrets with Mayi

Mayi is the user's secrets manager. You ask for a secret by name; the user's
device decides whether to release it; the value goes straight into the
command's environment. You never see it, and you should never try to.

## Find out what exists

```sh
mayi list
```

Each line is `NAME`, a level, and the field names. A line ending in
`login for github.com` is a website login: it can only be typed into that
website with `mayi fill` (below), never given to a command. A line like
`acme/production-ro  level 1  aws role ro in production (123456789012)`
is a profile of an AWS sign-in (below). Levels:

| Level | What happens when you ask |
|---|---|
| 1 | Released at once and logged. |
| 2 | Released at once; the user is notified and can stop your command. |
| 3 | The user must approve. They see your exact command and your reason. |
| 4 | The user must approve, as at level 3, then confirm on their device: a fingerprint, or on a Mac Touch ID or their password. |

## Run a command with secrets

```sh
mayi run -s GITHUB_TOKEN -r "List open pull requests for the release notes" -- gh pr list
```

- `-s NAME` puts the secret in an environment variable of the same name.
  `-s ENV=NAME` chooses the variable; `-s ENV=NAME/FIELD` picks a field other
  than `value`, such as `-s PGUSER=prod_db/user -s PGPASSWORD=prod_db/password`.
- `-r` is required. Write one honest sentence saying what you are doing and
  why it needs the secret. The user reads it when deciding, and it is logged.
  An empty one is refused before anyone is asked.
- Everything after `--` is the command, run directly without a shell. For
  pipes or variable expansion, run a shell yourself:
  `mayi run -s API_KEY -r "..." -- sh -c 'curl -H "Authorization: Bearer $API_KEY" https://api.example.com/v1/items'`
- The command's own exit code is returned. Output passes through with any
  secret value replaced by `[masked]`.
- If `mayi` is interrupted while the command runs (SIGINT, SIGTERM or
  SIGHUP, as when your tool cancels it or times out), it passes the signal
  on, waits for the command, and exits with its code (143 if SIGTERM ended
  it). A command still running 10 seconds later, or at a second signal, is
  killed (137). Before the user has answered, `mayi` ends at once and the
  request is withdrawn.

## Use AWS

AWS access comes from the user's AWS sign-ins in Mayi, one role (profile) at
a time. Each profile has its own level, so read-only roles often answer at
once and production roles ask the user.

- If `~/.aws/config` has profiles named like the `mayi list` lines with `-`
  for `/` (`acme-production-ro`), use them as usual:
  `aws s3 ls --profile acme-production-ro`. Terraform and SDKs take
  `AWS_PROFILE=acme-production-ro`. The user sees each AWS command.
- Otherwise: `mayi run --aws acme/production-ro -r "List the buckets" -- aws s3 ls`.
  It sets `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`
  for that one command.
- Use the least powerful profile that does the job: a read-only one to look,
  a write one only for the change itself.
- Never run `aws sso login`, never read `~/.aws/sso` or `~/.aws/cli`, and
  never run `aws configure export-credentials`. If AWS says the session
  expired, wait: Mayi asks the user to sign in again and your command
  carries on.
- A level 4 profile waits for the user's approval and fingerprint: run long
  AWS commands in the background, as below.

## Sign in to a website

You need a browser tool that drives a browser with a debugging port on this
machine, such as Playwright MCP started with `--cdp-endpoint
http://127.0.0.1:9222`. If none is running, `mayi browser` starts one and
prints how to connect your tool to it.

1. Open the site's sign-in page with your browser tool.
2. Run, with the login's name from `mayi list`:
   ```sh
   mayi fill github -r "Download this month's invoice from the billing page"
   ```
   Mayi reads the page's address from the browser, checks it is one of the
   login's websites, asks the user if needed, types what the page asks for
   (username, password or two-factor code), and submits.
3. Look at the page. If it now asks for something else (a password after the
   username, or a code), run the same `mayi fill` again. One approval covers
   the next pages for two minutes.

- Never type a password or a code yourself, and never read a password field
  or run scripts that look at what was typed.
- Sign in only in the browser with the debugging port (the one `mayi browser`
  starts, or the one your browser tool is attached to through it). Do not use
  a tool that drives the user's everyday browser through an extension, such
  as Claude in Chrome, for the sign-in or anything after it: `mayi fill`
  cannot reach that browser, and it holds the user's own sessions.
- If Mayi says it found no field, name it: `--username-selector`,
  `--password-selector` or `--code-selector` take a CSS selector. If the form
  needs a button clicked rather than Enter, pass `--submit-selector`.
- Several tabs on the same site: `--tab TEXT` picks the one whose address or
  title contains the text.
- Mayi refuses sign-up and password change forms, pages on other websites,
  and plain http. That is not something to work around.
- SMS or email codes, push approvals and security keys are not in Mayi: ask
  the user.

## When the user takes a while to answer

The request goes to all of the user's devices and waits: up to an hour for
one of them to be reachable (a phone may be out of range; `--wait SECONDS`),
then up to 15 minutes for the answer (`--timeout SECONDS`). `mayi` prints a
line only when something changes, such as
`mayi: asked Pixel; waiting up to 15 min for your answer`.

- Waiting costs nothing. Do not poll, and do not retry in a loop.
- If your tool cuts off long commands, run `mayi` in the background and let
  it tell you when it ends. In Claude Code: the Bash tool with
  `run_in_background: true` and `timeout: 4500000` (75 minutes). Carry on with
  other work meanwhile.
- If you need to know quickly, pass shorter limits, such as
  `--wait 60 --timeout 120`.

## Rules

1. **Ask for the narrowest thing.** Request only the secrets the command
   needs, and run only the command that needs them. Do not wrap a whole
   script or a long shell session in one `mayi run`.
2. **Keep the command readable.** The user approves what they can read. Prefer
   `mayi run ... -- terraform apply` to an opaque `sh -c` blob, and never
   hide what a command does.
3. **Never extract a value.** Do not echo, print, encode, write to a file, or
   send a secret anywhere except to the tool it is for. Do not try to defeat
   the masking. If you believe you need the raw value, stop and tell the user.
4. **Reuse the same command.** An approval often covers the same command
   again in the same session, so repeating it exactly avoids a new prompt.
   Changing the command asks again.
5. **A denial is an answer.** If the user denies a request, do not retry it or
   rephrase the reason. Say what you were trying to do and ask how to proceed.
   The same goes for `mayi: the command was stopped by the user`: the command
   ran, and the user pressed Stop on it, which also ended what they had
   approved for your session. Do not run it again; ask the user.
6. **A wrong name is yours to fix.** `` no secret named GH_TOKN (did you mean
   GH_TOKEN? see `mayi list`) `` or `secret db has no field pass (it has:
   user, password)` is not a refusal, and the user was not asked: run `mayi
   list`, correct the request, and run it again. Do not bother the user with
   it.
7. **Use what this machine may use.** `mayi list` shows only the secrets this
   machine's ACL allows. A request for anything else is refused at once
   (`is not in this machine's ACL`), without reaching the user. Do not retry
   it or look for another secret holding the same thing: tell the user which
   secret you need and that this machine's ACL does not include it; they can
   add it in Mayi.

## Exit codes from mayi itself

When mayi itself fails, the command did not run, and stderr has a line
starting with `mayi:` that says why. The code is then one of these:

| Code | Meaning | What to do |
|---|---|---|
| 77 | Denied: the user said no (`mayi: denied by the user`), the fingerprint check failed, or the secret is not in this machine's ACL. | Do not retry or rephrase. Tell the user. |
| 75 | A device showed the request but nobody answered in time (default 15 min; `--timeout SECONDS`). | Tell the user a request is waiting; retry once if they ask. |
| 69 | None of the user's devices could be reached in time (default 1 hour; `--wait SECONDS`), or this machine is not paired; the message says when each device was last reached. Or the device could not do it now: its audit log could not be written, AWS could not be reached, the AWS sign-in ended, or the secret needs a newer Mayi on that device. | Tell the user what the message says; they may need to open Mayi on their phone, connect Tailscale, run `mayi pair`, sign in again in Mayi, or update it. Retry once when they have, or once a little later for a network error. |
| 65 | `mayi fill` could not fill the page: no sign-in field, another website, a refused form, or the page changed. | Read the message; fix the page or the selector, or ask the user. |
| 64 | Bad arguments (no `-r`, or the command not after `--`), or a request that cannot work: no secret or field of that name, an empty reason, a login given to `mayi run`, or a secret that is not a login given to `mayi fill`. | Fix the command yourself. For a name, `mayi list` shows what exists, and the message suggests a close one. |
| 127 | The program was not found. `mayi` does not look programs up in the working folder or temporary folders, so a tool there (`node_modules/.bin`) needs its path. | Give the path (`./node_modules/.bin/eslint`); the user sees it in the prompt. |

Any other code is the command's own, and so is one of these without such a
`mayi:` line: `curl`, for one, exits with 77 too. Some `mayi:` lines are not
failures: `mayi: asked …`, `mayi: also asked …` and `mayi: waiting for your
devices …` report progress while a request waits, and `mayi: the command was
stopped by the user` comes after a command that ran (rule 5); its code is the
command's own, usually 143. `mayi run --help` and `mayi fill --help` list the
codes too.
