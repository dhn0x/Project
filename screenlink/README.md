# SuperPower ScreenLink

Lets Claude Code or Codex work on a client's computer through the **Teams remote-control window on the engineer's PC**. Nothing is installed on the client. Windows only.

It reads the screen with the Windows OCR engine **on this PC** and returns **text**, which is much faster than screenshot-based computer use. It types commands as real key presses. `run("command")` types the command, waits until the screen settles and returns only the new output: about 2–5 s per command.

## Setup (once per engineer PC)

```
go build -o dist\screenlink.exe .\screenlink
```

Claude Code:

```
claude mcp add screenlink -- C:\superpower\dist\screenlink.exe
```

Codex (`%USERPROFILE%\.codex\config.toml`):

```toml
[mcp_servers.screenlink]
command = 'C:\superpower\dist\screenlink.exe'
```

## In a meeting

1. Tell the client an AI assistant is helping. The client shares their screen and gives you control in Teams.
2. If you can, open a terminal (PowerShell or SSH) on their screen, make it big (font about 14–16 pt) and click into it.
3. Ask the AI something like: *"Use screenlink: attach to the Teams window and check why the FortiSIEM collector is down."*

To check which windows it can see, run `screenlink windows`.

## Tools

- `list_windows`: find the window to work on.
- `attach`: lock onto that window.
- `status`: what it is attached to, whether it is stopped, and where the log is.
- `read`: OCR the window as text. `boxes` adds the position of each line; `changes_only` returns only new lines.
- `look`: a small image, only for charts and icons.
- `run`: type a command, wait for it to finish, return the output.
- `wait`: wait until a long job finishes, then read the screen.
- `type`, `keys`, `click` (by text or x,y), `scroll`.

## Before you start (tell the client)

While you have control, the client must **not use their mouse or keyboard**, including on their other display. Teams sends our keys to whatever window they are using.

## Safety

- **Ctrl+Alt+Q** stops it immediately. Only the engineer can press it again to allow the AI to continue; the AI cannot press it.
- **Multi-monitor clients:** Teams sends our keys to whatever window has focus on the client's PC, which can be on a display that isn't shared. So ScreenLink:
  - clicks into the client's terminal on the shared screen before every command (the AI must click there once first);
  - types the command **without Enter**, checks that it appeared on the shared screen, and **only then presses Enter**. If it isn't visible, it stops ("SAFETY STOP") and nothing runs.
- It acts only while the attached window is in front. If someone clicks elsewhere, typing stops.
- **Risky commands** (delete, stop or restart a service, reboot, kill, firewall, users, uninstall and so on) show a Yes/No box to the engineer.
- It **refuses to type at a password prompt**. The engineer or client types passwords.
- A banner at the bottom of the screen shows that the AI is working and how to stop it.
- Every action is logged with the engineer's Windows name to `%LOCALAPPDATA%\SuperPower\ScreenLink\logs\<date>.jsonl`. Text typed with `type` is not logged, only its length.

## Limits

- OCR can confuse `0`/`O` and `1`/`l`/`|`, so check exact values.
- It reads only what is visible. Keep output short with `| tail -n 40`, `grep` or `Select-Object -Last 40`.
- Fancy terminal prompts with icons read badly. Plain prompts on client servers read well.
- Teams does not pass the clipboard through, and a frozen share stops it until the picture updates.
