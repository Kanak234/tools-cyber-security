# Cyber Security Tools

A small collection of standalone desktop security/utility tools, each a single
Python file with a CustomTkinter or Tkinter GUI. They are independent — run
whichever one you need.

| File | What it is |
|---|---|
| `kns_scanner.py` — see also the dedicated **network-scanning-tool** repo | TCP port scanner |
| `wifi_block.py` | Wi-Fi device blocker, modern CustomTkinter GUI |
| `call_history.py` | Call-history viewer/exporter (CSV), CustomTkinter GUI |
| `link_history.py` | "Link Inspector PRO" — URL/link inspection tool |
| `insta_like.py` | Instagram GUI tool (wraps a crawler/liker) |
| `mobi.py` | Mobile-related utility |

## Run

Each tool runs on its own:

```bash
python3 wifi_block.py
python3 call_history.py
# …etc
```

## Requires

- Python 3
- `customtkinter` for the modern-GUI tools:

```bash
pip install customtkinter
```

Some tools shell out to system utilities (e.g. network commands) and expect a
Linux environment.

## Scope and ethics

These operate on networks and accounts. Use them only against systems and
accounts you own or are explicitly authorised to act on. Blocking devices,
scanning networks, or automating a social account against others' property may
be illegal.

## Status

Each script is a self-contained working tool. There is no shared package,
installer, or test suite — they are independent utilities collected in one repo.
