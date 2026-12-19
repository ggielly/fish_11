# FiSH-11 mIRC integration test harness

Runs the real mIRC script against real mIRC 7.82 clients, with the DLL built
from this repository.

## Requirements

- Windows with a 32-bit mIRC 7.82 portable installation (two copies)
- Python 3 (local IRC server)
- Rust toolchain (i686-pc-windows-msvc target)

## Files

- `ircd.py` - minimal local IRC server (channels, NOTICE/PRIVMSG/TOPIC, log in `ircd.log`)
- `selftest.mrc` / `selftest_fcep2.mrc` - mIRC test scripts loaded at client startup
- `setup-clients.ps1` - copies DLL/script into the client dirs and configures `mirc.ini`
- `run-tests.ps1` - generic runner (starts the IRC server if needed, launches both clients, waits for the `EXIT` markers, prints the logs)
- `run-fcep2-tests.ps1` - FCEP-2 wrapper

## Usage

```
powershell -File testenv\run-fcep2-tests.ps1
```

By default the runner uses `C:\src\_mirc782` and `C:\src\_mirc782_clone`.
To leave those installations alone, copy them elsewhere first and pass the
copies:

```
-ClientsDirs @("$env:TEMP\fish11-mirc-test\mircA", "$env:TEMP\fish11-mirc-test\mircA_clone")
```

The `-ClientDirs` entries must be isolated mIRC directories; the runner stops
only mIRC processes started from those directories.

## Results

The FCEP-2 suite contains 16 local checks per client plus a two-client MLS
end-to-end scenario. Latest run: 0 failures, MLS application message decrypted
on the second client.
