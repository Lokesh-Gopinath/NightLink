# Debug logging

Set `RUST_LOG` before starting NightLink to enable tracing output.

Windows PowerShell:

```powershell
$env:RUST_LOG = "debug"
.\nite-CLi.exe
```

For more detailed output, use `trace`. Avoid sharing logs publicly without
reviewing them first; diagnostic output can reveal connection and system
details. Never include passphrases or private configuration data in a bug
report.
