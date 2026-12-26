---
name: desktop-client
description: Changes to the Avalonia shell, the local Python sidecar, IPC, and packaging of the Finance AI workstation.
---

# Administrator workstation

The Avalonia shell is in `src/admin/client/frontend/desktop`, the local Python API is in `src/admin/client/backend`, and the build scripts are in `src/admin/client/scripts`. `src/admin/client/README.md` describes building and verification.

Perform operations through the existing local transport. Preserve binding to 127.0.0.1, passing the port from the child process, and the X-Local-Secret check on the Python side. The secret is valid only for the duration of a launch. Tokens and OCR settings stay in the sidecar. Check process termination when the window is closed, loading, a successful response, and a failure. Do not expose secrets in messages or logs.

For the Avalonia shell, run `dotnet build src/admin/client/frontend/desktop/FinancialAdmin.csproj -c Release` and `dotnet test tests/desktop/FinancialAdmin.Tests.csproj -c Release`. Also check transport changes with the built Python sidecar.
