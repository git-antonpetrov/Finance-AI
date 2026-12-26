---
name: secrets
description: Handling Finance AI secrets. Apply when changing .env.example, Git exclusions, logs, release scripts, certificates, 2FA, or test data.
---

# Secrets

Check variable names and fictitious examples in .env.example. Do not show the values of keys, tokens, passwords, or QR codes. When checking storage, use paths, access permissions, git metadata, and the code that reads or writes the file.

Preserve the exclusions for .env, .secrets/, data/, certs/, *.pem, *.key, admin_2fa_qr.html, and .cache/. The LUKS passphrase is entered interactively and is not recorded. The initial administrator password is stored in .secrets/initial_admin_password and does not reach stdout. The 2FA QR code is saved outside the tracked tree or in .secrets.

On the VPS, .env and data/gcp-service-account.json are accessible only to the owner. The setup_env.py script replaces known placeholders and keeps previous non-empty values if they pass the configuration rules. Release scripts, workflows, and errors do not print secrets. Use temporary directories and fictitious materials in tests.
