# ssh-key-audit

One small read-only Bash script for Linux and macOS. It checks the `~/.ssh`
folder of one user and the SSH server configuration, and writes a plain-text
report. Each finding has a severity and a fix command that you can copy.

    ./ssh-key-audit.sh [--ssh-dir DIR] [--sshd-config FILE] [--output FILE] [--skip-sshd] [--min-rsa-bits N]

The script changes no file, permission or setting. It never prints private key
contents or passphrases. An output file is written with mode 0600. See
`runbook.txt`. The fixture public keys are test keys. The tests make the private test keys at run time.

Tests: `bats tests/fixture.bats` (synthetic fixtures only). Needs `python3`
to read the key type and size from public keys.

Licence: MIT.
