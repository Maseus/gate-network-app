# Sample WireGuard configs

For trying the add-route dialog (roadmap 5.1). **The keys are the public examples from the wg(8) man page**:
these files can't connect to anything. Never put a real config here.

- `proton-like.conf`: the shape Proton and Mullvad hand out. Imports cleanly.
- `ipv4-only.conf`: no `::/0`, plus a `PostUp` script. Imports with notes.
- `broken.conf`: a typo'd key. Refused, naming the line.
