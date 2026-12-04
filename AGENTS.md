# Translator development

- Keep user communication concise. Product text and logs are short English.
- Read README.md and go.mod before editing. Inspect targeted files, not entire logs.
- Never commit credentials, private client bundles, real profiles, server passwords,
  generated payload archives, logs or build caches. Only public installers in
  packages/v*/ are version controlled at the user's request; never add pairing bundles.
- Keep transport credentials separate from the VLESS/Xray UUID.
- Preserve a working binary before transport changes. Local tests do not establish
  performance or stability on the user's actual network.
- Run go test ./... and go vet ./... for transport changes. Test closure, loss,
  integrity and bounded memory/disk behavior when relevant.
- Build with Build.ps1. The setup payload is generated, not version controlled.
- Do not change PC routes, VPN-client settings, global firewall policy or global
  journal policy. Firewall rules must be scoped and cleaned on exit/crash.
- Do not deploy, rekey a live server or publish a repository/release without the
  user's instruction. Use isolated temporary state for package verification.
