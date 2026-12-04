Translator for Windows

Install Translator Setup as administrator. The installer creates a Start menu
entry and an Apps & Features uninstall entry. No automatic startup is enabled.

Start Translator and import the PRIVATE client-bundle.zip exported by your
server. Enter its file path at the first launch. Do not upload this bundle to Git.

Configuration: C:\ProgramData\Translator\client.json
Credentials:   C:\ProgramData\Translator\credentials
Logs/state:    C:\ProgramData\Translator\data

Edit the JSON as administrator while Translator is stopped. A different server
requires its own matching credentials, not just a changed IP address.
The interface defaults to Ethernet. Add another local application's absolute
EXE path to allowed_apps if a restrictive outbound policy requires it.

Use the local VLESS profile supplied separately by your Xray/3x-ui server,
with host localhost and port 10080. Translator does not capture other profiles
and does not change Windows routes or INCY settings.

Console keys: D details, N/P port pages, Q or Ctrl+C stop.
Speed is delivered application traffic; wire totals are shown in details.
The panel retains at most 128 short events. client.log and two backups each
have a fixed size, default 2 MiB (6 MiB total). Logs do not grow with uptime.
The port quarantine is separately compacted and must not be deleted to
force reuse. A hidden cleanup guard removes only this run's firewall rules
after a crash or console close. It creates no additional visible window.

The program needs UAC for scoped firewall rules. Uninstall retains your
configuration and private credentials. Unsigned local builds have no
Authenticode signature. Do not bypass an organization's security policy.
