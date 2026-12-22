# csq-socks for macOS

This branch adds a native IPv4 tunnel for Apple Silicon Macs running macOS 13 or later. It uses sealed csqtt 2.5/2.6 server links and VK Calls. The Mac port does not implement SOCKS mode or legacy 2.0/2.1 links.

## Install for all users

Use a regular administrator account on an Apple Silicon Mac. Install the Xcode Command Line Tools with `xcode-select --install` if needed. Install [Go](https://go.dev/dl/) 1.24.4 or later and [Rust with Cargo](https://rustup.rs/) 1.97.1 or later. Open a new Terminal and check that `go version` and `cargo --version` work. The build downloads a pinned engine revision and its dependencies.

```sh
git clone --branch macos https://github.com/lenguas/csq.git
cd csq
bash mac/install.sh
csq-socks --help
```

If you already have this branch, start with `bash mac/install.sh` from the repository root. Run it without sudo. It builds both binaries, runs the Go race tests, verifies checksums and ad hoc signatures, then requests administrator access to install the files. Installation does not start the VPN.

The installer copies the launcher and engine into `/usr/local/libexec/csq-socks/` and links `/usr/local/bin/csq-socks` to the installed launcher. You can move or remove the checkout afterward. Run `command -v csq-socks` to check which copy your shell uses. If you have an older shortcut in `~/.local/bin`, inspect it with `ls -l ~/.local/bin/csq-socks` and remove it only if it is obsolete. If necessary add `export PATH="/usr/local/bin:$PATH"` to `~/.zprofile` and open a new Terminal.

### Build and install separately

For a staged installation, run these from the repository root. The installer tests use a temporary home directory and leave the installed copy alone.

```sh
bash mac/build-mac.sh
bash mac/install_test.sh
bash mac/install.sh --no-build
/usr/local/bin/csq-socks --help
```

The build also creates the Finder shortcuts in `mac/rebuilt/`. Keep that folder together if you use them. For a command available only to your account, use `bash mac/install.sh --user` or `bash mac/install.sh --user --no-build` after building. Make sure `$HOME/.local/bin` is on your PATH. Both installation modes require administrator access when changing network settings.

## First connection

1. Disconnect other VPNs and use Wi-Fi or Ethernet. Have your sealed server link and VK account ready.
2. Run `csq-socks tun` as your regular user. Enter your Mac administrator password when prompted. Alternatively, open `mac/rebuilt/Start.command` in Finder. This shortcut verifies the local binaries, removes extended attributes including quarantine and sets execute permissions. Use only a build you trust.
3. Paste your server link at the hidden prompt. Review the broad VK permissions in the browser. If you approve, paste the final redirect URL containing `#access_token=` only at the VK prompt. Keep the link and redirect private.
4. Check the HTTPS and DNS results and confirm packets return. After “CSQ running in background” you can close Terminal. The session ends on disconnect or reboot.

## Daily use and recovery

| Task | Terminal | Finder in `mac/rebuilt/` |
|---|---|---|
| Connect with startup diagnostics | `csq-socks tun` | Start.command |
| Disconnect | `csq-socks down` | Stop.command |
| Show session settings without new probes | `csq-socks status` | Status.command |
| Stay in Terminal until Control-C | `csq-socks tun --foreground` | |
| Disconnect if diagnostics get no IPv4 replies | `csq-socks tun --diagnose` | Diagnose.command |
| Replace the saved link and VK login | `csq-socks` without sudo | |
| Supply a new VK token manually | `csq-socks tun --manual` | |
| Remove leftover DNS settings while disconnected | `csq-socks cleanup` | |

The launcher stores one profile under **CSQ Mac VPN** in each user's login Keychain. A normal connection saves after the server sends its configuration. Running `csq-socks` alone saves after validating the input format. If Keychain access fails, the launcher warns you and uses session-only credentials.

If VK does not open, use the authorization address printed in Terminal. If VK returns `silent_token`, the launcher retries once. Type `open` at the hidden VK prompt to reopen authorization. The final address must contain `access_token` and `expires_in=0`. The VK token grants broad account access.

## Automatic recovery

Normal `tun` sessions, including Start.command and `--foreground`, recover automatically once the tunnel is established. Use `csq-socks status` to see the current phase and retry count. Use `csq-socks down` to cancel recovery and restore normal routing. The initial connection still reports setup failures. Explicit `--diagnose` sessions stop on failure so you can inspect the console.

- After sleep, the launcher checks for wake once a second using macOS clocks. It refreshes relay routes and sends up to three tunnel DNS probes two seconds apart. Fresh incoming IPv4 traffic keeps the current engine running. If there are no replies after the six-second check, automatic reconnection starts. Engine shutdown, Wi-Fi availability and the new handshake can add time. Use `csq-socks tun --debug` to record wake events and probe outcomes.
- The engine handles individual relay retries and keepalives. The launcher checks the physical interface, IPv4 address and gateway every 10 seconds. Two consecutive changes from the original path trigger reconnection. Every 30 seconds it checks the IPv4 split routes and refreshes the list of active UDP relays.
- The launcher checks packet counters every three seconds. If traffic goes out without replies, workers disappear or engine statistics go stale, it sends three tunnel DNS probes for `example.com` at three-second intervals. A silent engine or zero workers can trigger a restart after about 12 seconds without replies. With live workers, the launcher allows about 30 seconds for relay repair and sends a final verification probe around 24 seconds. Returning IPv4 traffic cancels the restart. Healthy idle sessions send no extra probes.
- Relay warnings trigger an early scan for new relay addresses. During a stall the launcher refreshes relay routes about every three seconds. The usual 10-second network checks and 30-second route maintenance continue independently.
- After an engine exit, session change or sustained outage, the launcher retries after 1, 2, 4, 8, 16 and then 30 seconds between attempts. Two minutes on an established session reset the delay. The launcher reuses the current credentials. Explicit authentication or protocol rejection ends the session. Run `csq-socks` to replace expired credentials.
- The launcher keeps the existing tunnel and DNS settings during ordinary engine replacement when possible. Traffic can pause and open connections may need to be reopened. A changed tunnel address or DNS configuration can require a new interface. There is no kill switch.

During an engine restart, the old tunnel can block the physical interface from reaching DNS and the VK login service. When the physical route checks fail, the launcher temporarily adds interface-scoped IPv4 routes for setup. Other applications explicitly bound to that physical interface can also use those routes during the handshake. The launcher checks that ordinary lookups still select the tunnel, then removes its temporary routes once it has pinned the active relays or setup fails.

## Debug a dropped connection

If connected, run `csq-socks down` and wait for the session to stop. Start a new background session with logging enabled.

```sh
csq-socks tun --debug
```

You can also run `bash Start.command tun --debug` in `mac/rebuilt/`. Wait for the background message before closing Terminal. Automatic recovery stays enabled. After a drop, note the time and run these commands before restarting the VPN.

```sh
csq-socks status
csq-socks logs
```

The second command prints up to 200 lines from the current log. To watch live, use `sudo tail -F /var/log/csq-mac/debug.log`. Control-C stops the viewer. To save an excerpt, run `csq-socks logs > "$HOME/Desktop/csq-debug.txt"`.

Look for `bootstrap` lines showing whether the physical path became usable and `fatal setup` lines identifying the failed step when the engine reports it. The log includes timestamped connection phases, engine warnings, DNS and HTTPS check results, relay counts, 10-second health samples and retry delays. It excludes raw engine output, credentials and packet contents. Review timestamps, interface names and traffic counts before sharing. The root-only log rotates at 2 MiB and retains one backup called `debug.log.1`. Administrators can read logs from previous debug sessions on the same Mac. Normal `csq-socks tun` leaves logging off and preserves existing logs.

## Verify connectivity

The console checks DNS before and after installing routes, then tests HTTPS to 1.1.1.1 and example.com, VPN DNS and macOS DNS. Normal sessions stay open after failed checks. A route installation message alone does not confirm connectivity. Check that both HTTPS requests and both DNS tests succeed and the incoming packet count is positive. Check your public exit IP and DNS separately before relying on the connection for privacy.

If no packets return, disconnect and run Diagnose.command with other VPNs off. Compare the before and after DNS results, physical relay route counts and active worker counts. The aggregate console output does not include your VK token. Share only the diagnostics, never the login address or server link.

## Update or uninstall

Disconnect with `csq-socks down` before updating or removing the client. To update, run `git pull --ff-only` on the `macos` branch and repeat the same installation command.

To remove the system-wide installation, verify that the shortcut points to the installed launcher, then run the following.

```sh
sudo rm /usr/local/bin/csq-socks
sudo rm /usr/local/libexec/csq-socks/{csq-mac,client-2.5.3}
sudo rmdir /usr/local/libexec/csq-socks
```

For a per-user installation use `$HOME/.local` in place of `/usr/local` and omit sudo. Delete **CSQ Mac VPN** in Keychain Access if you also want to forget your saved profile.

## Limitations

There is no kill switch. Normal networking can resume when the tunnel stops. The client adds two IPv4 /1 routes. It attempts to drop IPv6 using two IPv6 /1 routes. More specific routes, local networks, interface-bound apps and scoped DNS can bypass these settings. The first server DNS address is used with 1.1.1.1 as a fallback when absent. The engine's own DNS, VK and relay connections use the physical interface. After sleep or a network change, check recovery with `csq-socks status`. This is a command-line port with no automatic startup.

## Source and licenses

Based on [SanityProtocol/csq-socks 1.1.3](https://github.com/SanityProtocol/csq-socks/tree/a63a8fcf716a943283898637c10cb7a0598132b2) and [Afteroid/csqttr](https://github.com/Afteroid/csqttr/tree/84187d681b609915b9840d4fa083e21960849292) with the upstream client-2.5.3 patch and darwin.patch. The launcher uses the upstream Go link parser. The Mac patch uses the engine's loopback UDP transport and binds relay, DNS and HTTP sockets to the physical interface.

The upstream [MIT license](../LICENSE) covers the csq-socks scripts. The Rust engine and its patches are for noncommercial use under [PolyForm Noncommercial 1.0.0](../LICENSE-csqtt). See [NOTICE](../NOTICE) for upstream attribution. Required Notice: Copyright 2026 amurcanov. Commercial use of CSQTT requires a separate written license from the licensor. Redistributions and derivative works must retain attribution to the original CSQTT project and these notices.
