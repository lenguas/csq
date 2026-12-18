# csq-socks for macOS

This branch adds a native IPv4 tunnel for Apple Silicon Macs running macOS 13 or later. It uses sealed csqtt 2.5/2.6 server links and VK Calls. The Mac port does not implement SOCKS mode or legacy 2.0/2.1 links.

## Build on your Mac

Install Xcode Command Line Tools (`xcode-select --install`), Go 1.24.4 or later, and Rust 1.97.1 or later with Cargo. Use a regular account with administrator access. The build needs internet access for the pinned engine source and dependencies.

```sh
git clone --branch macos https://github.com/lenguas/csq.git
cd csq
bash mac/build-mac.sh
cd mac/rebuilt
```

If you already cloned the repository, run the last two commands from its root. The script applies both patches, runs the Go race tests, compiles both executables and verifies checksums and ad hoc signatures. Keep the files in `mac/rebuilt/` together. Your server link and VK sign-in are separate from the source.

## First connection

1. Disconnect other VPNs and use Wi-Fi or Ethernet. Have your sealed server link and your VK account ready.
2. Review [Start.command](Start.command) and run `bash Start.command` from `mac/rebuilt/` as your regular user. The script verifies the binaries, clears extended attributes including quarantine, sets execute permissions, and requests administrator privileges for networking. These locally built binaries are ad hoc signed and unnotarized.
3. Paste the server link into the hidden prompt. Review the broad VK permissions in your browser. If you approve, paste the final redirect URL containing `#access_token=` only into the hidden VK prompt. Never share the link or redirect.
4. Check the HTTPS and DNS results and confirm packets return. Once you see “CSQ running in background”, you can close Terminal. Double-click Stop.command to disconnect.

## Daily use and recovery

The build creates `csq-socks` as a local shortcut to `csq-mac`. From `mac/rebuilt/`, use `./csq-socks tun` to connect in the background. Login prompts and startup diagnostics stay in Terminal until the launcher exits. Closing Terminal after the background message leaves the VPN running. For a session that ends with Control-C, use `./csq-socks tun --foreground`.

| Task | In mac/rebuilt |
|---|---|
| Connect with startup diagnostics | Double-click Start.command or run `./csq-mac tun` |
| Disconnect | Double-click Stop.command or run `./csq-mac down` |
| Show tunnel settings | Double-click Status.command or run `./csq-mac status` |
| Stay in Terminal and disconnect with Control-C | `./csq-mac tun --foreground` |
| Disconnect automatically if no IPv4 replies arrive during checks | Double-click Diagnose.command (foreground) |
| Replace the server link and VK login without connecting | `./csq-mac` without sudo |
| Keep the link and provide a fresh VK token manually | `bash Start.command tun --manual` |
| Remove a leftover CSQ resolver after a forced exit | `bash Start.command cleanup` while disconnected |

To run `csq-socks` from any directory, run the following once from the folder containing the built binaries. Keep that folder in place and make sure `~/.local/bin` is on your PATH.

```sh
mkdir -p "$HOME/.local/bin"
ln -s "$PWD/csq-mac" "$HOME/.local/bin/csq-socks"
```

Run `csq-socks tun`, `csq-socks status` or `csq-socks down`. Network commands request administrator access when needed. The background session ends on disconnect or reboot. Startup diagnostics describe connectivity at launch. The status command reports the active session without running new probes.

The launcher stores one profile under **CSQ Mac VPN** in the user's login Keychain. A normal connection saves after the server sends its configuration. Running `./csq-mac` alone saves immediately after validating the input format. If Keychain access fails, the launcher warns you and uses session-only credentials. To uninstall, disconnect, remove the folder and delete the CSQ Mac VPN item in Keychain Access if you want to forget the profile.

If VK does not open, use the authorization address printed in Terminal. If VK returns `silent_token`, the launcher retries once. Type `open` at the hidden VK prompt to reopen authorization. The final address must contain `access_token` and `expires_in=0`. The VK token grants broad account access.

## Verify connectivity

The console checks DNS before and after installing routes, then tests HTTPS to 1.1.1.1 and example.com, VPN DNS and macOS DNS. Normal sessions stay open after failed checks. A route installation message alone does not confirm connectivity. Check that both HTTPS requests and both DNS tests succeed and the incoming packet count is positive. Check your public exit IP and DNS separately before relying on the connection for privacy.

If no packets return, disconnect and run Diagnose.command with other VPNs off. Compare the before and after DNS results, physical relay route counts and active worker counts. The aggregate console output does not include your VK token. Share only the diagnostics, never the login address or server link.

## Limitations

There is no kill switch. Normal networking can resume when the tunnel stops. The client adds two IPv4 /1 routes. It attempts to drop IPv6 using two IPv6 /1 routes. More specific routes, local networks, interface-bound apps and scoped DNS can bypass these settings. The first server DNS address is used with 1.1.1.1 as a fallback when absent. The engine's own DNS, VK and relay connections use the physical interface. Reconnect after sleep or a network change. This is a command-line port with no automatic startup.

## Source and licenses

Based on [SanityProtocol/csq-socks 1.1.3](https://github.com/SanityProtocol/csq-socks/tree/a63a8fcf716a943283898637c10cb7a0598132b2) and [Afteroid/csqttr](https://github.com/Afteroid/csqttr/tree/84187d681b609915b9840d4fa083e21960849292) with the upstream client-2.5.3 patch and darwin.patch. The launcher uses the upstream Go link parser. The Mac patch uses the engine's loopback UDP transport and binds relay, DNS and HTTP sockets to the physical interface.

The upstream [MIT license](../LICENSE) covers the csq-socks scripts. The Rust engine and its patches are for noncommercial use under [PolyForm Noncommercial 1.0.0](../LICENSE-csqtt). See [NOTICE](../NOTICE) for upstream attribution. Required Notice: Copyright 2026 amurcanov. Commercial use of CSQTT requires a separate written license from the licensor. Redistributions and derivative works must retain attribution to the original CSQTT project and these notices.
