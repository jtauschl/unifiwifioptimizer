# UniFi WiFi Optimizer

> RF tuning and WLAN baseline review for UniFi access points — transmit power, roaming, and minimum RSSI recommendations derived from AP-to-AP neighbor scans.

<p align="center">
  <img src="https://raw.githubusercontent.com/jtauschl/unifiwifioptimizer/main/docs/img/UniFiWiFiOptimizer.png" alt="UniFi WiFi Optimizer – RF tuning tool for UniFi access points" width="600">
</p>

`UniFi WiFi Optimizer` is a command-line tool for post-placement UniFi WLAN review and RF tuning.
It reads radio configuration and WLAN settings from the UniFi Network API, compares them against shipped WLAN profiles, collects AP-to-AP neighbor scan data via SSH, and generates recommendations for:

- profile-based WLAN best practices for Standard, Compat, IoT, and Hotspot profiles, including a Handoff Suggestions (802.11v) compliance check
- access point settings: `Transmit Power`, `Minimum RSSI`
- channel plan checks: overlap, co-channel contention, reuse feasibility

The tool **never changes a setting** on the controller or on an access point; you apply every recommendation yourself in UniFi Network. A scan takes each radio off-channel briefly, so clients on it lose service for that time, and with `scan_interface_toggle` it raises and lowers the scan interface of a radio.

The shipped profiles are recommendations with an evidence tier per setting (standard, vendor, practice) for everyday WLANs, WLANs for older or stationary clients, 2.4 GHz-only IoT WLANs and public hotspots; see [docs/PROFILES.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/docs/PROFILES.md).

AP recommendations are derived from AP-to-AP neighbor scan RSSI against a cell edge of `noise floor + required SNR` (default −92 dBm + 25 dB = −67 dBm), adjusted for the configured RF environment such as open space, office, or obstructed layouts. The Handoff Suggestions (802.11v) threshold is computed per WLAN from that corridor and aggregated across the access points that broadcast the WLAN: the access point with the weakest coverage sets the target, held inside the range the controller accepts. (Before Network Application 10.4.57 the controller called this setting Roaming Assistant.)

AP-level recommendations (TX power, Minimum RSSI) are radio-scoped in UniFi and are not derived from the WLAN profile assigned to an SSID; Handoff Suggestions (802.11v) is WLAN-scoped and appears as a profile compliance check instead.

For the full RF derivation, see [docs/ALGORITHM.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/docs/ALGORITHM.md).

## Requirements

- Python 3.11 or newer on the machine that runs the tool; for a neighbor scan (`run` with a scanning site) also OpenSSH 8.4 or newer (`ssh`, and `ssh-keyscan` for the host-key check), and `ssh-keyscan` for `trust-host-keys`. No other tool is needed.
- A **UniFi OS gateway** (for example a UDM or Cloud Gateway) running UniFi Network Application **10.x** or **11.x**. The tool is verified against 10.6.106 and 11.0.99: the controller-side read (`run --no-scan`) completes without field problems and the neighbor scan runs, on 11.0.99 with U6 Lite firmware 6.7.57 and U7 Lite firmware 8.8.14; the one known exception is the 5 GHz scan of a U6 Lite after the controller's quick scan (see below). It does not check the version: a setting the controller does not send is reported as `incomplete` instead of being compared with an assumed default. A self-hosted standalone Network Application without UniFi OS is not supported in this release.
- A UniFi Network API key of an account with the **full Administrator role**: `ssh.auth: controller` reads the controller-managed SSH credentials through that key, which a View Only account cannot read.
- UniFi access points managed by that application, with `Device SSH Authentication` enabled. Firmware `6.7.x` or later (U6 series) / `8.0.x` or later (U7 series) for the SSH neighbor scan.

## Tested Hardware

| Model | API | SSH Neighbor Scan | Notes |
|---|---|---|---|
| U6 Lite | ✅ | ✅ | Dedicated scan interfaces (`apcli0`/`apclii0`); keeps them down at rest, so set `ssh.scan_interface_toggle: true` |
| U7 Lite | ✅ | ✅ | AP interfaces (`wifi0ap0`/`wifi1ap1`) via `SET_SCAN_DWELL` (Qualcomm) |

Models in the same UniFi firmware family share the same kernel and driver architecture and are expected to be compatible:

- **U6 family** (firmware 6.x, MediaTek): U6 Lite, U6-LR, U6+, UAP-nanoHD, IW-HD, FlexHD, BeaconHD
- **U7 family** (firmware 8.x, Qualcomm): U7 Lite, U7 Outdoor, U7 In-Wall, U7 Pro, U7 Pro Wall, U7 Pro Max, U7 Pro Outdoor, U7 Pro XG, U7 Pro XG-Wall, U7 Pro XGS, E7, E7-Campus, E7-Audience

On a U6 Lite with firmware 6.7.31, 6.7.57 or 6.7.58 the controller's quick scan (seen nightly at 03:00 controller time) can leave the 5 GHz neighbor scan empty, and restarting the access point restored it in the measured cases; the report names it when that scan is empty. An off-channel scan interrupts service on the scanning access point for the duration of the scan. Radios on 6 GHz are recognized as their own band and reported as not evaluated; U7 Pro, E7, and other models with a 6 GHz radio are analyzed on 2.4 GHz and 5 GHz.

## Install

```bash
uv tool install unifiwifioptimizer
```

or

```bash
pipx install unifiwifioptimizer
```

Check the installation with `unifiwifioptimizer --version`. Upgrade with `uv tool upgrade unifiwifioptimizer` (or `pipx upgrade unifiwifioptimizer`) and remove with `uv tool uninstall unifiwifioptimizer` (or `pipx uninstall unifiwifioptimizer`). To check that a downloaded file was built by this repository's release workflow, see [SECURITY.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/SECURITY.md#release-verification).

## Upgrading from 0.4.x

0.5.0 is a rewrite. The Bash tool, `install.sh` and the Ruby dependency are gone, and several defaults became safer. The command line is subcommand-based now: the analysis is `unifiwifioptimizer run` (a bare call no longer runs it), and `--sites`, `--site` and `--config` became `sites`, `site` and `config`; update scripts and cron entries. What changed and why is in [docs/MIGRATION.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/docs/MIGRATION.md). Do the steps in this order — the 0.4.x uninstaller deletes `~/.local/share/unifiwifioptimizer`, where an installed 0.4.x keeps its `config.yaml` and `profiles.yaml`:

1. **Move your configuration** to the new location and keep it private:

   ```bash
   mkdir -p ~/.config/unifiwifioptimizer
   mv ~/.local/share/unifiwifioptimizer/config.yaml ~/.config/unifiwifioptimizer/config.yaml
   chmod 600 ~/.config/unifiwifioptimizer/config.yaml
   ```

   (With `XDG_CONFIG_HOME` set, use `$XDG_CONFIG_HOME/unifiwifioptimizer/` instead; the notice 0.5.0 prints names the exact target.)

   If you ran 0.4.x from a git clone instead, your `config.yaml` (and an edited `profiles.yaml`) is in the clone: move it the same way, because 0.5.0 never looks in the working directory. If you edited `profiles.yaml`, copy it next to the new `config.yaml` as well and port it to the new schema: `group_rekey` is `group_rekey_s`, `security_protocols` and `pmf` are lists of accepted values, and every profile must set `roaming_assistant` and `band_steering`. A profile in your file replaces the shipped one whole, so starting from `unifiwifioptimizer config --profiles` and re-applying your edits is simplest. As long as the new location holds no file, 0.5.0 still reads `~/.local/share/unifiwifioptimizer/config.yaml` and says so; until you `chmod 600` it, every command that reads it stops with exit code 3. A `profiles.yaml` in that directory is never read.
2. **Remove 0.4.x**: run `unifiwifioptimizer-uninstall`, or delete `~/.local/bin/unifiwifioptimizer` and `~/.local/bin/unifiwifioptimizer-uninstall` yourself. `uv tool install` and `pipx` do not overwrite a command they did not create.
3. **Install 0.5.0** as described above.
4. **Adjust the configuration**:
   - A site with `ssh.user` but no `ssh.password` is an error now, and it makes every command that reads the file fail with exit code 3. Fix this first: add `auth: key` (your key or agent) or `auth: controller` (the controller-managed credentials). `user` plus `password` keeps working as password login.
   - A controller with a self-signed certificate now fails with exit code 4. Run `unifiwifioptimizer controller-fingerprint --url <controller url>`, compare the result with the controller's certificate view, and set `controller.cert_fingerprint` (or `controller.ca_cert`).
   - The `ROAM_OFFSET_DB`, `ROAM_MARGIN_DB`, `ROAM_FLOOR` and `ROAM_CEILING` environment variables are replaced by `rf.roam_offset_db`, `rf.roam_margin_db`, `rf.roam_floor_dbm` and `rf.roam_ceiling_dbm`. The floor and ceiling defaults moved from −78/−67 dBm to −75/−65 dBm, and both now bound the client-side trigger before it is converted to the uplink value UniFi applies ([docs/ALGORITHM.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/docs/ALGORITHM.md) §7), so re-derive a value you had tuned instead of copying it. See [Configuration](https://github.com/jtauschl/unifiwifioptimizer#configuration).
   - Boolean values in YAML are `true` and `false` only; `yes`, `no`, `on` and `off` are plain strings.
   - A U6 Lite needs `ssh.scan_interface_toggle: true`; the toggle is off by default now.
5. **Host keys**: in a terminal, `run` asks before the first scan whether to store the key of an access point it does not know or whose key changed. For a run without a terminal, store the keys beforehand with `unifiwifioptimizer trust-host-keys --site <site-id>`. A scan itself refuses an access point whose key it does not know.

## Workflow

For a complete step-by-step example, see [docs/WALKTHROUGH.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/docs/WALKTHROUGH.md).

1. In the UniFi Network Application (web UI), enable `Device SSH Authentication` and create a UniFi Network API key for an account with the full Administrator role.
2. If the controller has its factory certificate, get the fingerprint first and compare it with the controller's certificate view:

   ```bash
   unifiwifioptimizer controller-fingerprint --url https://unifi.example.com
   ```

   Then create the configuration file. `init` asks for the controller URL, the API key and the certificate fingerprint (empty for a certificate that chains to a public root), and writes `~/.config/unifiwifioptimizer/config.yaml` with mode `0600`. It never overwrites an existing file. Its questions go to stderr; when stdin is not a terminal, it reads the three answers from stdin, one per line, without asking:

   ```bash
   unifiwifioptimizer init
   ```

3. Discover the available site IDs:

   ```bash
   unifiwifioptimizer sites
   ```

4. Verify that you selected the correct site:

   ```bash
   unifiwifioptimizer site <site-id>
   ```

5. Generate a site skeleton and append it to the configuration file, below `sites:`:

   ```bash
   unifiwifioptimizer config <site-id> >> ~/.config/unifiwifioptimizer/config.yaml
   ```

6. Complete `environment`, `wlans`, and `neighbors`, then run the controller-side analysis, which needs no SSH access:

   ```bash
   unifiwifioptimizer run --no-scan
   ```

7. Run the full analysis. In a terminal, `run` asks per access point before the first scan whether to store a missing host key or replace a changed one; the question names the site and the access point, the fingerprint and what verified it (your pin, the fingerprint the controller reports, or nothing). A key nothing verifies, and every replace, need the first eight characters of the new key's SHA-256 typed (a replace shows the old and the new key); a question on no basis opens with warning lines that name the access point, its MAC and address and say what a wrong answer hands over. A refusal or a "no" changes nothing and the scan reports that access point as `host key not stored` or `changed host key`. For a run without a terminal (cron, a pipe, a redirected report), store the keys beforehand:

   ```bash
   unifiwifioptimizer trust-host-keys --site <site-id>
   unifiwifioptimizer run
   ```

   `trust-host-keys` asks per access point before it stores a key or replaces a different stored one. `--yes` skips the question for a key that matches a configured pin or the fingerprint the controller reports, a replace included; `--accept-unverified` skips it for a new key nothing can verify (trust on first use) and never replaces a stored key. Without a terminal it declines every question it would ask and names the answer to add to the command (`--yes`, or `--ap NAME --accept-unverified`; a changed key on no basis needs a terminal), so only keys covered by `--yes` or `--accept-unverified` are stored; a declined key does not change the exit code. Each result line prints as it happens, so a key stored before an interruption is on the record. A refusal names its reason and the next step on its line (a key that does not match the pin or the controller, a pin that contradicts the controller, a public address, a failed key scan, a store that changed meanwhile). It exits 5 when an access point failed and then prints one closing line on stderr; a name that is not on the controller is reported with its step and exits 0.

8. Establish a channel baseline with Channel AI, or inspect the optional `run --extended` candidate proposal after a scan.
9. Fix per-WLAN profile deviations first.
10. Apply the per-AP RF recommendations that make sense for your site.
11. Re-test with real clients.

## Commands

```text
unifiwifioptimizer [--version] [--config-file PATH] [--dump-api DIR] [--profiles-file PATH] <subcommand>
```

| Subcommand | Purpose |
|---|---|
| `run [--site ID]... [--json] [--details] [--no-scan] [--clients] [--extended] [--known-hosts PATH]` | analyze every configured site (or the listed ones) and print recommendations |
| `sites` | list the sites the controller exposes |
| `site <site>` | show one site's access points and WLANs |
| `config <site>` / `config --profiles` | print a configuration skeleton for a site, or the effective WLAN profiles |
| `init` | create the configuration file from three answers; never overwrites an existing one |
| `controller-fingerprint [--url URL]` | print the controller's TLS certificate fingerprint for pinning |
| `trust-host-keys --site ID [--ap NAME]... [--yes] [--accept-unverified] [--known-hosts PATH]` | record the access points' SSH host keys after verifying them |

Global options go before the subcommand: `--config-file PATH` selects the configuration file, `--profiles-file PATH` your own WLAN profiles, and `--dump-api DIR` writes what was read from each endpoint (models only, secrets masked) into `DIR` for the commands that read the controller; `DIR` must be yours and closed to others (`chmod 700`), or the command stops with exit code 3. Every command the tool prints for you to run starts with the program name and repeats the `--config-file` of the run (and `--known-hosts` on `trust-host-keys`), so pasting it acts on the same files; a path that cannot be printed as typed (not printable, for example with a control character, a backtick, or more than 300 characters once quoted) is printed as an empty value (`--config-file=`) with a note after the command to fill it in; an option that takes a path refuses an empty value with exit code 2 before it reads anything.

### Running the analysis

```bash
unifiwifioptimizer run                    # every configured site: snapshot, neighbor scans, report
unifiwifioptimizer run --site default     # one configured site (repeatable)
unifiwifioptimizer run --no-scan          # controller side only: WLAN checks and the controller's view of every radio
unifiwifioptimizer run --clients          # add the associated clients per radio (signal counts, no identities; scanned radios only)
unifiwifioptimizer run --json             # one JSON document for every site (`schema_version` 1)
unifiwifioptimizer run --extended         # add a bounded, read-only site-wide channel proposal
unifiwifioptimizer run --details          # full WLAN, RF and per-radio evidence
```

`--no-scan` is the natural first run: it needs no SSH access and no stored host keys. A scanning run needs the access points' host keys (the question in a terminal, or `trust-host-keys` first) and OpenSSH 8.4 or newer on the host. In a terminal, a scanning run first checks the host key of each access point it will scan, with one key-type probe for a stored key that still matches and a full key scan for a missing or changed one; an access point that does not answer delays the start by up to a minute. By default scans run site after site and access point after access point (`ssh.scan_concurrency` allows more at once); an access point the controller reports as disconnected is not contacted.

The text report starts with its result, then lists the transmit power of every access point and band in one table, the WLANs with their settings as the controller UI shows them, every access point's radios (channel width, channel, Minimum RSSI), the RF notes and the gaps in the evidence. `--details` prints the complete report, including every neighbor reading and RF assumption. `--json` keeps its schema and is not affected by `--details`. Stderr names each step before it starts (reading the configuration and each site, checking `ssh` and host keys); an interactive terminal also shows scan progress on one updating line, which redirected output leaves out.

`--extended` evaluates 2.4 and 5 GHz channel assignments jointly from the scans already made. It reports the residual own-AP overlap and the data gaps, and says when the evidence is too incomplete to propose channels. The result is a candidate based on AP-to-AP beacon readings, not a throughput or airtime prediction, and it never changes a controller setting. A proposed channel move belongs to the complete site-wide plan: apply the channel assignments, then run the tool again before using power or Minimum RSSI advice on that band. After a transmit-power change, run it again before setting Minimum RSSI from the newly observed effective power. An Auto radio assigned its observed channel must be pinned to that channel to keep a proposed layout. With `--no-scan`, both band plans are reported as unavailable.

Each site report provides the values you use as the basis for your UniFi WLAN and access point configuration:

- **Environment**: the site-wide RF target corridor derived from the configured environment
- **WLAN**: per-SSID profile checks that show which settings already match and which should be corrected, including the Handoff Suggestions (802.11v) target aggregated across the APs broadcasting that WLAN
- **Access Points**: neighbor RSSI (with the reason for every missing reading), overlap or coverage issues, and per-radio recommendations for transmit power and minimum RSSI
- **Adjacency Groups**: group-level diagnostics — missing peer sightings per direction, spectral overlap between adjacent APs, and whether the group can be colored with the channels available

Client counts appear only for radios that receive a Minimum RSSI recommendation: configured neighbors, scanned, not offline and not in DFS wait. `run --no-scan --clients` therefore shows none.

Apply the relevant changes in UniFi Network, run the tool again, and use the updated output to iteratively converge on a better result.

### Exit codes

Part of the public contract; scripts may branch on them.

<!-- exit-codes:start -->
| Code | Meaning | When |
| --- | --- | --- |
| 0 | ok | report printed, nothing missing |
| 1 | unexpected error | anything the tool did not foresee, incl. a controller endpoint that fails |
| 2 | usage | bad command line |
| 3 | configuration | file, key or site problem; the scan password missing; a configured access point name two controller devices share; a host-key store path ssh cannot quote (a default under `XDG_STATE_HOME`, `HOME` or the working directory) — all before the first SSH connection |
| 4 | TLS | the controller connection was refused by the TLS policy |
| 5 | host keys | `run`: a scanning site had no verifiable access point and a host key (not stored, or changed) was the reason; one stderr line per such site names each failure and its step (`unifiwifioptimizer trust-host-keys --site <id>`; for a changed key find out why first); the text report prints the same step (for a key that is not stored without the check: run again in a terminal); after `run` checked the host keys in a terminal, this line and the report's step at any exit code point to the lines above for a key that was refused and name the command for a declined one; a command a step names is complete, with the options of the run (see the global options above). `trust-host-keys`: an access point could not be handled |
| 6 | partial | the report exists, but a finding says what is missing: an access point unparsable, not on the controller or sharing its name with another, a scan that failed, a band that was empty, failed or down; one stderr line per such site names its reasons (`exit 6: site <id>: partial result (…)`), except in a run that exits 5 |
| 7 | environment | `run`: `ssh`, `ssh-keyscan` or the askpass helper missing, or `ssh` not 8.4 or newer (`ssh -V` is checked after the configuration and profiles are read and the sites are chosen, before the scan password check and any controller request, and only when a site scans; `ssh-keyscan` when the host-key check probes an access point, in a terminal run or in `trust-host-keys`; the helper when a scan reaches an access point with a stored key); `trust-host-keys`: `ssh-keyscan` not found; `init`: it could not ask (stdin is a terminal and stderr is not, or the terminal cannot hide the API key) or its input ends before the setup is finished |
| 130 | interrupted | Ctrl-C |
<!-- exit-codes:end -->

Code 5 is narrower than "no access point verified": a site whose every scan timed out is a partial result (6), not a host-key problem.

## Configuration

The configuration file is `$XDG_CONFIG_HOME/unifiwifioptimizer/config.yaml` (usually `~/.config/unifiwifioptimizer/config.yaml`), or the path you give with `--config-file`. The working directory is never searched. The file must be a regular file that only you can read (mode `0600`) in a directory that is not writable by others; the tool refuses anything else. The WLAN profiles ship inside the package (`unifiwifioptimizer config --profiles` prints them); a `profiles.yaml` next to the configuration file in use, or `--profiles-file`, extends or replaces them.

Two environment variables can replace secrets in the file; the tool removes them from its environment as soon as it has read them:

- `UNIFI_API_KEY` — used when `controller.api_key` is not set.
- `UNIFI_SSH_PASSWORD` — used by every site in `auth: password` mode that has no `ssh.password`.

Starter files: [config.minimal.yaml](https://github.com/jtauschl/unifiwifioptimizer/blob/main/config.minimal.yaml) (controller only) and [config.example.yaml](https://github.com/jtauschl/unifiwifioptimizer/blob/main/config.example.yaml) (every key, with defaults and ranges).

```yaml
controller:
  url: https://unifi.example.local
  api_key: ...
  cert_fingerprint: "SHA256:..."

sites:
  default:
    ssh:
      auth: controller

    environment: Residential

    wlans:
      Main: Standard
      IoT: IoT
      Guest: Hotspot

    neighbors:
      AP1: [AP2, AP4]
      AP2: [AP1, AP3, AP4, AP5]
      AP3: [AP2, AP5]
      AP4: [AP1, AP2, AP5]
      AP5: [AP2, AP3, AP4]
```

Keys (every key not listed is an error):

<!-- config-keys:start -->
| Key | Description |
|---|---|
| `controller.url` | Base URL of the UniFi Network application (`https://host[:port]`) |
| `controller.api_key` | API key for all read-only controller requests; or `UNIFI_API_KEY` |
| `controller.ca_cert` | Absolute path (or `~/...`) of a CA file that signed the controller's certificate; not together with `cert_fingerprint` |
| `controller.cert_fingerprint` | SHA-256 fingerprint of the controller's certificate (pin), from `controller-fingerprint`; not together with `ca_cert` |
| `controller.timeout_s` | Seconds per controller request, 1 to 120, default 15 |
| `sites.<site>.ssh.auth` | `controller`, `key` or `password`; left out, it is `controller` when the `ssh` section sets no `user`, `password` or `key_file`, and `password` when it sets `user` and `password`; see below |
| `sites.<site>.ssh.user` | SSH user name; required for `key` and `password`; for `controller` it must match the controller's own SSH user if set |
| `sites.<site>.ssh.password` | SSH password for `auth: password`; omit to use `UNIFI_SSH_PASSWORD` |
| `sites.<site>.ssh.key_file` | Absolute path (or `~/...`) of your private key for `auth: key`; omit to use your ssh-agent |
| `sites.<site>.ssh.host_keys` | Pins the host key of an access point: lower-case MAC -> `SHA256:...` fingerprint. A pin verifies a key only when its value comes from a source other than this tool's own question or `ssh-keyscan`; a fingerprint copied from the question pins what was offered |
| `sites.<site>.ssh.scan_interface_toggle` | `true` lets the scan bring a scan interface that is down up and put it down again; default `false` |
| `sites.<site>.ssh.allow_public_ap_addresses` | `true` allows access points with a public address; default `false` |
| `sites.<site>.ssh.scan_concurrency` | Access points scanned at the same time, 1 to 8, default 1; two at a time halved the scan time in a measurement but lost some sightings (see [docs/ALGORITHM.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/docs/ALGORITHM.md) §2) |
| `sites.<site>.ssh.scan_attempts` | Consecutive `iw scan` runs per band in one connection, 1 to 5, default 2 |
| `sites.<site>.environment` | RF environment preset (case-insensitive) or custom path-loss exponent used to derive the TX corridor; default `Residential` |
| `sites.<site>.scan_passes` | Round-robin scan passes per run, 1 to 10, default 1; the readings are aggregated as the median, so 3 or more passes outvote a single outlier |
| `sites.<site>.wlans` | Maps UniFi WLAN names to profile names |
| `sites.<site>.neighbors` | AP-to-AP neighbor model; names must match UniFi device names exactly (case-sensitive) |
| `rf.noise_floor_dbm` | Receiver noise floor, default -92 |
| `rf.required_snr_db` | SNR required at the cell edge, default 25 |
| `rf.client_tx_dbm` | Typical client transmit power for the uplink conversion, default 14 |
| `rf.client_tx_dbm_5g_upper` | Optional assumed client power for 5 GHz blocks wholly within channels 100–140, 0 to 30 dBm; otherwise `rf.client_tx_dbm` applies |
| `rf.min_rssi_offset_db` | Distance of the Minimum RSSI below the corridor floor on the downlink, applied before the conversion to the uplink and the controller's range, default 5 |
| `rf.roam_offset_db` | Shift of the Handoff Suggestions (802.11v) threshold, default 0 |
| `rf.roam_margin_db` | Margin of the Handoff Suggestions (802.11v) threshold below a weak neighbor, default 5 |
| `rf.roam_floor_dbm` | Lowest roaming trigger, default -75; must be below the ceiling |
| `rf.roam_ceiling_dbm` | Highest roaming trigger, default -65 |
| `rf.plan_search_budget` | Candidates the extended channel plan's search may consider per group of coupled radios, default 8,000,000, 0 to 1,000,000,000; a count of work, not a time, so the plan does not depend on the host |
<!-- config-keys:end -->

`ssh.auth` decides where the access-point credentials come from:

| `auth` | Credentials | Needs |
|---|---|---|
| `controller` | the SSH credentials the controller manages for its access points | an API key with the full Administrator role; `Device SSH Authentication` enabled |
| `key` | your own key or agent | `user`; optionally `key_file`; no `password` |
| `password` | a password | `user` and a password in the file or in `UNIFI_SSH_PASSWORD`; no `key_file` |

Notes:

- Use the UniFi site ID as the key under `sites:`. `sites` lists the available site IDs from the controller, `site <site-id>` shows WLANs and access points for that site (an unambiguous site description works too), and `config <site-id>` prints a skeleton for it.
- Without `ca_cert` or `cert_fingerprint` the controller's certificate must chain to a public root. The factory certificate does not; pin it.
- A scanning site needs an `ssh` section; `ssh: {}` is enough for `auth: controller`.
- The skeleton's empty neighbor lists are a template: a site scans only when at least one neighbor pair is listed.

Environment presets:

- `Open`: large open spaces, retail, low attenuation
- `Residential`: homes and apartments
- `Office`: typical office floorplans
- `Obstructed`: concrete, brick, multi-wall layouts
- custom value: typical practical values are around `2.0` to `4.0`

For environment details, see [docs/ALGORITHM.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/docs/ALGORITHM.md).

Profile presets, by device class:

| Device class | Profile |
| --- | --- |
| Phones, tablets, laptops | `Standard` |
| Smart TVs, streaming boxes, speakers, consoles, printers with 5 GHz, older laptops | `Compat` |
| Sensors, plugs, thermostats, cameras, printers on 2.4 GHz only | `IoT` |
| Visitors' devices | `Hotspot` |

For the settings of every profile and the reasoning behind them, see [docs/PROFILES.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/docs/PROFILES.md).

## Security Notes

- **TLS is always verified.** There is no switch to turn it off. A self-signed controller certificate is accepted only when you pin its fingerprint (`controller.cert_fingerprint`) or give its CA (`controller.ca_cert`).
- **SSH host keys are always verified.** The tool keeps its own `known_hosts` (`$XDG_STATE_HOME/unifiwifioptimizer/known_hosts`), a scan never adds a key, and a key is stored or replaced only through the trust step: `trust-host-keys`, or the question `run` asks in a terminal.
- **Secrets stay out of arguments, logs and temporary files.** The SSH password reaches `ssh` only through `SSH_ASKPASS`; the configuration file must be private (`0600`).
- The tool performs `GET` requests against the controller and no write; on an access point it runs one scan script and, only with `scan_interface_toggle: true`, brings a scan interface up and down.

The threat model, the trust boundaries and the release verification are in [SECURITY.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/SECURITY.md).

## Scope and Limits

Designed for homelabs, homes, apartments, and small to medium offices with manually managed UniFi deployments and known AP neighbor relationships.

Does not replace AP placement, channel planning, site surveys, capacity planning, or client-side validation.

## References

- Ubiquiti: [UniFi WiFi SSID and AP Settings Overview](https://help.ui.com/hc/en-us/articles/32065480092951-UniFi-WiFi-SSID-level-Settings-Overview)

## Contributing

See [CONTRIBUTING.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/CONTRIBUTING.md) for the local workflow (`./dev ci` gate, commit conventions) and PR expectations. Questions go to [GitHub Discussions](https://github.com/jtauschl/unifiwifioptimizer/discussions); bugs and feature requests to [GitHub Issues](https://github.com/jtauschl/unifiwifioptimizer/issues).

### What runs where

- **Locally, before every push:** `./dev ci` is the full gate, with the shell, workflow and secret-scan tools at pinned versions that the hosted jobs install too: shellcheck/shfmt/`bash -n` over every shell script, actionlint, gitleaks, ruff, mypy, bandit, unit tests under the coverage floor, integration tests against the Docker harness, the per-layer coverage report over both, the lower-bound dependency probe, lockfile and build-constraint checks, the runtime license gate, the dependency audit against the live advisory database (it needs the network), and a build with a content check plus a wheel smoke test. The maintainer runs it through a machine-wide git `pre-push` hook (`git config --global core.hooksPath`); a fresh clone without that hook runs nothing automatically, and `git push --no-verify` bypasses it.
- **In CI, on every push and pull request:** Semgrep SAST and an SBOM job (CycloneDX of the shipped dependency graph, stamped with the project version). On a pull request only, a Linux job additionally re-runs `./dev ci` for contributors whose clone has no hook. Weekly, `security.yml` runs gitleaks over the full history and repeats the `pip-audit` over the locked graph and the build backend. The local and hosted sets overlap; neither is a superset of the other.
- **On a release tag:** `release.yml` runs the same gate once more, builds the sdist and wheel, writes the SBOM and build-provenance attestations, publishes to PyPI through trusted publishing and creates the GitHub Release. A push to a release branch that touches a file the release build depends on dry-runs the gate, build and SBOM jobs.

## Security

Report suspected vulnerabilities privately — see [SECURITY.md](https://github.com/jtauschl/unifiwifioptimizer/blob/main/SECURITY.md). Do not open a public GitHub issue for a suspected vulnerability.

## License

MIT — see [LICENSE](https://github.com/jtauschl/unifiwifioptimizer/blob/main/LICENSE).
