# Walkthrough

This walkthrough follows one run on an example site with four access points: from the first command to the
changes you make in UniFi Network. Every output block below is real output of the tool for that site; the
site's names are synthetic (`AP-1`, `SSID-1`, …); an omission inside a block is marked `[…]`.

## Example Layout

The four access points sit in a row; each can hear its direct neighbors:

```text
AP-1 ── AP-2 ── AP-3 ── AP-4
```

The **neighbor model** tells the tool which pairs to measure: where clients are expected to roam between access
points. Listing each pair once is enough; the tool evaluates both directions, and the report prints one `!` note
per pair that is listed on one side only, which needs no action.

- `AP-1`: `AP-2`
- `AP-2`: `AP-3`
- `AP-3`: `AP-4`

## 1. Set Up API and SSH Access

In the UniFi Network Application (web UI):

- enable `Device SSH Authentication`
- create a UniFi Network API key for an account with the full Administrator role (under `Integrations` or `Control Plane` → `Integrations`, depending on the version); the tool reads the controller-managed SSH credentials of the access points through it, which a View Only account cannot read

On your computer, install the tool (`uv tool install unifiwifioptimizer`; see the [README](../README.md#install)). If the controller still has its factory certificate, get its fingerprint and compare it with the certificate view in the controller:

```bash
unifiwifioptimizer controller-fingerprint --url https://unifi.example.com
```

Then create the configuration file. `init` asks for the controller URL, the API key and the fingerprint, and writes `~/.config/unifiwifioptimizer/config.yaml` with mode `0600`:

```bash
unifiwifioptimizer init
```

## 2. Discover the Site

List the available site IDs:

```bash
unifiwifioptimizer sites
```

<!-- source: sites -->
```text
  Site ID               Site Name                 Access Points
  default               Site-1                    4
  site-2                Site-2                    4
```

Inspect one site:

```bash
unifiwifioptimizer site default
```

<!-- source: site -->
```text
  Site ID:   default
  Site Name: Site-1

  WLANs:
    SSID-1 (enabled)
    SSID-2 (disabled)
    SSID-3 (disabled)
    SSID-4 (disabled)
    SSID-5 (disabled)

  Access Points:
    AP-1 (UAL6, 02:00:00:00:00:04) 2.4 GHz ch auto/20 MHz, 5 GHz ch auto/80 MHz
    AP-2 (UAPA693, 02:00:00:00:00:08) 2.4 GHz ch 1/20 MHz, 5 GHz ch 60/80 MHz
    AP-3 (UAL6, 02:00:00:00:00:0e) 2.4 GHz ch 6/20 MHz, 5 GHz ch 104/80 MHz
    AP-4 (UAPA693, 02:00:00:00:00:11) 2.4 GHz ch 11/20 MHz, 5 GHz ch 40/80 MHz
```

## 3. Generate and Complete the Site Config

Print a skeleton for the site and append it to the configuration file, below the `sites:` line:

```bash
unifiwifioptimizer config default >> ~/.config/unifiwifioptimizer/config.yaml
```

<!-- source: skeleton -->
```text
  "default":
    ssh:
      # controller: use the SSH credentials the controller manages for its access points;
      # key: your own key (set user, optionally key_file); password: user + password.
      auth: controller

    # Open, Residential, Office, Obstructed, or a custom path-loss exponent
    environment: Residential

    # Round-robin scan passes per run; readings are aggregated as the median,
    # so 3 or more passes outvote a single outlier.
    scan_passes: 3

    # Standard, Compat, IoT, or Hotspot (docs/PROFILES.md says which fits which device)
    wlans:
      "SSID-1": Standard
      "SSID-2": Standard
      "SSID-3": Standard
      "SSID-4": Standard
      "SSID-5": Standard

    # Which access points can hear each other: fill in the neighbors of every access point;
    # the tool cannot know your floor plan. Scans run between the listed pairs only.
    neighbors:
      "AP-1": []
      "AP-2": []
      "AP-3": []
      "AP-4": []
```

Complete it with the layout above and the profile each WLAN should follow; a WLAN you leave out is not checked. The final file:

<!-- source: config -->
```yaml
controller:
  url: https://unifi.example.com
  api_key: YOUR_API_KEY
  cert_fingerprint: "SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxA"

sites:
  "default":
    ssh:
      auth: controller
      scan_interface_toggle: true
    environment: Residential
    scan_passes: 3
    wlans:
      "SSID-1": Standard
      "SSID-2": Compat
      "SSID-3": Hotspot
    neighbors:
      "AP-1": ["AP-2"]
      "AP-2": ["AP-3"]
      "AP-3": ["AP-4"]
```

`environment` picks the indoor path-loss model (`Open`, `Residential`, `Office`, `Obstructed`, or your own exponent); the profile names are described in [PROFILES.md](PROFILES.md). `AP-1` and `AP-3` are U6 Lites, which keep their scan interfaces down at rest; `scan_interface_toggle: true` lets the scan bring them up for the scan and put them down again afterwards. Keep the file private: the tool refuses a configuration that others can read.

## 4. Run the Controller-Side Analysis

`run --no-scan` needs no SSH access: it checks the WLAN settings and shows the access points as the controller reports them. The examples below use `--details` to show the complete evidence; the default text output starts with its result and the transmit-power table, then lists the WLANs and the access points as the controller UI does.

```bash
unifiwifioptimizer run --no-scan --details
```

The header of the report shows the RF target the later recommendations are measured against:

<!-- source: no-scan -->
```text
  Path-loss model:                   Residential (n = 2.8, 2.4 GHz extra loss
                                     6.21 dB)
  Cell edge:                         -67 dBm (noise floor -92 dBm + SNR 25 dB)
  Target RSSI @ neighbor 2.4 GHz:    -73 to -67 dBm
  Target RSSI @ neighbor 5 GHz:      -67 to -61 dBm
  Minimum RSSI:                      corridor floor - 5 dB, on the uplink
                                     (client 14 dBm)
                                     Ubiquiti recommends it for high-density
                                     sites; -80 dBm as a home/office starting
                                     point
  Roaming trigger bounds:            -75 to -65 dBm (margin 5 dB)
  Scan passes:                       3 (scans skipped)
```

Every WLAN is compared with its profile, and every setting of the controller's WLAN editor is listed in its order. `✓` matches, `✗` deviates and says where to change it, `?` cannot be judged (data is missing, here the scan), `·` is a setting the profile does not set: it shows the current value and, in brackets, what the setting does, `-` a setting that does not apply to this WLAN:

<!-- source: no-scan -->
```text
  WLAN       SSID-1  (profile Standard)  → network Network-1, VLAN 40
[…]
    ✓ Fast Roaming (802.11r)               Enabled
    ? Handoff Suggestions (802.11v)        threshold not derived: AP-1: no
                                           reading of neighbor AP-2 (scan
                                           skipped)
[…]
  WLAN       SSID-2  (profile Compat)  → network Network-1, VLAN 40
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    ✗ WLAN Enabled                         Enabled (currently Disabled)
        the WLAN is disabled on the controller
        → WLAN edit → Enabled toggle
```

The Handoff Suggestions threshold depends on how strongly the access points hear each other, so it needs the scan. These checks do not depend on the scan. Here `SSID-2` and `SSID-3` are switched off on the controller: enable them if they should broadcast, or remove them from `wlans:`. `SSID-1` still has the 5 GHz minimum data rate at 24 Mbit/s, multicast-to-unicast off, a custom DTIM and DNS Assistance on Auto, where the `Standard` profile expects 12 Mbit/s, on, the controller's DTIM default and DNS Assistance off; change them or switch to a profile of your own (`docs/PROFILES.md`). The full report below was taken before these changes.

## 5. Trust the Access Points' Host Keys and Scan

The scan connects to every access point over SSH and refuses one whose host key it does not know. In a terminal, `run` first checks the host key of each access point it will scan, and asks per access point before the first scan whether to store a missing key or replace a changed one (a key nothing verifies, and every replace, need the first eight characters of the new key's SHA-256 typed). Without a terminal, store the keys beforehand; the command asks per access point before it stores a key:

```bash
unifiwifioptimizer trust-host-keys --site default
```

Run the full analysis. Scans run one access point at a time and take a while:

```bash
unifiwifioptimizer run
```

The default output starts with its result and the transmit-power table, then lists the WLANs and the access points the way the controller UI does, then the RF notes and the data quality:

<!-- source: overview -->
```text
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Site       default  (Site-1)
  Report     2026-10-12T20:00+00:00, unifiwifioptimizer 0.5.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Result     4 pending setting change(s) (4 transmit power) and 6 failed WLAN
             check(s). After applying changes, run the tool again. Full
             evidence: run with --details.
  Exit       Partial result (band empty), exit 6.
  Top note   * 5 GHz coverage/roaming gaps: AP-1 / AP-2, AP-2 / AP-3, AP-3
             / AP-4; verify with clients.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Transmit Power
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

                             Now                            Target
      Access point   Band    Mode      Set Effective   EIRP     Mode, set   EIRP
    ✓ AP-1           2.4 GHz Auto     none    17 dBm 20 dBm          none   none
    ✗ AP-1           5 GHz   Auto     none    20 dBm 23 dBm Custom 23 dBm 26 dBm
      headroom unverified, see the note below the table
    ✗ AP-2           2.4 GHz Custom  6 dBm     6 dBm 10 dBm        10 dBm 14 dBm
      headroom unverified, see the note below the table
    - AP-2           5 GHz   Custom 24 dBm    18 dBm 23 dBm          none   none
      no change: at the effective maximum
    ✗ AP-3           2.4 GHz Custom 11 dBm    11 dBm 14 dBm        17 dBm 20 dBm
      headroom unverified, see the note below the table
    - AP-3           5 GHz   Custom 23 dBm    23 dBm 26 dBm          none   none
      no change: at the effective maximum, neighbor unsighted
    ✗ AP-4           2.4 GHz Custom 10 dBm    10 dBm 14 dBm        17 dBm 21 dBm
      headroom unverified, see the note below the table
    - AP-4           5 GHz   Custom 24 dBm    18 dBm 23 dBm          none   none
      no change: at the effective maximum, neighbor unsighted

  Headroom above the demonstrated power is unverified: the access point may hold
  it at the channel's regulatory limit; re-run to see the power it runs.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  WLAN       SSID-1  (profile Standard)  → network Network-1, VLAN 40
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    · Broadcasting APs                     All (not set by profile: a WLAN on
                                           only some access points is missing
                                           where roaming needs it)
    ✓ Radio Band                           2.4 GHz, 5 GHz
    ✓ Fast Roaming (802.11r)               Enabled
    ? Handoff Suggestions (802.11v)        threshold not derived: AP-3: no
                                           reading of neighbor AP-4 (not
                                           sighted) (+1 more: --details)
    ✓ Minimum Data Rate Mode               Manual
    ✓ Minimum Data Rate 2.4 GHz            12 Mbps
    ✗ Minimum Data Rate 5 GHz              12 Mbps (currently 24 Mbps)
    · Multicast Filtering                  Off (not set by profile: service
                                           discovery: Auto stays in the VLAN,
                                           Custom crosses VLANs by rules)
    ✗ Multicast to Unicast                 Enabled (currently Disabled)
    ✓ Proxy ARP                            Enabled
    ✓ Multicast Suppression                Off
    · Lock 2.4 GHz to Channel 6 (All APs)  Disabled (not set by profile: pins
                                           every access point's 2.4 GHz radio to
                                           channel 6, for all WLANs on it)
    · Force WiFi 4 Mode                    Disabled (not set by profile: limits
                                           the WLAN to Wi-Fi 4 for IoT devices
                                           that fail on newer standards)
    · DTIM Interval Lock                   Disabled (not set by profile: keeps
                                           the DTIM interval fixed for IoT
                                           devices that misbehave otherwise)
    ✓ Security Protocol                    WPA2/WPA3
    · WPA3 Enhanced 192-bit                Disabled (not set by profile: 192-bit
                                           mode of WPA3 Enterprise; needs a
                                           RADIUS server)
    ✓ PMF                                  Optional
    · Private Pre-Shared Keys              Disabled (not set by profile: one
                                           password per device or group on a
                                           single WLAN; needs WPA2)
    ✓ Hide WiFi Name                       Disabled
    ✓ Client Device Isolation              Disabled
    ✓ SAE Anti-clogging                    5
    ✓ SAE Sync Time                        5
    ✗ DNS Assistance                       Off (currently Auto)
        → WLAN edit → Advanced → Behavior Controls → DNS Assistance
    ✓ MLO                                  Disabled
    ✓ Band Steering                        Enabled
    ✓ BSS Transition                       Enabled
    ✓ UAPSD                                Disabled
    · MAC Address Filter                   Disabled (not set by profile: adds
                                           little security and locks out clients
                                           that randomize their MAC address)
    · RADIUS MAC Authentication            Disabled (not set by profile: admits
                                           devices by MAC address through
                                           RADIUS; a deployment choice)
    · WiFi Speed Limit                     Off (not set by profile: caps each
                                           client's rate on this WLAN; the right
                                           cap depends on the site)
    ✗ Auto 802.11 DTIM Period              Default (currently Custom)
        → WLAN edit → Advanced → Behavior Controls → Auto 802.11 DTIM Period
    · DTIM Period 2.4 GHz                  3 (not set by profile: an interval is
                                           pinned only under a custom DTIM
                                           setting)
    · DTIM Period 5 GHz                    3 (not set by profile: an interval is
                                           pinned only under a custom DTIM
                                           setting)
    ✓ Group Rekey Interval                 3600 s
    ✓ Show Access Point Name in Beacon     Disabled
    · WiFi Blackout Schedule               Off (not set by profile: switches the
                                           WLAN off at set times; devices on it
                                           lose their connection then)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  WLAN       SSID-2  (profile Compat)  → network Network-1, VLAN 40
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    ✗ WLAN Enabled                         Enabled (currently Disabled)
        the WLAN is disabled on the controller

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  WLAN       SSID-3  (profile Hotspot)  → network Network-1, VLAN 40
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

    ✗ WLAN Enabled                         Enabled (currently Disabled)
        the WLAN is disabled on the controller

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  AP         AP-1 (UAL6)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  2.4 GHz
    · Channel Width                      20 MHz
    · Channel                            6 (auto)
    · Minimum RSSI                       disabled (if enabled: -81 dBm on the
                                         uplink)

  5 GHz
    · Channel Width                      80 MHz
    · Channel                            44 (auto)
    · Minimum RSSI                       disabled (if enabled: -78 dBm on the
                                         uplink)
        provisional: re-run after the transmit-power changes are applied

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  AP         AP-2 (UAPA693)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  2.4 GHz
    · Channel Width                      20 MHz
    · Channel                            1
    · Minimum RSSI                       disabled (if enabled: -70 dBm on the
                                         uplink)
        provisional: re-run after the transmit-power changes are applied

  5 GHz
    · Channel Width                      80 MHz
    · Channel                            60, DFS
    · Minimum RSSI                       disabled (if enabled: -76 dBm on the
                                         uplink)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  AP         AP-3 (UAL6)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  2.4 GHz
    · Channel Width                      20 MHz
    · Channel                            6
    · Minimum RSSI                       disabled (if enabled: -75 dBm on the
                                         uplink)
        provisional: re-run after the transmit-power changes are applied

  5 GHz
    · Channel Width                      80 MHz
    · Channel                            104, DFS
    · Minimum RSSI                       disabled (if enabled: -81 dBm on the
                                         uplink)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  AP         AP-4 (UAPA693)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  2.4 GHz
    · Channel Width                      20 MHz
    · Channel                            11
    · Minimum RSSI                       disabled (if enabled: -74 dBm on the
                                         uplink)
        provisional: re-run after the transmit-power changes are applied

  5 GHz
    · Channel Width                      80 MHz
    · Channel                            40
    · Minimum RSSI                       disabled (if enabled: -76 dBm on the
                                         uplink)

  Notes:
    * 5 GHz coverage/roaming gaps: AP-1 / AP-2, AP-2 / AP-3, AP-3 / AP-4; verify
      with clients.
    * AP-4 2.4 GHz: the scan saw nothing on this band, so its readings of its
      neighbors and its channel evidence are missing; restart the radio or the
      access point to restore it [AP-3]

  Data quality:
    Scan: 12/12 AP scans successful (access points: 4, passes: 3).
    Partial result (band empty).
    WLAN checks that could not be evaluated: Handoff Suggestions (802.11v).
    3 neighbor links are configured in one direction; both are evaluated.
    AP beacon readings do not establish client roaming or channel airtime.

  Marks: ok ✓, failed or change ✗, not judged ?, not applicable or held -,
         information, conditional or not prescribed ·, check !, warning *
  Terms: AP access point, EIRP effective isotropic radiated power,
         DFS dynamic frequency selection, CAC channel availability check,
         SNR signal-to-noise ratio
```

Add `--details` for the complete per-band evidence that the next section reads:

```bash
unifiwifioptimizer run --details
```

An off-channel scan interrupts service on the scanning access point for its duration; run it off hours. A U6 Lite needs `scan_interface_toggle: true`, as in the file above; without it a band whose interface is down is reported as `interface_down` and left alone.

## 6. Read the Report

The report starts with its result, directly under the header: what to do, what the run exits with when that is not 0, and the one note that matters most. The transmit-power table follows with one row per access point and band: what is set, what runs, and the target:

<!-- source: golden -->
```text
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Result     4 pending setting change(s) (4 transmit power) and 6 failed WLAN
             check(s). After applying changes, run the tool again.
  Exit       Partial result (band empty), exit 6.
  Top note   * 5 GHz coverage/roaming gaps: AP-1 / AP-2, AP-2 / AP-3, AP-3
             / AP-4; verify with clients.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

The report is then built per access point and band. The first access point shows the typical elements:

<!-- source: golden -->
```text
  AP         AP-1 (UAL6)
  MAC        02:00:00:00:00:04
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  2.4 GHz  (channel 6 (auto), width 20 MHz, TX 17 dBm (auto, configured 6 dBm is
    stale); max 23 dBm (model maximum; no per-channel limits reported))

  Neighbor AP:              RSSI @ neighbor readings  receiver diff
  AP-2                      -70 dBm                3         -12 dB
[…]
  5 GHz  (channel 44 (auto), width 80 MHz, TX 20 dBm (auto, configured 19 dBm is
    stale); max 23 dBm (model maximum; no per-channel limits reported))

  Neighbor AP:              RSSI @ neighbor readings  receiver diff
  AP-2                      -72 dBm                3          -3 dB *

  · no power limit stands behind the model maximum 23 dBm (no per-channel limits
    reported); the radio has not demonstrated power above 20 dBm on this channel

  Recommendations:
    ✗ Transmit Power           raise by 3 dB from 20 dBm
        → AP settings → Radios → Transmit Power (2.4/5 GHz) — set to Custom,
          then the dBm field
    · Minimum RSSI             disabled (if enabled: -78 dBm on the uplink)
        provisional: re-run after the transmit-power changes are applied
```

- **TX and `max`**: the radio's effective transmit power is what counts. In automatic mode the configured value is stale, so the tool judges the effective one and shows the target in the transmit-power table as "Custom N dBm" for a radio that is not on Custom yet, and under the band as "raise by N dB from C dBm" or "reduce by N dB from C dBm". The text after `max` says where the ceiling comes from: nothing (the radio demonstrated it), `reported by the access point` (the limits the access point's own radio table reports for the occupied channels, minus the antenna gain), or `model maximum` with the reason no limit was usable (for example an access point whose driver reports no per-channel limits). Only a demonstrated ceiling has been seen on this channel; a raise above the running power is a trial in the other two cases.
- **Neighbor table**: `RSSI @ neighbor` is how strongly the neighbor hears this access point's beacons, the median of the `readings` taken on this access point's channel. `receiver diff` is the two receivers' disagreement after the power difference; from 5 dB on the report adds a line saying that one reads systematically high or low. `*` marks a pair that stays outside the corridor even after the recommended change, `°` one that is below the corridor now and lifted to its lower edge or above by it, and `~` a reading predicted from the opposite direction because the neighbor did not hear this access point.
- **Recommendations**: `✗` is a change to make, with the UniFi path under it; `✓` confirms the current value; `·` is information or, for a disabled Minimum RSSI, the value to use if you enable it. Findings under a band are marked `*` (warning), `!` (worth checking) and `·` (information).
- **`regulatory cap`**: the radio runs below its configured power, so the lower power is its verified maximum.

Two situations deserve a closer look. A pair that is below the cell edge even at the radio's effective maximum cannot be fixed with power:

<!-- source: golden -->
```text
  5 GHz  (channel 60, DFS (CAC 60 s), width 80 MHz, TX 18 dBm (configured
    24 dBm, regulatory cap); max 18 dBm)
[…]
  * the weakest reading (AP-1) is 4 dB below the cell edge at the effective
    maximum 18 dBm; modeled: verify with clients, then add an access point or
    accept the gap [AP-1, AP-3]
```

A neighbor that is not heard at all, in either direction, at the maximum power is a placement question:

<!-- source: golden -->
```text
  * at the effective maximum 23 dBm and unsighted by AP-4 both ways: no reading
    supports a hand-off; verify with clients, then reposition or add an access
    point [AP-4]

  Recommendations:
    · Minimum RSSI             disabled (if enabled: -81 dBm on the uplink)
```

A band whose scan comes back empty is reported as such. What is missing is that radio's own readings of its neighbors and its channel evidence; a power verdict that rests on a neighbor's measurement of it stands:

<!-- source: golden -->
```text
  * the scan saw nothing on this band, so its readings of its neighbors and its
    channel evidence are missing; restart the radio or the access point to
    restore it [AP-3]
```

The end of the report lists the groups of access points that hear each other, then the scope note and the legend of the marks:

<!-- source: golden -->
```text
  Adjacency groups
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  AP-1, AP-2, AP-3, AP-4
  ! 5 GHz: AP-3 and AP-4: no reading in either direction (not sighted)
```

A partial result exits with code 6, as the `Exit` row at the top says; the [README](../README.md#exit-codes) lists every code.

## 7. Apply and Re-Run

1. Fix the WLAN deviations first: they are quick and independent of the RF settings. A WLAN you do not want checked belongs out of `wlans:`, not in the controller's settings.
2. Change the transmit power as recommended. On a band the report marks as empty, restart that radio or access point and re-run to restore its own readings; a neighbor's measurement of it still carries the recommendation. The Handoff Suggestions (802.11v) threshold and the Minimum RSSI follow the effective power, so apply the power changes first and re-run before you touch them.
3. Re-run `unifiwifioptimizer run` and repeat until the recommendations stop changing.
4. Re-test with real clients. The report works from controller configuration and access-point-to-access-point readings; it cannot see non-WiFi interference or what a client experiences.
