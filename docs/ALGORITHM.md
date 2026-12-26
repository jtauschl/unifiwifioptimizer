# Algorithm

This document describes the RF model behind `UniFi WiFi Optimizer`: the design target, the derivation of
the corridor, and how AP-to-AP neighbor readings become recommendations for transmit power, Minimum RSSI
and the Handoff Suggestions (802.11v) threshold. Every rule names its source; a value that has
no standard behind it is a documented tunable, never a hidden constant.

WLAN profile checks (docs/PROFILES.md) sit next to this model and do not influence it.

## 1. Design Goal

The best client experience, grounded in standards. The tool uses AP-to-AP neighbor RSSI as a proxy for
cell overlap:

- **Transmit power** moves the weakest configured neighbor's reading of an AP into a corridor derived
  from the cell edge.
- **Handoff Suggestions (802.11v)** is a WLAN-level threshold, aggregated conservatively over the APs that broadcast
  the WLAN, converted to the uplink the controller evaluates.
- **Minimum RSSI** sits a margin below the roaming trigger, on the uplink as well.

## 2. Data Sources

1. **UniFi API** — radio settings (channel, width, configured power and mode, limits, Minimum RSSI),
   radio statistics (channel in use, effective power, utilization, retries, state), VAP BSSIDs, WLAN
   settings (Handoff Suggestions (802.11v) per WLAN), AP groups, Channel AI settings, optionally the associated
   clients.
2. **SSH** — AP-to-AP neighbor BSS scans on 2.4 and 5 GHz, several passes per run.

A pass is one SSH call per access point; passes run round-robin over the site's access points so the
readings of one pass are close in time. Within a site the access points are scanned one after the other:
an access point in an off-channel scan sends no beacons, so two neighbors scanning at the same moment
systematically miss each other. A measurement on one site with four access points (twelve single-pass runs, six per
setting, alternating) found no pair unseen in both directions at either setting, but two at a time lost 6 of 72
directed sightings (none one at a time), ended one run with a failed SSH transport to an access point, and took
about 45 s per pass instead of 82 s; one at a time stays the default and `ssh.scan_concurrency` an opt-in. Per band, the remote script repeats `iw scan` (`scan_attempts`) and
merges the attempts by the strongest reading per BSSID; the passes are then aggregated as the **median**
of the readings taken on the peer's **current primary frequency**: a reading on another
channel predates a channel move and is not comparable, and a maximum over 2–4 noisy samples is biased
1–3 dB high while the median is unbiased. 6 GHz radios are detected and reported, not evaluated.
On a U6 Lite (UAL6) with firmware 6.7.31, 6.7.57 or 6.7.58 the controller's quick scan, seen nightly at 03:00 controller
time, can leave the 5 GHz scan empty, and restarting the access point restored it in the measured cases; the empty-band
finding names that cause for this model and these firmwares only. A band without a usable own scan (empty, failed,
interface down) removes the radio's own readings of its neighbors, its foreign-network evidence and its part in a
channel plan. A neighbor's cell for this radio that the neighbor measured stands; one the neighbor missed loses its
reciprocity substitute and is held as not evaluated. A verdict that rests on a neighbor's measurement of the radio stands.

## 3. Neighbor Evaluation

For a configured pair (A, B) and band the matrix holds **A at B**: the RSSI of A's beacons measured by
B's scan. This is the only direction A's transmit power moves. The statistic per radio is the **weakest
configured neighbor** — a design choice, not Cisco's method: Cisco's TPC (version 1) judges the *third* loudest
neighbor against a −70 dBm threshold, with 6 dB hysteresis for a decrease and 3 dB for an increase (Cisco RRM white
paper). Like any order statistic the weakest neighbor avoids the mean, which hides one overlap next to one gap.

A cell without a reading names why, most fundamental reason first: scan skipped, this AP offline, the peer
offline, the peer unknown to the controller, this AP in its DFS channel-availability check, the peer in
its check, the peer without a scan interface on the band, the peer's interface down, the peer's scan failed,
the peer's scan empty, no DFS evidence (A sits on a DFS channel and the peer's passive scan heard nothing
on any DFS channel), or simply not sighted.

**Reciprocity.** The path loss is the same in both directions; only the transmit powers differ. When B
did not hear A but A heard B, `A at B ≈ (B at A) + P_A − P_B` substitutes the missing reading and is
marked as predicted. It is not applied when A itself could not have been heard (offline, in its DFS
check), when the peer is unknown, or when the peer is offline (a reading of an offline radio is stale), nor when
either power is not usable (below).

**Receiver difference.** When both directions were measured, `(A at B) − (B at A) − (P_A − P_B)` is the two
receivers' disagreement. It is not computed while either power is not usable (below). It is carried per pair; at 5 dB or more (IEEE 802.11 RCPI accuracy is ±5 dB per
receiver) the report says so, because every AP is then judged by the other chipset's receiver.

## 4. Transmit Power

### Effective power and the effective maximum

The radio's **effective** power (`radio_table_stats.tx_power`) is the basis; the configured value is only
read in Custom mode. The **effective maximum** is the power the radio can reach on its current channel, and it
carries the evidence behind it, strongest first:

1. **Demonstrated.** A radio under Custom whose effective power lies below the configured one has hit a
   cap — the regulatory EIRP limit of the channel group minus the antenna gain (Germany, wireless-regdb and
   EN 300 328: 20 dBm EIRP on 2.4 GHz; EN 301 893: 23 dBm EIRP on 5150–5250 MHz; on 5250–5350 MHz 23 dBm with TPC and
   20 dBm without; on 5470–5725 MHz 30 dBm with TPC and 27 dBm without; a U7 Lite with its 5 dBi antenna at
   23 dBm EIRP is 18 dBm conducted, and 16 dBm on 2.4 GHz with 4 dBi, live-verified) — and the effective power is then the maximum. A radio in High mode below the model
   maximum runs at the same cap (High asks for the highest power the channel allows; measured on both models
   and both bands, one channel per cell), so its effective power is the maximum too. A radio running at the model maximum has reached
   it, in any mode. A maximum demonstrated on one channel group does not carry over to another.
2. **Reported.** The serving PHY's own per-channel limits (`iw phy … info`, read on both bands on every scan): the
   weakest limit of the occupied 20 MHz channels minus the antenna gain, floored and capped by the model maximum.
   The limit does not depend on the power setting, so it applies in every mode, and it is what the access point
   reports, not a measurement. A radio that runs more than 1 dB above it contradicts the table, which is then
   dropped; the effective maximum never falls below the running power. On 2.4 GHz at 40 MHz the secondary channel
   counts when the controller names its side, else every side that is a channel of the band does; an occupied
   channel the table does not list leaves no ceiling.
3. **Model.** The model maximum (`max_txpower`), with the reason no limit stands behind it: no scan ran or none
   succeeded, the access point reports no per-channel limits (a driver that prints every limit as 0 dBm, such as the
   U6 Lite's, is among them), the passes disagree, the limits belong to another channel, an occupied channel has no
   positive limit, the controller sent no antenna gain, or the radio contradicts the table. A radio in a DFS
   channel-availability check, or one whose reported power is not usable, demonstrates and refutes nothing:
   its reported or model level stands.

An increase above the demonstrated power is marked as unverified headroom, whether the ceiling is reported or only
the model maximum: the raise is a trial, and the report says which basis the ceiling has. The `coverage_gap` finding is only
claimed at a demonstrated or reported maximum; a radio whose maximum rests on the model maximum alone is not at its maximum below it.

### Corridor test and decision table

One `recommend_tx` evaluation per radio: inside the corridor nothing changes; otherwise the shift that
moves the weakest reading to the corridor center is applied and clamped to the radio's range, and a
reduction smaller than 3 dB is dropped (hysteresis against reading noise; an integer reading outside a
6 dB corridor already demands at least 4 dB, so the rule bites only at the clamp). The outcome of a radio
is the first matching row:

| # | Condition | Outcome |
| --- | --- | --- |
| 1–3 | scan skipped; AP offline; radio in its DFS channel-availability check | nothing judged (the DFS case says how long to wait: 60 s, 600 s on channels 120–128) |
| 4 | effective power, minimum or maximum missing, or the effective power not usable (not above 0 dBm, or outside the radio's own setting range) | not evaluable, no defaults |
| 5 | no configured neighbor on the band | nothing |
| 6 | a neighbor missed in **both** directions with working scans | below the maximum: raise to the maximum; at the maximum: coverage gap (no reading supports a hand-off; verify with clients) |
| 7 | no evaluable neighbor at all | not evaluable; every neighbor named with its reason |
| 8 | weakest inside the corridor, every neighbor evaluable | confirmed |
| 9 | weakest inside the corridor, a neighbor unevaluated | no change, not fully evaluated |
| 10 | corridor out of reach upwards, radio at its effective maximum | **coverage gap**: the weakest reading is below the edge (a modeled shortfall, not a client measurement): verify with clients, then add an access point or accept |
| 11 | corridor out of reach upwards, radio below its maximum | raise to the maximum; a neighbor still below the corridor after the raise (`*`) is a coverage gap too |
| 12 | weakest still above the corridor at the radio minimum | **too strong at the minimum**: reposition, disable the band on a middle AP, or accept; the reduction to the minimum is still recommended |
| 13 | otherwise | the clamped shift |

A band without a recommendation (rows 1–3, 4, 5 and 7) states what it lacks: `no scan ran`, `radio in its DFS channel
availability check`, `the controller's power values are missing or not usable`, `no configured neighbor
on this band`, `no configured neighbor could be evaluated`. The JSON `outcome` names the row (`not_evaluable` for row 4,
`no_evaluable_neighbor` for row 7). The Minimum RSSI row of such a band shows the controller's own state (`disabled`,
`enabled at N dBm`, `enabled, value not sent`; the JSON `min_rssi` carries `enabled` and `dbm`) and, where it has no
recommendation, its own reason: no scan or DFS check first, then no configured neighbor, then no effective power,
then a power that is not usable.

**A usable power.** The controller's effective power counts only when it is above 0 dBm and inside the setting range
(minimum and maximum) the controller sent for the radio; a bound it did not send is not checked. The analysis reads the
power through this one rule wherever it computes with it, and it does not compute with the power of a radio in its DFS
check (row 3). A power that is not usable is handled like a missing one; the text names the case at row 4, the reason
of the Minimum RSSI row, the causes that mark a WLAN `Incomplete` (§7), and the reciprocity and receiver difference of
§3. The report shows no EIRP value and no regulatory-cap note for it.

The weakest evaluable reading is an upper bound of the true weakest, so an **increase** is safe while a
neighbor is unevaluated; a reduction, a confirmation or a "too strong" verdict is not, and the report
names the unevaluated neighbors instead. A radio carrying a wireless uplink (child or parent) never
gets a reduction.

### Zero sightings

The maximum is recommended only after a miss in **both** directions with scans that demonstrably worked
(the peer saw other networks). A one-way miss is substituted by reciprocity; a miss with a failed, empty
or down scan is not evaluable. A radio already at its maximum and still unsighted is a coverage gap by the readings (no reading supports a hand-off):
verify with clients, then reposition or add an access point, never "raise" again on every run.

### Per-neighbor markers

- `°` below the corridor before the change, at its lower edge or above after (the weakest neighbor sets the change);
- `*` below the corridor even after the change (coverage), or above the corridor even at the minimum.

## 5. Corridor Derivation

The cell edge is derived: `edge = noise_floor + required_snr`, by default −92 dBm + 25 dB = −67 dBm. These are
Cisco's figures for **voice** deployments, measured at the client (document 116057: a minimum SNR of 25 dB, −67 dBm
at a noise level of −92 dBm, and for voice "at least two APs heard at −67 dBm"), a design target and not a general
standard. A cross-check: thermal noise over 20 MHz is kTB ≈ −101 dBm, a receiver noise figure of about 9 dB gives
−92 dBm, and IEEE 802.11-2020 Table 17-18 lists −65 dBm minimum sensitivity for 64-QAM 3/4, about 26 dB SNR once a
noise figure and an implementation margin are assumed — close to Cisco's 25 dB. Applying the figure to AP-to-AP
beacon readings instead of client measurements is this tool's proxy (§10). Both inputs are tunables
(`rf.noise_floor_dbm`, `rf.required_snr_db`).

**5 GHz** (the roaming band): the secondary-coverage rule — every point served by two access points at or
above the edge — has its worst point for the second-strongest signal at an access point's own location,
so the neighbor must hear this AP at the edge there: `TX_LO = edge`, independent of the environment.

**2.4 GHz**: three non-overlapping channels make full overlap harmful, so the corridor starts lower by the
extra path loss from 60 % of the AP distance to the full distance (the one-dimensional reading of "about
20 % overlap"; two equal cells overlap only about 8 % of their area at that distance):

```text
Δ     = 10 · n · log₁₀(100 / 60)
TX_LO = edge − Δ
TX_HI = TX_LO + 6
```

| Preset | n | Δ | 2.4 GHz corridor | ITU-R P.1238-10 |
| --- | --- | --- | --- | --- |
| `Open` | 2.2 | 4.88 | −72 … −66 | "about 20" for large open rooms; 22 is the commercial value of the 1.25/1.9/4 GHz rows (no 2.4 GHz commercial entry) |
| `Residential` | 2.8 | 6.21 | −73 … −67 | Table 2, 2.4 GHz residential 28 *(default)* |
| `Office` | 3.0 | 6.66 | −74 … −68 | Table 2, 2.4 GHz office 30 |
| `Obstructed` | 4.0 | 8.87 | −76 … −70 | body text "about 40" |
| `<number>` | x | — | — | custom n |

The 60 % reading, the corridor width of 6 dB and the presets are this tool's design: ITU-R P.1238 supplies the
table values for residential and office at 2.4 GHz, and the Open and Obstructed values come from its text. The corridor
width of 6 dB is a tolerance for normal variation; the presets are second-order (2.2 dB per
unit of n, at most 1.3 dB between bands), which is why one site-wide `environment` suffices.

## 6. Minimum RSSI

The controller evaluates Minimum RSSI on the client's **uplink** as received by the AP. The target is
derived on the downlink (the corridor floor minus `rf.min_rssi_offset_db`, default 5 dB: the gap between the
soft-roam trigger and the hard disconnect) and converted by link
reciprocity, `RSSI_up − RSSI_down = P_client − P_AP`, with a typical client power (`rf.client_tx_dbm`,
default 14 dBm, Cisco's figure for a typical client ("about 13-14 dBm"), a tunable):

```text
min_rssi_uplink = (TX_LO − min_rssi_offset_db) − (P_AP_effective − P_client)
```

`rf.client_tx_dbm_5g_upper` optionally overrides the assumed client power when every 20 MHz channel of
the AP's **current operating** 5 GHz block lies in channels 100–140. Both values accept 0–30 dBm; the
upper override is absent by default, so older configurations keep one assumption on every band. A block
including channel 144 or 149+, missing channel/width data, or an unmodeled bonded width uses the base
`rf.client_tx_dbm` value. Both values describe the client population the operator expects; each dB of assumed
client power moves the derived thresholds by 1 dB. Any 5 GHz channel change can alter neighbor evidence and AP
power; it can also switch the client-power assumption. Re-run from fresh radio statistics before applying
Minimum RSSI or Handoff Suggestions (802.11v) values derived for the old block.

On 2.4 GHz, where access points often run 6 dBm against clients at about 14 dBm, the uplink is about 8 dB
stronger than the downlink; without the conversion a Minimum RSSI never fires usefully there.

The controller accepts −90 to −67 dBm for Minimum RSSI (limits observed in the controller UI on U6 Lite and U7 Lite,
both bands; Ubiquiti does not document them). A derived value outside that range moves to the nearer end, and the
report names the derived value next to it. An enabled Minimum RSSI set to the recommended value, that end included,
counts as confirmed.

Ubiquiti's own guidance is more cautious than the derived values: "It's safe to say -80dBm would be a starting
point for standard home or office configurations" (Understanding and Implementing Minimum RSSI), and its SSID
settings overview calls the hard kick "generally not recommended unless running a high density deployment".

Enabling it is a deployment choice: a disabled Minimum RSSI is reported as the value to use if it is
switched on, never as a pending change; enabled at the recommended uplink value it is confirmed, elsewhere it is a
change. An enabled Minimum RSSI on a 5 GHz radio whose roaming trigger lies below the Minimum RSSI target gets
an ordering advisory: the disconnect would fire before the hand-off suggestion.
The comparison is between the recommended values at the radio's current effective power — the WLAN
threshold of §7 and the Minimum RSSI value to set (moved into the controller's range where needed), converted back
to the downlink — not the values configured today; a pending
transmit-power change moves the trigger on the downlink. The trigger compared is the lowest, over the WLANs the radio
broadcasts that have an OK target, of the WLAN's threshold as this radio sees it on the downlink — the controller
applies one uplink value per WLAN (§7), so at an access point whose own derived value lies above it, it fires at a
weaker signal than that derived value would, and at one whose derived value lies below the controller's range, at a
stronger signal.

**No alternative access point.** Ubiquiti's own article on Minimum RSSI states that the access point sends a
de-authentication packet and that it is up to the client to find a better access point; the client may connect back to
the same one, especially if it is the only one within range. An enabled Minimum RSSI on a radio of a configured access
point therefore gets an advisory, on both bands, in two cases: no neighbor is configured on the band, or there is a
coverage gap. "Coverage gap" here means rows 6 (at the maximum) and 10 of §4 and any neighbor marked `*` below the
corridor floor (the cell edge on 5 GHz, the corridor floor on 2.4 GHz), at the effective maximum. Only configured
neighbors count: one that does not broadcast the client's WLAN or is offline still counts here (the WLAN-level view is
§7), nothing is said when configured neighbors exist but none can be evaluated (row 7), and a disabled Minimum RSSI gets no advisory. With no configured neighbor the advisory also appears without a scan or in a DFS wait: it rests on the configuration. An access point
missing from the neighbor configuration gets its own finding and nothing here.

## 7. Handoff Suggestions (802.11v)

> **Terminology note:** since UniFi Network Application 10.4.57, the controller UI labels this setting
> "Handoff Suggestions (802.11v)"; the tool uses that label. The API field (`roaming_assistant_na_*`)
> keeps its name. The controller also sends a `roaming_assistant_6e_enabled`
> counterpart (live-verified on 10.6.106); for a WLAN on 6 GHz the compliance check shows it as a separate,
> not evaluable result, because 6 GHz is detect-only.

Handoff Suggestions (802.11v) lives on the WLAN (`roaming_assistant_na_enabled`/`_rssi` in `wlanconf`): one value per
SSID, broadcast across the access points its AP groups name (`ap_group_mode: all` means every access point
of the site). The tool reports it as a **compliance check** next to Fast Roaming, with a target aggregated
over the broadcasting access points:

```text
SSID_peers(AP) = configured neighbors(AP) ∩ broadcasting_APs(WLAN), online ones only

for each broadcasting AP with SSID peers:
    weakest   = min(SSID peer readings of this AP at the peer)   # measured or predicted by reciprocity
    downlink  = TX_LO(5 GHz) + ROAM_OFFSET_DB
    if weakest < TX_LO: downlink = weakest − ROAM_MARGIN_DB      # capped by coverage
    downlink  = clamp(downlink, ROAM_FLOOR, ROAM_CEILING)
    uplink    = downlink − (P_AP_effective − P_client)             # what the controller compares against

WLAN target = clamp(min(uplink over the broadcasting APs), ROAMING_ASSISTANT_MIN, ROAMING_ASSISTANT_MAX)
```

`P_client` is selected separately for each broadcasting AP's current 5 GHz block using the same
configurable assumption as §6, before taking the WLAN-wide minimum. The report labels the assumption;
the value is not a measurement of any associated phone's uplink.

`ROAMING_ASSISTANT_MIN` and `ROAMING_ASSISTANT_MAX` are −80 and −60 dBm, the stops of the controller's Handoff
Suggestions slider (observed on Network 10.6.106). A value outside that range cannot be configured: an access
point at 23 dBm on 5 GHz derives −84 dBm from the −75 dBm floor (−75 − (23 − 14)). The report then names the
derived value and the range, the target is the nearer end, and a WLAN that has Handoff Suggestions (802.11v) enabled at it
passes the check when its profile expects it enabled. The access point whose own value lies below the range then
fires at a stronger downlink signal than that value, by the distance from that value to the lower limit.

Defaults: `rf.roam_offset_db` 0 (the trigger sits at the lower corridor edge; Apple's published client scan triggers are
−70 dBm on iPhone/iPad and −75 dBm on Mac, support document 102002 — they start the client's own search for a better
access point and are not a controller threshold), margin 5 dB, floor −75 dBm (the macOS trigger), ceiling −65
dBm (higher would make clients roam while well inside a
cell). All four are tunables under `rf.*`. Every AP whose value equals the minimum is a limiting AP; ties are
all reported.

Ubiquiti describes the mechanism as BSS transition frames that tell a client it will be dissociated once it drops
below the threshold, and suggests a value "below -70 dBm" (UniFi WiFi SSID and AP Settings Overview). A
value that is not below −70 dBm (an access point transmitting little above the client's power, a high ceiling or a
high client power) gets an `info` finding for each WLAN that is enabled and whose profile expects Handoff Suggestions;
the report prints the derived value either way.

Incomplete data never produces a silently optimistic value: a broadcasting AP without a configured neighbor
that also broadcasts the WLAN, a missing peer reading, an unresolvable AP group or a group member that is
not an access point of the site, an access point in its DFS check and an access point whose reported power is not usable mark the WLAN `Incomplete` with the reason, and no threshold is passed to the
check. A WLAN not broadcasting 5 GHz is `N/A`; a single-AP WLAN has no hand-off target and is `N/A` too.
Whenever a 5 GHz transmit-power change is pending on a broadcasting AP, the report notes that the threshold
follows the effective power — apply the power change first.

The `roaming_assistant` profile field decides only whether the assistant is expected **enabled**; the
threshold itself is never profile-driven. The check's expectation carries the derived threshold whenever the
analysis produced one (`Enabled, -78 dBm`), also when the assistant is off or the controller reports no value,
so the report always shows the value to set. There is no per-radio fallback: a controller without the WLAN-level
field gets an `Incomplete` check that says so.

## 8. Channel Checks

Geometry in use always comes from the radio statistics (a radar move takes a fixed radio elsewhere; a
configured channel that differs from the one in use is reported). Two graphs over the site's access
points: the configured adjacency, and the **heard graph** — own access points whose median reading of each
other is at or above −82 dBm, the IEEE 802.11 CCA level at which an OFDM receiver must defer to a 20 MHz
transmission (equal to the 6 Mb/s minimum sensitivity of Table 17-18). The level is the one for the primary 20 MHz
channel; the check applies it to any overlap, including overlap only in a secondary channel, where the standard's
levels differ. It is a simplified contention indicator, not a prediction of what a receiver defers to.

- **Overlap** between configured neighbors (5 GHz: bonded blocks within a UNII range; 2.4 GHz: 20 MHz
  plus a 2 MHz guard, this tool's choice, so the common 1/6/11 plan stays disjoint; a 40 MHz block follows the secondary channel when the
  controller reports it) is an advisory with the free candidate channels from the controller's own
  candidate list.
- **Co-channel contention** between any two own access points that hear each other at or above the CCA
  level on an overlapping channel is an advisory, configured pair or not.
- **Reuse feasibility**: the component of the union graph (heard ∪ configured) must be colorable with the
  channels available — three on 2.4 GHz, the number of disjoint blocks of the widest width inside the
  candidate set on 5 GHz. The old width budgets (60/320 MHz) are gone. Without a channel list from the controller
  the 5 GHz hints and this check are skipped and the report says so, because the usable 5 GHz channels depend on the
  country.
- **Channel AI**: an auto radio managed by Channel AI is reported, not recommended — Ubiquiti documents it as
  changing channels only ("channel width and transmit power remain unchanged"), and a Channel AI run would overwrite
  channel advice; the layout is an information line ("if this persists across
  runs, pin channels or add exclusions"). An auto radio without Channel AI gets a "pin channels" advisory;
  a fixed radio is always judged. A channel on the Channel AI blacklist is an advisory.
- **40 MHz on 2.4 GHz** covers two of the three non-overlapping channels and is an advisory by itself.
- **DFS**: channels 52–144 (union of the ETSI, FCC and Japanese rules); a radio in its channel availability
  check is skipped with the wait time (60 s, 600 s on 120–128).
- **Foreign networks** are counted per radio (strongest reading, how many overlap the channel in use); no
  foreign name leaves the scan.
- **6 GHz** radios are detected and reported as their own band but not evaluated: no corridor, power or channel
  rule applies to them until a 6 GHz scan model and test hardware exist.

### Optional site-wide channel proposal (`run --extended`)

The default text report starts with its result and the transmit-power table, then lists the WLANs and the access points the way the controller UI does, followed by the RF notes and the evidence gaps.
`--details` retains the complete per-WLAN and per-radio evidence. The extended view displays a channel move only for a recommended
site-wide assignment. When any radio on a band changes channel, the report defers power and Minimum RSSI advice
for every AP on that band until a new run: effective TX limits and neighbor readings may change even on a radio
whose own channel stays fixed. A pending transmit-power change similarly defers the Minimum RSSI verdicts of that
radio's band until the new effective TX is observed. The Handoff Suggestions (802.11v) threshold of a WLAN is aggregated over the
access points that broadcast it, so a failed Handoff Suggestions (802.11v) check waits when one of them moves its 5 GHz channel
or has a 5 GHz power change pending, or, after a channel move, when the band's power advice waits; a check that
does not depend on those (the profile expects the assistant off) never waits. The analysis marks this advice as
deferred (`deferred_by` in the JSON, `channel_plan` or `tx_change`); the summary, the detailed text, the result
counts (`derived.pending_tx_changes` counts the power changes that can be applied now, `derived.waiting_items` the
changes and failed checks that wait) and the JSON all read that mark. The power-change deferral applies to every
`run`, not only to `--extended`. An Auto radio assigned its observed primary must be pinned
there to preserve the proposed layout, in both views. Unavailable plans, conditional Minimum RSSI values and downlink
power trials are not presented as settings to apply. The default text view is a short decision view of the same report;
`--details` prints the full evidence and JSON carries all of it (the new JSON fields are additive).
The scan state of a site is one fact, `scan.state` in the JSON: `scanned`, `skipped` (neighbor pairs exist and `--no-scan`
was given) or `not_configured` (no neighbor pair, so no scan). A site that is not scanned says so in Data quality and never
ends in a bare `No changes recommended.`; a scanning site that scanned nobody names why (absent or offline access points).

The extended section uses the same controller snapshot and neighbor scans as the ordinary report;
it makes no extra request and changes no setting. It plans 2.4 and 5 GHz independently. For each online
radio it preserves the observed width and draws primary candidates from the controller's Channel AI list,
excluding blacklisted channels (a 5 GHz blacklist entry excludes every block that overlaps the entry's own block; the
ordinary `channel_in_blacklist` advisory uses the same overlap rule, so an entry that overlaps a radio's block is
reported even when its channel or width differ) and DFS blocks on radios not
known to support DFS. Without a controller list,
only 2.4 GHz falls back to 1/6/11. A 5 GHz list is never guessed from a country number. On 5 GHz, primaries
within one bonded block are equivalent for this model: the current primary is retained if it belongs to
the block, otherwise the lowest listed primary represents it.

The proposal uses the stronger of the two measured, per-direction median AP-to-AP readings for each pair,
at the transmitting AP's current primary. Pairs at or above −82 dBm are consequential. This is a proxy
at the receivers' locations; it is not airtime. A configured pair without a measured direction makes the
whole band unavailable. Unconfigured pairs without readings remain unknown. Each scanner's visible foreign
BSSID is counted once using its strict-majority frequency and median signal across usable passes; a tie or
unknown frequency is a reported data gap. Foreign bandwidth is unknown and treated as 20 MHz. BSSIDs and
SSIDs never leave the analysis. An off-channel `iw scan` does not prove that unsighted channels are empty.

Assignments are ranked lexicographically: first the sum of `1 + (RSSI + 82)` over consequential own AP
pairs assigned overlapping blocks, then possible additional co-channel pressure from a higher candidate TX
ceiling, known losses of effective TX, the same proxy over visible foreign BSSs that overlap each proposed
radio, the number of changed radios and the channel tuple. The foreign term only breaks ties in own AP
pressure, power risk and power loss. The report shows the before/after conflict count and proxy, including residual overlaps when there
are more mutually heard APs than disjoint channels. It recommends changes only when the own AP proxy strictly
improves, the possible total pressure remains below the current proxy, and no selected radio has a known
lower power ceiling than its observed TX. It never calls residual reuse unavoidable or predicts throughput.
Two radios are coupled exactly when some choice of their channels gives their measured pair a cost: the pair is heard at −82 dBm or stronger on overlapping channels, or a candidate channel with a ceiling above the sender's observed TX lets the receiver, which measured the sender, hear it at −82 dBm or stronger and above the pair's current level on overlapping channels. A pair that can never cost anything does not link two searches. Radios that are not coupled form separate
groups; within a coupled group one radio's gain can still compensate for another radio's risk. Each group is searched on its own and changes only if it satisfies the
conditions above; a group without an improvement keeps its observed channels, and the groups' search spaces add up
instead of multiplying. Each group is first searched with a deterministic greedy seed and a local search from the
greedy layout and from the observed layout; the best acceptable result is the first bound of an exact enumeration of the
group's radios that have a choice (radios with a single candidate are constants and do not multiply the search). The
enumeration drops every partial assignment whose keys (own pressure, power risk, power loss, foreign pressure, moved
radios) already exceed that bound in the order of the ranking, or that has lost power, or whose own pressure plus power
risk is no longer below the observed pressure; it visits the more strongly coupled radios first. The effort is a count
of candidates considered, not a time: `rf.plan_search_budget` per group of coupled radios (default 8,000,000; a quarter
of it for each of the two local-search starts and half of it, rounded up, for the enumeration), so the same input gives
the same plan on every host. When the enumeration finishes inside its share the plan is the proven optimum (`exact`);
otherwise the best plan found is reported as `heuristic`, text and JSON say that optimality is not proven, and the
budget is shown with the plan. A site with several groups that all spend their budget takes the sum of their times.
At most 128 radios take part per band, a documented scope limit that also bounds the number of such groups and so the
total; sites with more than 128 participating radios per band are marked unavailable.

The same SSH scan call reads a bounded `iw phy` power table from the PHY attached to an UP AP-mode
interface, per band (§4 uses both). It does so on every scan, with or without `--extended`; the access points only answer read-only queries
that the script already makes (`SECURITY.md` lists them). A table from another PHY on the same AP is not interchangeable. For a candidate bonded block,
the weakest reported 20 MHz limit is projected to a conducted TX ceiling after the controller's antenna
gain and the setting's limit: the configured value in Custom mode, the hardware maximum under High and Auto; the
fixed Low and Medium levels are unknown. The driver-dependent projection is used only when the observed current
TX is usable and agrees with the current channel's projection within 1 dB; every candidate ceiling is then shifted by that rounding
step, so a candidate in the same sub-band shows neither gain nor loss. Missing, zero, changing or inconsistent PHY
tables remain unknown; an unknown candidate has no inferred gain. The projection is an **upper bound**, not
a measurement of future TX. For a measured AP pair, a possible TX increase raises the transmitter's
directed beacon RSSI proxy; it can create co-channel pressure even when the current signal is below −82 dBm.
A lower ceiling never removes a currently measured conflict from the score.

The report can separately show one higher-ceiling channel per AP as a **downlink power trial** with its
maximum possible dB difference, measured AP overlaps and DFS CAC time. This trial is not an automatic
channel-change recommendation. A stronger AP does not improve the client's transmit power or establish
two-way coverage; verify both directions after a controlled channel change. An empty or failed band scan
suppresses the plan and all power trials, regardless of a readable PHY table.

Unknown channel geometry, an observed fixed channel moved by radar or the controller, an active DFS wait,
2.4 GHz at 40 MHz, a Channel AI-managed auto radio, an automatic radio without any Channel AI state from the
controller, settings the controller sent only partly, a configured neighbor that is offline, a missing usable scan
from any participating AP, or missing candidate data suppress a band plan with an explicit reason. An offline radio
that is nobody's configured neighbor is left out and named as a data gap. A candidate list is a controller policy
set rather than a per-radio regulatory guarantee, so the detailed report labels a change a **candidate recommendation**.
Re-run after any channel change: DFS moves and channel-specific transmit-power caps can change the evidence.
`--extended --no-scan` prints the unavailable reason for both bands.

## 9. Airtime and Clients

**Airtime.** Per radio the report shows the channel utilization, the access point's own receive and transmit
share, the transmit retry rate, the satisfaction score and the client count, as values. No sourced threshold
separates a busy radio from a troubled one, so nothing is judged and no recommendation rests on these figures. A
value the controller marks as absent (satisfaction `-1`) is shown as absent, not as zero.

**Clients** (`--clients`). The associated clients are read as signal strengths only; no MAC address, host name or
IP address is read, kept or printed. Only wireless clients count, and only those whose signal is a plausible
reading (strictly between −100 and 0 dBm) and whose access point and radio the snapshot knows. Per radio the
report shows how many clients there are, the weakest signal, and how many sit below that radio's recommended
Minimum RSSI. The comparison uses the same reference as the controller: the signal an access point measures from
its client, the uplink. Client counts appear only for a radio that receives a Minimum RSSI recommendation: it has
configured neighbors and a usable effective power, was scanned, and is neither offline nor waiting for the DFS
channel availability check; with `--no-scan` none appear. Sightings that cannot be placed on a radio (an unknown
access point, no signal) are counted once per site and named as such.

## 10. Model Limits

- AP-to-AP RSSI is a proxy for cell overlap at the neighbor's location, not a client link budget: a
  client transmits with less power than an access point (the `rf.client_tx_dbm` conversion assumes a
  typical client), loses 1–7 dB to the body, and sits at desk height under a ceiling antenna's elevation
  pattern — effects as large as the whole preset span.
- Beacons are 20 MHz frames at the radio's full target power; 80/160 MHz data at the same total power has
  6/9 dB less power per 20 MHz, and the high MCS rates are backed off and do not follow a reduction until
  the configured power drops below their own target. A reduction shrinks the roaming footprint more than
  the throughput footprint.
- The ITU-R P.1238 model is defined for a base station and a portable terminal; the tool applies it to
  the ceiling-to-ceiling path. The exponent enters only through the 60 % reading on 2.4 GHz, so the error
  is the ceiling-to-client difference, not n.
- MediaTek (U6) and Qualcomm (U7) receivers read the same beacons with systematic differences of several dB;
  the receiver-difference line makes that visible, the model does not correct it.
- Under automatic power or Channel AI the advice competes with the controller; the report says which
  mode a radio runs in and judges the effective state.
- Off-channel scans interrupt service on the serving radios; run scans off hours.
- The tool sees no non-WiFi interference, no client MCS or retry statistics, no roaming timing, no packet
  captures. Recommendations are static-analysis heuristics, not runtime KPIs.

## References

- **IEEE 802.11-2020**: Table 17-18 (minimum sensitivity, 6 Mb/s −82 dBm), OFDM PHY CCA requirements
  (17.3.10.6), RCPI measurement accuracy (±5 dB), Annex E channel sets
- **ITU-R P.1238-10**: [Propagation data and prediction methods for the planning of indoor radiocommunication systems and radio local area networks in the frequency range 300 MHz to 450 GHz](https://www.itu.int/dms_pubrec/itu-r/rec/p/R-REC-P.1238-10-201908-S!!PDF-E.pdf), Table 2 and §3
- **ETSI EN 301 893** (5 GHz EIRP limits, TPC, channel availability check durations) and the Linux
  `wireless-regdb` (`country DE`)
- **Cisco**: [Site Survey Guidelines for WLAN Deployment](https://www.cisco.com/c/en/us/support/docs/wireless/5500-series-wireless-controllers/116057-site-survey-guidelines-wlan-00.html) — 25 dB SNR, −67 dBm edge, at least two access points heard at −67 dBm, 20 percent cell overlap
- **Apple**: [Wi-Fi roaming for iPhone, iPad and Mac](https://support.apple.com/en-us/102002) — client roaming triggers
- **Ubiquiti**: [Understanding and Implementing Minimum RSSI](https://help.ui.com/hc/en-us/articles/221321728-Understanding-and-Implementing-Minimum-RSSI), the U6 Lite and U7 Lite tech specs (transmit power, antenna gain)
- **Cisco**: [RRM white paper, TPC](https://www.cisco.com/c/en/us/td/docs/wireless/controller/technotes/8-1/mobility_express/b_RRM_White_Paper/b_RRM_White_Paper_chapter_0101.html) — third loudest neighbor, −70 dBm default threshold, 6 dB and 3 dB hysteresis
- **Ubiquiti**: [UniFi WiFi SSID and AP Settings Overview](https://help.ui.com/hc/en-us/articles/32065480092951-UniFi-WiFi-SSID-and-AP-Settings-Overview) (Handoff Suggestions below −70 dBm, Minimum RSSI), [UniFi Channel AI](https://help.ui.com/hc/en-us/articles/37367741854743-UniFi-Channel-AI-and-Automated-WiFi-Optimization)
