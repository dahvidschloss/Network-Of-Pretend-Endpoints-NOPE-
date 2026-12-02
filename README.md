# Network of Pretend Endpoints (NOPE)

If you have ever built a cyber range on normal human hardware, you know the math: 100 Windows VMs on a 32 GB server. Each one wants 4 GB of RAM just to sit idle, download updates, and ask whether you have tried turning it off and back on. Your server fans achieve liftoff and you get a power bill that even datacenters wouldn't pay. #Fun (They don't pay for power anyways)

NOPE's solution is an office full of convincing liars (sorta like Deloitte). One C process answers for many **pretend** hosts on an addressless Linux Ethernet interface. They answer ARP, ping, selected TCP/UDP and Nmap OS probes with per-host fingerprints and service responses. There is no Windows kernel, printer, shell, file system or exploit target behind them. The HP printer can jam though, gotta be careful with that one.

TLDR The point of this project is replicating realistic reconnaissance without paying the RAM bill.

## What is in this release

`src/`, `lbr.proto` and `Makefile` build the single `lbr` binary.

`profiles/` holds the host fingerprints and default ports.

`examples/` holds deployment configs.

`tools/nmap_profile.py` creates and calibrates host profiles **offline**; Python is not needed to run NOPE.

`tools/setup_faker_iface.sh` prepares a Linux exercise NIC. There is no prebuilt executable in Git.

| Example | Hosts | Subnets | Purpose |
| --- | ---: | --- | --- |
| `examples/template.json` | 3 | `10.50.10.0/24` | Valid, editable schema example; its printer moves HTTP from 80 to 8080 and one hostname is overridden. See below for key explainations. |
| `examples/single-subnet-11-hosts.json` | 11 | `10.50.10.0/24` | 10 Windows 11 workstations and one HP LaserJet 1320. |
| `examples/multi-subnet-100-hosts.json` | 100 | `10.50.10.0/24`, `10.50.20.0/24` | 45 Windows 10, 45 Windows 11, 10 HP printers, one exercise NIC. |

> [!TIP]
> Probably should change the **example addresses**. Your scanner needs a route into each exercise subnet. NOPE does not install routes or create VLANs; `vlan_id` is a label for a VLAN-backed NIC you configure outside NOPE. Get the network path wrong and ARP bout to get real confused.

## Build and run

### Build on Debian/Ubuntu

```sh
sudo apt update
sudo apt install build-essential pkg-config libjansson-dev libssl-dev libgrpc-dev libprotobuf-c-dev protobuf-c-compiler
make
./build/lbr --check --config examples/single-subnet-11-hosts.json
./build/lbr --inventory --config examples/single-subnet-11-hosts.json
./build/lbr --interfaces --config examples/single-subnet-11-hosts.json
```

### Build on Arch Linux

```sh
sudo pacman -Syu --needed base-devel pkgconf jansson openssl grpc protobuf-c
make
./build/lbr --check --config examples/single-subnet-11-hosts.json
./build/lbr --inventory --config examples/single-subnet-11-hosts.json
```

> [!NOTE]
> This is the normal dynamically linked build; Arch's rolling packages may need a rebuild after library upgrades.

`--check` parses profiles, checks the population, and opens no packet sockets. Fix the reported errors before running. For an optional static executable, install your distribution's static dependency archives (including re2) and run `make static`; the output is `build/lbr-static`.

#### Set up the exercise NIC (Linux)

I've found that NOPE works best in hypervisors that run at the base metal layer, i.e  ESXi, Proxmox, etc.  VirtualBox and Vmware vDesktop add junk to the tcp sequencing data

When creating the exercise NIC, use these settings:

- Bridge it to the **target network**. If you need a VLAN, attach a separate NIC to the appropriate VLAN-backed network; NOPE does not tag frames itself.
- Leave this NIC without IPv4, IPv6, or a DHCP lease. NOPE owns the decoy IPs.
- Enable promiscuous mode on the hypervisor port if its policy requires it, and leave MTU at the network default.

Your other NIC to access the device from can have all the normal shenanigan you throw at it.

After building the binary edit the config's `interface` key to the actual **addressless** exercise NIC.

> [!WARNING]
> Keep it separate from the management or access NIC. **DO NOT HAVE AN IP ON THE EXERCISE NIC.** Yes, this warning is here twice. I'm that dumb, I've seen what happens.

For example, with `eth0` as the exercise NIC and `lo` as the management interface, run:

```sh
sudo sh tools/setup_faker_iface.sh eth0 lo
```

Replace those names with your actual interfaces. The script refuses to alter a NIC that already has an IPv4 address or route. Create the local control-socket directory, then run 
NOPE:

```sh
sudo install -d -m 0700 /run/lbr
sudo ./build/lbr --serve --config examples/single-subnet-11-hosts.json --socket /run/lbr/control.sock
```

That runs in the foreground.

In another shell, use NOPE's built-in client to check the running process:

```sh
sudo ./build/lbr ctl health --socket /run/lbr/control.sock
sudo ./build/lbr ctl inventory --socket /run/lbr/control.sock
```


#### Test it

From a host that has Nmap and a route into the exercise subnet, try

`nmap -n -O -p23,80,445,9100 10.50.10.100-110`.

If you don't have nmap on a host already.....wtf are you doing?

#### Other Read-only Commands

 - `--dns --config FILE` prints generated DNS names
 - `--interfaces --config FILE` lists unique exercise NICs
 - `sudo ./build/lbr --config FILE` runs without the management gRPC server.

> [!NOTE]
> Paths in the config, including host profiles and the log, are resolved relative to **the config file**, so launching from another working directory works.

## Deployment Config File

Start with `examples/template.json`.

It is real JSON I promise. The table below is its commentary of the currently accepted keys. Unknown keys and old config versions are rejected. 

Helpful tip: Run `--check` after edits.

### Top Level

| Key | Type | TL;DR |
| --- | --- | ---|
| `schema_version` | Integer |  Exactly `3`. Aint got much else to say about this one |
| `instance_id` | String | Deployment identity, up to 32 characters. Also participates in deterministic host placement through the SEED key. |
| `dns_domain` | String| DNS suffix for generated hosts, for example `example.test`. |
| `netbios_domain` | String |  **Optional**  short NetBIOS domain (up to 15 characters) for Windows identity. |
| `management_interface` | String | Name of the host's management NIC, or `lo` if management stays on loopback. gRPC itself always uses a local Unix socket. |

### Segments

| Key | Type | TL;DR |
| --- | --- | ---|
| `segments` | ARRAY | Array of 1–8 subnet definitions. **Subnets cannot overlap.** |
| `segments[].id` | String |Unique segment ID (up to 32 characters). Used in stable identity and placement through the SEED key. |
| `segments[].type` | String |  Descriptive network label only; does **not** restrict host profiles. Used in MKCC |
| `segments[].interface` | String |  Addressless Linux exercise NIC. Multiple untagged, nonoverlapping subnets may share one NIC. Else must be on their own NIC |
| `segments[].vlan_id` | Integer | **Optional** VLAN label, integer 1–4094. Omit for untagged. Attach separate NICs to VLAN-backed networks when required. |
| `segments[].cidr` | Structure String |IPv4 subnet served by this segment. **Structure:** `###.###.###.###/##` |
| `segments[].address_pool` | Structure String | `START-END` range or `"cidr"` for all usable addresses in `cidr`. Must fit enough available addresses after exclusions and pinned IPs.  **STRUCTURE**: `#.#.#.#-#.#.#.#`|
| `segments[].seed` | String | Text input to deterministic placement (up to 64 characters). Same config, same placement; change seed to reshuffle `host_dist: "seed"`. |
| `segments[].host_dist` | Restricted String | How the Ips should be assinged 1: `"seq"`: assigns usable addresses in order.  2: `"seed"`: deterministically shuffles them using `instance_id`, segment ID and `seed`. |
| `segments[].excluded_addresses` | Array of IPv4 strings | Required list of 1–64 reserved IPs: router, management, real devices and anything else NOPE must leave alone. The current parser does not accept an empty list. Example: `["10.50.10.1"]`. |
| `segments[].total_population` | Integer |  Host count for this subnet, 1–1024. Entire deployment is also limited to 1024 hosts. |


### Host Profiles

| Key | Type | TL;DR |
| --- | --- | ---|
| `segments[].host_profiles` | ARRAY | Groups making up the hosts. At most 64 groups across all segments. First group gets any unassigned count or percentage rounding remainder. |
| `host_profiles[].id` | String |  Unique group label within the segment. |
| `host_profiles[].os_profile` | String or null | Path to a runtime-ready host-profile JSON. Its fingerprint and `runtime.ports` own the default responses. Use explicit `null` for discovery-only hosts. |
| `host_profiles[].count`  | Integer | Sets the exact host count of `total_population` **CONFLICTS WITH `.percent` DO NOT USE BOTH** |
| `host_profiles[].percent` | Integer | Sets the host count from a percentage of `total_population`. **CONFLICTS WITH `.count` DO NOT USE BOTH** |
| `host_profiles[].naming` | Object | How the hosts should be named. See the accepted styles below. |
| `host_profiles[].ip` | Structured String | **Optional** fixed address for a one-host group. Other hosts are allocated around it. |


### Port Overrides

| Key | Type | TL;DR |
| --- | --- | ---|
| `host_profiles[].port_overrides` | ARRAY |Optional edits to this group's default ports. |
| `host_profiles[].port_overrides[].transport`| Restricted String | What transport protocol are you referring to. Only accepts  1: `tcp` 2:`udp`|
| `host_profiles[].port_overrides[].port`| Integer | The port in which you wish to modify |
| `host_profiles[].port_overrides[].state`| Restricted String | How the port should report to port scanners. Only accepts 1: `open`  2: `closed` 3: `filtered`|
| `host_profiles[].port_overrides[].handler`| Restricted String | The compiled handler to use for an open port. List of accepted compiled handlers can be found below |

### Host Overrides

| Key | Type | TL;DR |
| --- | --- | ---|
| `segments[].host_overrides` | ARRAY | **Optional** Conducts per-host fixes/edits. |
| `segments[].host_overrides[].index` | Integer | Indicates which numbered host you wish to edit in line. ex `1` overrides host 1's information with any of the indicated below. **IF USED REQUIRES ONE OF THE FOLLOW OPTIONS BELOW** |
| `segments[].host_overrides[].ip` | Structured String | manually sets the selected index's IP. |
| `segments[].host_overrides[].mac` | Structured String | manually sets the selected index's MAC. |
| `segments[].host_overrides[].hostname` | Structured String | manually sets the selected index's hostname. |

### Logging Options

| Key | Type | TL;DR |
| --- | --- | ---|
| `logging.file` | Structured String |Event log path. Relative paths resolve from the config directory. |
| `logging.max_bytes` | Integer | Max size per file, 4096–16777216 bytes; default 1048576. |
| `logging.max_files` | Integer | Total retained files, 1–32; default 3. Active file has the given name, `_2` is the previous, `_3` next oldest. On rollover the oldest is deleted. |
| `logging.events_per_second` | Integer |  Rate cap for event log writes, 1–20 per second. |
| `logging.status_interval_seconds` | Integer |  Status reporting interval, 1–60 seconds. |


### Accepted `host_profiles[].naming` Values

| Value | Description | Example Output |
|--- |--- | --- |
| `{"style":"numbered_role","prefix":"SVR"}` | Increments hostnames within the group using your prefix. | `SVR-001`, `SVR-002` |
| `{"style":"service_tag"}` | Generates a deterministic seven-character tag. Looks like Dell | `7P79EC2` |
| `{"style":"vendor_service_tag","prefix":"HP"}` | Same as above but adds a prefix option. Neat right? I hate myself | `HP-7P79EC2` |
| `{"style":"hostname","value":"SILLY-PC-01"}` | Sets an explicit name, up to 15 characters. **The group must contain exactly one host; the deployment may contain other groups.** | `SILLY-PC-01` |

### Accepted  `host_profiles[].port_overrides[].handler` Values

| Handler | Transport | Description | Host type Restriction|
| --- | --- | --- | --- |
| `tcp_probe` | TCP | Open probe port over TCP. Does not respond with an application response | Any |
| `rpc` | TCP | Emulation of Windows RPC endpoint | Workstation, server |
| `netbios_session` | TCP | Emulation of a NetBIOS session to include the passing of basic networking information | Workstation, server |
| `smb` | TCP | Emulates SMBv 3.1.1 replicates a v2 enabled, with signing enabled, but not required | Workstation, server |
| `rdp` | TCP | Emulates the Windows RDP handshake to include the SSL certificate used for it | Workstation, server |
| `iis10_http` | TCP | Emulates the WIndows IIS10 web server | Workstation, server |
| `nbstat` | UDP | Emulates the  NetBios name status workflow | Workstation, server |
| `hp_http` | TCP | Emulates the HP JetDirect HTTP web server | Printer |
| `hp_pjl` | TCP | Emulates the HP jetDirect PJL responses over 9100 | Printer |



### Building Host Profiles

The host-profile files under `profiles/` are a different JSON format.  Creating these from scratch would be a f**king nightmare so the tool `nmap_profile.py` will help create these

Requirements on the machine **creating** the profile:

- Python 3 
- A local Nmap OS database, usually `/usr/share/nmap/nmap-os-db`. Install the `nmap` package with `apt` or `pacman` if it is missing.

 What this script does: profile authoring.
 What it doesn't do: conjure real service banners

#### Step 1: Find the OS profile you wish to replicate

```sh
python3 tools/nmap_profile.py list --db /usr/share/nmap/nmap-os-db --contains 'Windows 10 1909'
```
This returns matching Nmap fingerprint names and their line numbers. Pick the record from **your** database.

#### Step 2  Pull that bad boy out and build it into the LBR format needed

Now we can pull the profile into a LBR formatted JSON file. Change `--contains` to `--name` This must be the exact match of the host you wish to replicate.

Provide `--line` as well to tell the script where the object starts since there can be several variants of the host OS

> [!NOTE]
> `--line` may differ between Nmap database versions. Run `list` against the same database you use for `import`; copying somebody else's line number is a great way to build the wrong damn host.

```sh
python3 tools/nmap_profile.py import --db /usr/share/nmap/nmap-os-db --name 'Microsoft Windows 10 1909' --line 107973
```
If you wish to add the default host configuration for ports with the profile builder you can do so by adding the `--port` flag the format for this

`transport` /`port`=`handler`

The only time this changes is on `--ntlm-version` which you denote the NTLM version you wish to implement

Example:
```sh
--port tcp/80=iis10_http --port tcp/135=rpc --port tcp/139=netbios_session --port tcp/445=smb --ntlm-version 10.0.18363
```

All together:
```sh
python3 tools/nmap_profile.py import --db /usr/share/nmap/nmap-os-db --name 'Microsoft Windows 10 1909' --line 107973 --port tcp/80=iis10_http --port tcp/135=rpc --port tcp/139=netbios_session --port tcp/445=smb --ntlm-version 10.0.18363 > profiles/my_win10_1909.json
```

#### Step 3: Test and calibrate ISN jitter

If Nmap gives you a 97–99% OS guess, inspect the fingerprint before touching the jitter. `SEQ` may be off, or another probe field may be the bastard. `calibrate` adjusts only TCP ISN jitter.

First create a deployment configuration with only the new profile as a single host

Then scan the host with the following options and output that to a txt file

```bash
nmap -n -O --osscan-guess -p23,80,9100 TARGET -oN scan.txt
```
Ensure the results contain `SEQ` observations and both an open and a closed TCP port. Run Nmap with scan privileges from a host that can actually route to the decoy.

Then bring it over to our host with the profiler tool and run a `compare` and `calibrate` against the profile

```bash
python3 tools/nmap_profile.py compare --db /usr/share/nmap/nmap-os-db --name 'Microsoft Windows 10 1909' --line 107973 --subject scan.txt
python3 tools/nmap_profile.py calibrate --profile profiles/my_win10_1909.json --subject scan.txt --in-place
```

`calibrate` adjusts the profile's TCP ISN jitter values from those observations. Recheck the edited deployment config with `./build/lbr --check --config YOUR_CONFIG.json`, then redeploy the profile and scan again.

```bash
nmap -A TARGET
```

Compare the new result with the previous one. If Nmap still has no exact match, inspect the remaining fingerprint fields. Don't keep beating the jitter like it owes you money when `IE` or `U1` is the problem.

 `--target` can run Nmap locally instead of reading `--subject`, but only if the machine running the tool has the right route and scan privileges.

 Repeat the Nmap check after calibration. If it says no usable `SEQ`, check reachability and the scan output before editing numbers by hand.


#### Additional profiler options

 `--scan scan.txt` imports observed open TCP ports from an Nmap scan during `import`.

 `import` creates an OS-Only runtime candidate with a generic probe port

 `--reference-only` outputs a non-runnable reference record.

 `--host-type` override the inferred type

 `--open-port` overrides the generic probe port


## Setting up gRPC control and a customer receiver

Start NOPE with `--serve` and `--socket` as shown above. The endpoint is a **local Unix socket** at `/run/lbr/control.sock`, with restricted filesystem permissions. It does not listen on TCP. A customer receiver can connect on the same trusted Linux host for another machine, build an authenticated relay in your own management plane.

NOPE ships a basic client as `lbr ctl`. If you are integrating it into your own control plane, generate client code from `lbr.proto` and dial that Unix socket. The CLI commands below are good sanity checks before you debug your own client into the ground.

`lbr.proto` is the contract for generating client stubs in your preferred language.

| RPC | Input → output | What comes back |
| --- | --- | --- |
| `Health` | `Empty` → `HealthReply` | `api_version`, desired config `revision`, `applied_revision`, `enabled`, `runtime_active`, `ready`. |
| `Inventory` | `Empty` → `InventoryReply` | `json` string containing `instance_id`, domains, segments and generated hosts. Parse the JSON string after decoding protobuf. |
| `GetConfig` | `Empty` → `ConfigReply` | Current config JSON string and revision. Treat it as sensitive configuration. |
| `ApplyConfig` | `expected_revision`, `json` → `OperationReply` | Validates and applies new config; response includes health and `rolled_back` if application failed and previous state was restored. |
| `SetEnabled` | `expected_revision`, `enabled` → `OperationReply` | Enables or disables packet responses; response includes updated health. |

Currently there is **no event stream** and no per-probe activity RPC. Probe events go to the configured log file. 

Polling `Inventory` gives you the configured hosts, not a live feed of who scanned them.

A customer receiver can poll `Health` and `Inventory` at the interval it needs and forward those snapshots through its own authenticated channel. If you need probe activity, consume the event log separately.

#### Update configuration on the fly

v1 accepts two write operations: `ApplyConfig` replaces the deployment config, and `SetEnabled` turns packet responses on or off. Both require the current revision:

1. Call `Health` or `GetConfig` and copy its `revision`.
2. Send that value as `expected_revision` with `ApplyConfig` or `SetEnabled`. If it changed, reread state and retry with the new revision.
3. Check `ready` and `runtime_active` after the write. `enabled` alone does not prove the packet engine is answering. `revision` and `applied_revision` can differ after a failed apply.

`ctl apply` reads a local JSON file and sends its contents to the running process. Recheck the revision before **each** write; a stale one gets rejected.

The CLI can be used as a reference client:

```sh
sudo ./build/lbr ctl health --socket /run/lbr/control.sock
sudo ./build/lbr ctl inventory --socket /run/lbr/control.sock
sudo ./build/lbr ctl get-config --socket /run/lbr/control.sock
sudo ./build/lbr ctl disable --revision THE_CURRENT_REVISION --socket /run/lbr/control.sock
sudo ./build/lbr ctl enable --revision THE_CURRENT_REVISION --socket /run/lbr/control.sock
sudo ./build/lbr ctl apply examples/template.json --revision THE_CURRENT_REVISION --socket /run/lbr/control.sock
```
