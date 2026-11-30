# Network of Pretend Endpoints (NOPE)
If you have ever built a cyber range or CTF on normal human hardware, you have probably run into a depressing math problem.

You want the network to feel like an actual lived-in enterprise instead of three lonely VMs huddling together in a `/24` practically waving a neon sign that says **`HI, WE ARE THE ONLY IPS THAT REPLIED, PLEASE HACK US`**. Great. So you go to spin up 100 Windows 11 workstations on your 32 GB, 8-core server. One Windows VM wants 4 GB of RAM just to sit idle and contemplate Windows Update. #Fun

## Nothing Is Real. Everything Is Make-Pretend.

Here is the secret behind Network of Pretend Endpoints: **none of these machines exist.**

There are no VMs. There are no containers. There is no process per host, no thread per host, no `lsass.exe` to dump, no C: drive, and no actual HP LaserJet sitting in accounting waiting to ruin somebody's Tuesday. We don't even give the decoy IPs to the Linux kernel.

Instead, one compiled C binary (`lbr`) sits on a dedicated, addressless Linux Ethernet interface, pulls raw frames straight off the wire, and professionally gaslights reconnaissance tools into believing an entire office park lives on that subnet.

* Ping `.100` through `.199`? Every single one answers from its own deterministic MAC address.
* Run `nmap -O`? The TCP options, window sizes, IP IDs, TTLs, ECN flags, and weird `T2`–`T7` / `U1` / `IE` probe quirks come back shaped like the target OS instead of the Linux host underneath.
* Run `nmap -A`, `smbclient`, or RDP/NTLM enumeration against a pretend Windows 11 workstation? It negotiates up through SMB 3.1.1 (with SHA-512 preauth integrity), spins up TLS 1.2 + CredSSP on `3389/tcp`, hands back consistent NetBIOS and DNS domain identity (`S0ZSSF5.portnull.local` on `PORTNULL`), and then slams the door in your face with `STATUS_LOGON_FAILURE` the second you try to authenticate.

Because you aren't supposed to pop the pretend endpoints. They have nothing inside them to pop. Their entire job is to make players do actual reconnaissance instead of shooting at whatever moves first.
