# SecDB - Security Feeds

Security feeds for SecDB (https://secdb.nttzen.cloud).

## ConfusedTCP

**Category:** Memory Corruption (buffer overflow, UAF, heap overflow)

**Disclosure date:** 2026-12-29

### References
- https://agus.red/ConfusedTCP (ConfusedTCP, research)


### [CVE-2026-157840](https://secdb.nttzen.cloud/cve/detail/CVE-2026-157840)

In the Linux kernel, the following vulnerability has been resolved:

ipv4: ignore ICMP errors for IPv6 sockets that never send IPv4

tcp_v4_err() and udp_err() look up the socket that sent the quoted
packet by its IPv4 address fields, and can find an IPv6 socket that
never sends IPv4. Such a socket holds the LOOPBACK4_IPV6 placeholder
(127.0.0.6) in those fields, which a remote sender can write in the
quoted header, and a UDP socket bound to :: is found by port alone.

The IPv4 handler then acts on the IPv6 socket. A Fragmentation Needed
caches an IPv4 route in it, which the next IPv6 transmit reads as an
rt6_info, 32 bytes past the end of the rtable:

  BUG: KASAN: slab-out-of-bounds in ip6_xmit+0x141/0x1020
  Read of size 8 at addr ff110000110c19d0 by task v4mapped_rtable/239

A destination unreachable aborts a pending IPv6 handshake, and
ipv4_sk_update_pmtu() reads a cached rt6_info as an rtable.

This is remotely reachable in at least three ways. A TCP child that
cookie_v6_check() creates from an ACK with a v4-mapped source address is
hashed by the placeholder (2^29 guesses for the cookie). An ordinary IPv6
connection is found the same way if its hash equals the hash of the
placeholder tuple (2^32 attempts, as long as nothing leaks the keys).
The third way is an L2TP tunnel socket over UDP/IPv6 bound to ::, which
is found by port alone.

Fix this where the handlers act on the socket:
- tcp_v4_err() ignores the error if the socket sends IPv6: its
  icsk_af_ops build an IPv6 header, or it is a request made from an
  IPv6 SYN. The address alone is not enough, as an IPv6 connection can
  have a v4-mapped local address.
- udp_err() and __udp4_lib_err_encap() ignore an IPv6 socket whose
  local address is neither :: nor v4-mapped, and ipv4_sk_update_pmtu()
  leaves a cached route of another family alone. The latter covers an
  unconnected kernel L2TP socket bound to ::, which sends IPv6.

Also, make mptcpv6_handle_mapped() and mptcp_subflow_tcp_fallback() use
WRITE_ONCE() so this can't introduce a data race with tcp_v4_err(),
which now reads icsk_af_ops even while the user owns the socket.

Tested on v7.4-rc7 and on stable 7.3, 6.18, 6.12, 6.6 and 6.1 with KASAN.
Without the patch, a forged ICMPv4 error triggers the report above
through each of the three routes; with it, none do. v4-mapped sockets
and dual-stack sockets that send IPv4 still get their ICMP errors.

I found the second and third remote routes during an LLM-based variant
analysis of netdev patches that had KASAN reports. Hyunwoo Kim found the
first route.

[![CVE-2026-157840](https://secdb.nttzen.cloud/cve/card/CVE-2026-157840)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-157840)


---

## Halo2Shell

**Disclosure date:** 2026-12-28

### [CVE-2026-160777](https://secdb.nttzen.cloud/cve/detail/CVE-2026-160777)

HaloPSA prior to 2.250.115, and beta builds prior to 2.264.9, contains an authentication bypass vulnerability in the /api/Tickets endpoint, where setting the Slack import flags _isimport and _importtype to slack causes an anonymous request to be treated as a trusted import. Unauthenticated attackers can submit nested extra_actions, including asset records with caller-defined custom fields whose sqllookup value runs arbitrary SQL as the HaloPSA database login, to create an Administrator API application, reset administrator passwords, and delete tickets.

[![CVE-2026-160777](https://secdb.nttzen.cloud/cve/card/CVE-2026-160777)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-160777)


---

## Escape2Shell

**Category:** Code/Command/Log/Template Injection, Remote Code Execution

**Disclosure date:** 2026-12-17

### References
- https://opensec.in/blog/escape2shell-cve-2026-128988 (escape2shell (CVE-2026-128988): 18-year-old pre-auth command injection in PHP's shell escaping, research)


### [CVE-2026-128988](https://secdb.nttzen.cloud/cve/detail/CVE-2026-128988)

Shell escaping bypass with legacy charsets can lead to command injection.

escapeshellcmd(), escapeshellarg() and the escaping of the fifth argument of mail() copy the bytes of a multibyte character, as determined by the LC_CTYPE locale, without checking them for shell metacharacters, and assume that the shell uses the same charset. With a charset whose trail bytes include ASCII, such as GBK, GB18030, Big5 or Shift_JIS, selected with setlocale(), inherited by a locale-aware /bin/sh such as bash, or used as a double-byte Windows ANSI code page, a metacharacter or the closing quote can remain unescaped. An attacker who controls data escaped this way for a shell command can execute arbitrary commands with the privileges of the PHP process.

This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

[![CVE-2026-128988](https://secdb.nttzen.cloud/cve/card/CVE-2026-128988)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-128988)


---

## Oracle24Shell

**Category:** Remote Code Execution

**Disclosure date:** 2026-12-16

### References
- https://www.oracle24shell.com/ (Oracle24Shell by Xint, research)


### [CVE-2026-127507](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127507)

Vulnerability in the XML Database component of Oracle Database Server.  Supported versions that are affected are 19.3-19.32,   21.3-21.24 and   23.4.0-23.26.3. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTPS to compromise XML Database.  Successful attacks of this vulnerability can result in takeover of XML Database. CVSS 3.1 Base Score 9.8 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).

[![CVE-2026-127507](https://secdb.nttzen.cloud/cve/card/CVE-2026-127507)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127507)


---

## Dirty Wrap

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-12-16

### References
- https://agus.red/DirtyWrap (Dirty Wrap: any user becomes root through kTLS, research)


### [CVE-2026-145930](https://secdb.nttzen.cloud/cve/detail/CVE-2026-145930)

In the Linux kernel, the following vulnerability has been resolved:

tls: set the copy cursor before cloning plaintext

tls_sw_sendmsg_locked() copies into the open record by cloning space
with tls_clone_plaintext_msg() and filling it with
sk_msg_memcopy_from_iter(), which starts at sg.curr and sg.copybreak
as left by whatever last added to the record. The copy trusts other
paths to leave that cursor in the right state, and they have not.

Since commit d829e9c4112b ("tls: convert to generic sk_msg interface"),
the path that adds the caller's own pages (sendpage, later splice) did
not move sg.curr, so the next copy wrote into those pages. Commit
c5a595000e26 ("net: tls, update curr on splice as well") fixed that by
making the splice path leave sg.curr at sg.end with copybreak 0. That
is only correct if the clone adds a new element. sk_msg_clone() instead
grows the last element when the cloned range is contiguous with it, so
sg.end does not move, and the copy starts at an unused slot, wraps
around the ring and writes from sg.start, into the spliced pages again.

The spliced pages can be page cache pages of a file the caller opened
read-only, so an unprivileged user can change the cached contents of a
file it cannot write.

The copy path always appends after the data already in the record, so
set the cursor there before cloning: on the last element with copybreak
at its length, or at sg.start when the record is empty, as
sk_msg_reset_curr() does. That holds whether the clone grows the last
element or adds a new one, and it covers every path that adds to the
record, whatever state it left the cursor in.

This is where the cursor should have been set all along. With it set
here, the copy never depended on the splice path moving sg.curr, so
neither the original bug nor the one introduced by its fix would
have existed.

I found this bug during an LLM-based audit. Kyle Zeng and Eddy
Tsalolikhin independently reported it before and are credited below.

[![CVE-2026-145930](https://secdb.nttzen.cloud/cve/card/CVE-2026-145930)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-145930)


---

## IIS2Bleed

**Category:** Information Disclosure, Remote Code Execution

**Disclosure date:** 2026-12-08

### References
- https://iis2bleed.com/ (iis2bleed (CVE-2026-145705): HTTP/2 over-read in http.sys leaks IIS machineKey, research)
- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705 (Microsoft Security Update Guide: CVE-2026-145705, Microsoft)


### [CVE-2026-145705](https://secdb.nttzen.cloud/cve/detail/CVE-2026-145705)

Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

[![CVE-2026-145705](https://secdb.nttzen.cloud/cve/card/CVE-2026-145705)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-145705)


---

## NemesIIS

**Category:** Remote Code Execution

**Disclosure date:** 2026-12-08

### References
- https://www.slcyber.io/research/nemesiis (NemesIIS: pre-auth RCE in Microsoft IIS and ASP.NET Framework, research)
- https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/ (NemesIIS (CVE-2026-142748): RCE in Microsoft IIS, watchTowr)
- https://www.akamai.com/blog/security-research/cve-2026-142748-unauthenticated-rce-nemesiis (CVE-2026-142748: Defending Against Unauthenticated RCE (NemesIIS) in Microsoft IIS and ASP.NET, Akamai)


### [CVE-2026-142748](https://secdb.nttzen.cloud/cve/detail/CVE-2026-142748)

Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

[![CVE-2026-142748](https://secdb.nttzen.cloud/cve/card/CVE-2026-142748)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-142748)


---

## Django4Shell

**Disclosure date:** 2026-12-02

### References
- https://django4shell.com/ (Django4Shell — Critical RCE in Django 6.1.2 GeoDjango RasterField, research)


### [CVE-2026-124827](https://secdb.nttzen.cloud/cve/detail/CVE-2026-124827)

An issue was discovered in Django 6.1 before 6.1.4, 6.0 before 6.0.11, and 5.2 before 5.2.20.
`django.contrib.gis.db.models.RasterField` allows the creation of files at attacker-controlled locations via the `name` parameter of a data definition. Depending on the raster driver, this could enable remote code execution.
Earlier, unsupported Django series (such as 5.1.x, 5.0.x, and 4.2.x) were not evaluated and may also be affected.
Django would like to thank Mohammed Fathy for reporting this issue.

[![CVE-2026-124827](https://secdb.nttzen.cloud/cve/card/CVE-2026-124827)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-124827)


---

## PLC2SHELL

**Disclosure date:** 2026-12-02

### References
- https://plc2shell.com/en/plc2shell-vulnerability/ (PLC2Shell: Pre-Auth RCE in CODESYS Control Runtime, research)


### [CVE-2026-121016](https://secdb.nttzen.cloud/cve/detail/CVE-2026-121016)

The affected products insufficiently restrict runtime-supplied visualization data, allowing local program execution on the engineering workstation, if a user is both logged in to a CODESYS Control runtime and operates a visualization. An unauthenticated remote attacker controlling a malicious runtime and tricking a user to trust it, or performing a man-in-the-middle attack on the communication between the CODESYS Control runtime and the engineering workstation, may cause arbitrary code execution on the engineering workstation.

[![CVE-2026-121016](https://secdb.nttzen.cloud/cve/card/CVE-2026-121016)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-121016)

### [CVE-2026-121017](https://secdb.nttzen.cloud/cve/detail/CVE-2026-121017)

The affected products insufficiently restrict runtime-supplied visualization data, allowing to invoke local COM/ActiveX functionality on the engineering workstation, if a user is both logged in to a CODESYS Control runtime and operates a visualization. An unauthenticated remote attacker controlling a malicious runtime and tricking a user to trust it, or performing a man-in-the-middle attack on the communication between the CODESYS Control runtime and the engineering workstation, may cause arbitrary code execution on the engineering workstation.

[![CVE-2026-121017](https://secdb.nttzen.cloud/cve/card/CVE-2026-121017)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-121017)

### [CVE-2026-121018](https://secdb.nttzen.cloud/cve/detail/CVE-2026-121018)

The affected products insufficiently restrict runtime-supplied visualization commands, allowing local functionality on the engineering workstation to be invoked, if a user is both logged in to a CODESYS Control runtime and operates a visualization. An unauthenticated remote attacker controlling a malicious runtime and tricking a user to trust it, or performing a man-in-the-middle attack on the communication between the CODESYS Control runtime and the engineering workstation, may cause arbitrary code execution on the engineering workstation.

[![CVE-2026-121018](https://secdb.nttzen.cloud/cve/card/CVE-2026-121018)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-121018)

### [CVE-2026-121019](https://secdb.nttzen.cloud/cve/detail/CVE-2026-121019)

An unauthenticated attacker can trick a local user into generating an offline boot application from a malicious CODESYS project, causing the affected products to write files in arbitrary directories on the engineering workstation. The destination path is derived from attacker-controlled project data, whereas the file name and file contents are generated by the affected products and are not attacker-controlled.

[![CVE-2026-121019](https://secdb.nttzen.cloud/cve/card/CVE-2026-121019)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-121019)

### [CVE-2026-127146](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127146)

The CmpAppBP component of the CODESYS Control runtime system does not sufficiently verify authorization for some debug operations. An authenticated, low-privileged remote attacker can exploit this vulnerability to modify the persistence of debug breakpoints set by a legitimate user, resulting in a limited loss of integrity in the affected CODESYS Control runtime system based PLCs.

[![CVE-2026-127146](https://secdb.nttzen.cloud/cve/card/CVE-2026-127146)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127146)

### [CVE-2026-127147](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127147)

The CmpSettings component of the CODESYS Control runtime system performs improper length checking when handling online service requests, resulting in an integer underflow. An authenticated, low-privileged remote attacker can exploit this vulnerability by sending a specially crafted request, causing a denial-of-service condition in the affected products.

[![CVE-2026-127147](https://secdb.nttzen.cloud/cve/card/CVE-2026-127147)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127147)

### [CVE-2026-127148](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127148)

The CmpChannelMgr and CmpChannelMgrEmbedded components of the CODESYS Control runtime system performs improper length checking when handling online service packets, resulting in an out-of-bounds write. By sending a specially crafted packet, an unauthenticated remote attacker can exploit this flaw to execute arbitrary code on the affected product.

[![CVE-2026-127148](https://secdb.nttzen.cloud/cve/card/CVE-2026-127148)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127148)

### [CVE-2026-127149](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127149)

The CmpRedundancy component of the CODESYS Control runtime system does not sufficiently verify authorization for redundancy-related operations. An authenticated, low-privileged remote attacker can exploit this flaw to modify the redundancy-specific configuration or cause the affected CODESYS Control runtime system based PLCs to stop controlling the process.

[![CVE-2026-127149](https://secdb.nttzen.cloud/cve/card/CVE-2026-127149)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127149)

### [CVE-2026-127150](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127150)

The CmpOpenSSL component of the CODESYS Control runtime system does not sufficiently check file names for path traversal when processing component-specific online service requests. An authenticated, high-privileged remote attacker can exploit this vulnerability to trigger read access checks on arbitrary files outside the intended directory. Successful exploitation may disclose whether selected files exist on the system and result in a denial-of-service condition.

[![CVE-2026-127150](https://secdb.nttzen.cloud/cve/card/CVE-2026-127150)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127150)

### [CVE-2026-127167](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127167)

The CmpLinuxRTDiag component of the CODESYS Control runtime system for Linux performs improper length checking when handling PLC shell requests. By sending a specially crafted request, an authenticated, high-privileged remote attacker can exploit this flaw, which may result in arbitrary code execution on the affected Linux device.

[![CVE-2026-127167](https://secdb.nttzen.cloud/cve/card/CVE-2026-127167)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127167)

### [CVE-2026-127168](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127168)

The SysModule component of the CODESYS Control runtime system for Linux writes limited internal system information to a log file, allowing an authenticated, low-privileged remote attacker to read this information.

[![CVE-2026-127168](https://secdb.nttzen.cloud/cve/card/CVE-2026-127168)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-127168)


---

## vBulletin2Shell

**Disclosure date:** 2026-12-01

### References
- https://thehackernews.com/2026/12/critical-vbulletin-flaw-gets-public.html (Critical vBulletin Flaw Gets Public Exploit for Unauthenticated Remote Code Execution, The Hacker News)


### [CVE-2026-137330](https://secdb.nttzen.cloud/cve/detail/CVE-2026-137330)

vBulletin before 6.2.2 Patch Level 1, 6.2.3 Patch Level 1 and 6.2.4 Patch Level 1 contains a PHP object injection vulnerability in BBCode attachment settings parsed via the contententry_editor render endpoint. Unauthenticated attackers can send an [ATTACH=CONFIG] tag with a serialized object chain passed to unserialize() to call arbitrary PHP functions and execute operating system commands.

[![CVE-2026-137330](https://secdb.nttzen.cloud/cve/card/CVE-2026-137330)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-137330)


---

## usb2shell

**Disclosure date:** 2026-11-30

### References
- https://usb2shell.com (usb2shell: Root on Linux from a USB Plug-In (CVE-2026-98232), research)


### [CVE-2026-98232](https://secdb.nttzen.cloud/cve/detail/CVE-2026-98232)

In the Linux kernel, the following vulnerability has been resolved:

scsi: core: Validate MODE SENSE lengths in scsi_cdl_enable()

scsi_cdl_enable() uses length fields returned by MODE SENSE to locate
the ATA feature mode page in a 64-byte stack buffer. A target can report
a total length shorter than its mode header and block descriptors. The
unsigned subtraction used for the MODE SELECT length can wrap, and the
separately computed buf_data can point beyond buf.

During automatic scan, enable is false, so the read-modify-write of
buf_data[4] can clear the low two bits of a target-selected
out-of-bounds stack byte. scsi_mode_select() can then copy up to 64
bytes from outside the buffer into the outgoing MODE SELECT payload,
disclosing stack contents to the target.

This is reachable while scanning a USB storage device that identifies as
an ATA device and advertises CDL support. No filesystem mount or
userspace access to the block device is required.

On upstream commit cee9395acd80 ("Linux 7.3-rc1"), a build-specific,
one-vCPU QEMU/Raw Gadget proof using QEMU-only multi-UDC allocator
sampling executed a fixed proof command inside the guest and created a
UID-0-owned marker during automatic enumeration, with KASLR and NX
enabled.

The issue was independently found during security research at Drivesec
S.r.l.

Cap the available length to the buffer size. Validate and consume the
mode header and block descriptor lengths before using the page, and
require the five bytes needed to access the CDL field.

[![CVE-2026-98232](https://secdb.nttzen.cloud/cve/card/CVE-2026-98232)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-98232)


---

## NFS2ROOT

**Disclosure date:** 2026-11-25

### References
- https://opensec.in/blog/nfs2root-cve-2026-99362 (NFS2ROOT: a 12-year-old pre-auth remote root in the Linux kernel's NFS server, research)


### [CVE-2026-99362](https://secdb.nttzen.cloud/cve/detail/CVE-2026-99362)

In the Linux kernel, the following vulnerability has been resolved:

nfsd: preflight SEQUENCE replies before accepting a slot

nfsd4_sequence() narrows the reply buffer to the session's cached
reply limit before it accepts the slot seqid. A client may negotiate
ca_maxresponsesize_cached down to NFSD_MIN_HDR_SEQ_SZ, and
nfsd4_alloc_slot() then gives every slot a zero-length sl_data[]. A
COMPOUND tag can fill that narrowed buffer until it holds the
SEQUENCE opcode but not the status word that follows.
nfsd4_encode_operation() returns without running
nfsd4_encode_sequence(), so cstate.data_offset stays zero. It leaves
op->status at nfs_ok as well, so the COMPOUND is treated as having
succeeded.

nfsd4_store_cache_entry() declines to cache a lone SEQUENCE that
returned an error. That test reads the status the operation
reported, so it passes here. The copy starts at offset zero and
takes the whole reply, RPC and COMPOUND headers included, into the
zero-length sl_data[]. The COMPOUND tag is copied along with it, so
the client picks most of the bytes written past the end of the slot:

  BUG: KASAN: slab-out-of-bounds in read_bytes_from_xdr_buf+0x1bc/0x390
  Write of size 80 at addr ffff888003a549cd by task kunit_try_catch/24
   __asan_memcpy+0x38/0x60
   read_bytes_from_xdr_buf+0x1bc/0x390
   nfsd4_sequence_done+0x5b0/0x810
   nfs4svc_encode_compoundres+0x1bf/0x240

Check that the fixed-size SEQUENCE result, plus room for a following
operation's error status, fits the negotiated limit before narrowing
the buffer and consuming the slot seqid. The slot and its reply
cache are left unchanged, as RFC 8881 Section 2.10.6.1.2 requires of
an error returned from SEQUENCE.

[![CVE-2026-99362](https://secdb.nttzen.cloud/cve/card/CVE-2026-99362)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-99362)


---

## phpAfterShell

**Disclosure date:** 2026-11-19

### [CVE-2026-126714](https://secdb.nttzen.cloud/cve/detail/CVE-2026-126714)

Partially overwritten session files can lead to remote code execution.

The files session save handler, which is the default, writes updated session data into the existing session file without first clearing it. If a write is interrupted, the file can contain the beginning of the new session followed by the end of the old one, and bytes of an ordinary string can later be unserialized as objects. An attacker who can influence the session data, for example through session upload progress, and interrupt a write at a suitable point may inject objects, which can lead to code execution when the application contains a suitable gadget chain. Session data can also be corrupted.

This issue affects PHP versions before 8.2.36, 8.3.* before 8.3.37, 8.4.* before 8.4.28 and 8.5.* before 8.5.13.

[![CVE-2026-126714](https://secdb.nttzen.cloud/cve/card/CVE-2026-126714)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-126714)


---

## Ruby2Shell

**Disclosure date:** 2026-11-19

### [CVE-2026-132825](https://secdb.nttzen.cloud/cve/detail/CVE-2026-132825)

Ruby before 3.3.14, 3.4.13, and 4.0.10 has a heap-based buffer overflow during case conversion. One byte can be written outside a buffer for, for example, ISO-8859-1 or Windows-1252.

[![CVE-2026-132825](https://secdb.nttzen.cloud/cve/card/CVE-2026-132825)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-132825)


---

## NGINX2Root

**Disclosure date:** 2026-11-18

### References
- https://www.wiz.io/blog/nginx-http2-rce-vulnerabilities (Unauthenticated Remote Code Execution in NGINX: CVE-2026-123633 and CVE-2026-123007, research)


### [CVE-2026-113425](https://secdb.nttzen.cloud/cve/detail/CVE-2026-113425)

When NGINX Plus or NGINX Open Source is configured as a mail proxy, undisclosed traffic can cause a use-after-free in an nginx worker process. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR.

Impact:
A remote unauthenticated attacker may crash an nginx worker process or corrupt its memory, disrupting service. Remote code execution is a potential impact. There is no control plane exposure; this is a data plane issue only.



Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

[![CVE-2026-113425](https://secdb.nttzen.cloud/cve/card/CVE-2026-113425)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-113425)

### [CVE-2026-121810](https://secdb.nttzen.cloud/cve/detail/CVE-2026-121810)

Description:
This issue affects NGINX Plus and NGINX Open Source configurations that use HTTP/3. A remote, unauthenticated attacker can cause a use-after-free condition in the NGINX worker process, leading to a restart. Exploitation also depends on conditions beyond the attacker’s control. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR.

Impact:
This vulnerability may allow remote attackers to cause a denial-of-service (DoS) on the NGINX system or to possibly trigger a code execution. There is no control plane exposure; this is a data plane issue only.



Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

[![CVE-2026-121810](https://secdb.nttzen.cloud/cve/card/CVE-2026-121810)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-121810)

### [CVE-2026-123007](https://secdb.nttzen.cloud/cve/detail/CVE-2026-123007)

This issue affects NGINX Plus or NGINX Open Source configurations that use HTTP/2. When NGINX processes undisclosed traffic, the flow control window can exceed the allowed threshold, potentially resulting in a heap buffer overflow typically followed by an NGINX worker segmentation fault. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR.

Impact: An attacker could leverage this vulnerability to crash the NGINX worker process, corrupt its memory, or potentially execute code remotely. There is no control plane exposure; this is a data plane issue only.



Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

[![CVE-2026-123007](https://secdb.nttzen.cloud/cve/card/CVE-2026-123007)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-123007)

### [CVE-2026-123633](https://secdb.nttzen.cloud/cve/detail/CVE-2026-123633)

When NGINX Plus or NGINX Open Source is configured to use HTTP/2 for client connections and proxy client requests to a backend, a specially crafted request can result in use-after-free in the worker process, if this process is running low on worker_connections. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR.




Impact:



This vulnerability may allow remote attackers to cause a denial-of-service (DoS) on the NGINX system or may allow a code execution. There is no control plane exposure; this is a data plane issue only.



Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

[![CVE-2026-123633](https://secdb.nttzen.cloud/cve/card/CVE-2026-123633)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-123633)

### [CVE-2026-123634](https://secdb.nttzen.cloud/cve/detail/CVE-2026-123634)

This issue occurs when NGINX Plus or NGINX Open Source is configured as a proxy, the proxied server name includes variables, and a Server Side Includes (SSI) or mirror directive sends a subrequest to a location that resolves the same server name. Under these conditions, a specially crafted HTTP request may cause a use-after-free condition in a worker process. An attacker may also be able to execute code if Address Space Layout Randomization (ASLR) is disabled or the attacker can bypass ASLR.

Impact: 
An attacker could leverage this vulnerability to crash the NGINX worker process, corrupt its memory, or perform remote code execution (RCE)



Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

[![CVE-2026-123634](https://secdb.nttzen.cloud/cve/card/CVE-2026-123634)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-123634)


---

## Java4Shell

**Disclosure date:** 2026-11-17

### [CVE-2026-114938](https://secdb.nttzen.cloud/cve/detail/CVE-2026-114938)

Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product of Oracle Java SE (component: Compiler).  Supported versions that are affected are Oracle Java SE: 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3, 25.0.5.0.3, 27.0.1.0.3; Oracle GraalVM for JDK: 17.0.21.0.3 and  21.0.13.0.3; Oracle GraalVM Enterprise Edition: 21.3.20.0.3. Difficult to exploit vulnerability allows unauthenticated attacker with network access via multiple protocols to compromise Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition.  Successful attacks of this vulnerability can result in takeover of Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition. Note: This vulnerability can only be exploited by supplying data to APIs in the specified Component without using Untrusted Java Web Start applications or Untrusted Java applets, such as through a web service. CVSS 3.1 Base Score 8.1 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H).

[![CVE-2026-114938](https://secdb.nttzen.cloud/cve/card/CVE-2026-114938)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-114938)


---

## Upload2Shell

**Disclosure date:** 2026-11-17

### References
- https://pwn.ai/upload2shell/research.html (How We Hacked the Pipes - Upload2Shell, research)


### [CVE-2026-125396](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125396)

Ghostscript before 10.08.0 contains a -dSAFER bypass vulnerability in the .putgstringcopy procedure in gs_fonts.ps, which calls the privileged .forceput operator without checking operand types. Attackers can supply crafted PostScript or PDF documents that trigger a type error, recover .forceput via a custom error handler, and cause a use-after-free across save/restore to execute arbitrary code.

[![CVE-2026-125396](https://secdb.nttzen.cloud/cve/card/CVE-2026-125396)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125396)


---

## NoisyTCP

**Disclosure date:** 2026-11-15

### [CVE-2026-99288](https://secdb.nttzen.cloud/cve/detail/CVE-2026-99288)

In the Linux kernel, the following vulnerability has been resolved:

inet: reject unhashed sockets during established lookups

TCP established ehash lookups are lockless. The socket caches involved
use SLAB_TYPESAFE_BY_RCU, so memory can be reused before an RCU reader
that retained its old address has finished.

After a tuple match, __inet_lookup_established() and
__inet6_lookup_established() acquire a reference and repeat the tuple
check. They do not check whether the new object is hashed. If the
address is reused for a socket with the same tuple, the lookup can
acquire a reference to the new object and return it while its nulls node
is unhashed.

A PoC that drives reuse with a SYN cookie request socket reproduced the
crash. The new request socket is unhashed and has a NULL rsk_listener.
A lookup that had loaded the address of the old request socket acquired
the reference published by tcp_get_cookie_sock() and returned the new
object. tcp_v4_rcv() then read sk_state through the NULL listener.

The resulting crash was:

  BUG: kernel NULL pointer dereference, address: 0000000000000012
  #PF: supervisor read access in kernel mode
  #PF: error_code(0x0000) - not-present page
  ...
  Oops: Oops: 0000 [#1] SMP NOPTI
  CPU: 4 UID: 0 PID: 0 Comm: swapper/4 Not tainted 7.3.0-00591-g0e135910deec #1 PREEMPT(lazy)
  ...
  RIP: 0010:tcp_v4_rcv+0x44e/0x1280
  ...
  R10: 0000000000000001 R11: 00000000024ca8c0 R12: 0000000000000000
  ...
  CR2: 0000000000000012 CR3: 0000000103d50004 CR4: 0000000000770ef0
  ...
  Call Trace:
   <IRQ>
   ? raw_local_deliver+0xae/0x240
   ip_protocol_deliver_rcu+0x2d/0x180
   ip_local_deliver_finish+0x84/0x100
   ip_sublist_rcv_finish+0x5f/0x70
   ip_sublist_rcv+0x12a/0x1d0
   ip_list_rcv+0xfd/0x130
   __netif_receive_skb_list_core+0x223/0x250
   netif_receive_skb_list_internal+0x1d2/0x2c0
   ? try_fill_recv+0x39/0x7b0
   napi_complete_done+0x74/0x170
   virtnet_poll+0x445/0x600
   __napi_poll+0x27/0x1e0
   net_rx_action+0x2fe/0x3b0
   handle_softirqs+0xc2/0x2c0
   __irq_exit_rcu+0x74/0xd0
   common_interrupt+0x7f/0x90
   </IRQ>
  ...
  Kernel panic - not syncing: Fatal exception in interrupt

After taking a reference, check whether the nulls node is unhashed in
both IPv4 and IPv6 established lookups. If it is unhashed or the tuple
no longer matches, drop the reference and restart the lookup.

Lookups racing with the TIME_WAIT hashdance, or with a request being
replaced by its child, now restart and find the new socket instead of
returning the old one.

Request sockets that were never inserted into ehash can have a nonzero
refcount, and a stale lookup can hold a transient reference. Therefore,
when SYN cookie, Fast Open, and request migration paths fail after
setting a nonzero refcount, release the references held by those paths
with reqsk_put() instead of freeing the request directly.

[![CVE-2026-99288](https://secdb.nttzen.cloud/cve/card/CVE-2026-99288)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-99288)


---

## 4EverAble2Shell

**Category:** Remote Code Execution

**Disclosure date:** 2026-11-12

### [CVE-2026-90436](https://secdb.nttzen.cloud/cve/detail/CVE-2026-90436)

** UNSUPPORTED WHEN ASSIGNED ** Deserialization of an inbound SOAP fault in Apache Axis 1.x allows unauthenticated remote class instantiation. When a SOAP <Fault> carries a <detail><exceptionName> element, Axis loads the named class and, if a String <data> element is also present, instantiates it through its String constructor before checking that it is an AxisFault. Loading alone runs the class's static initializer. With a suitable class on the application's classpath this leads to remote code execution. The fault is parsed while the engine resolves the target service, before any per-service handler chain runs, so authentication handlers configured on a service do not protect against it. This affects all Apache Axis 1.x versions through 1.4.



As Axis 1 has been EOL we recommend you migrate to a different SOAP engine, such as Apache Axis 2/Java. Alternatively you could use a build of Axis with the patch from https://github.com/apache/axis-axis1-java/commit/41f3b4e8d04e310ca81f86b92630ab2c11d608bd applied. The Apache Axis project does not expect to create an Axis 1.x release fixing this problem.

[![CVE-2026-90436](https://secdb.nttzen.cloud/cve/card/CVE-2026-90436)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-90436)


---

## Able2Shell

**Disclosure date:** 2026-11-09

### [CVE-2026-125878](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125878)

Improper neutralization of input during web page generation ('cross-site scripting') vulnerability in N-able N-central allows Resource Injection.

This issue affects N-central: before 26.4.1.

[![CVE-2026-125878](https://secdb.nttzen.cloud/cve/card/CVE-2026-125878)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125878)

### [CVE-2026-125879](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125879)

Incorrect privilege assignment vulnerability in N-able N-central allows Privilege Escalation.

This issue affects N-central: before 26.4.1.

[![CVE-2026-125879](https://secdb.nttzen.cloud/cve/card/CVE-2026-125879)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125879)

### [CVE-2026-125880](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125880)

Improper neutralization of HTTP headers for scripting syntax vulnerability in N-able N-central allows Cross-Site Scripting (XSS).

This issue affects N-central: before 26.4.1.

[![CVE-2026-125880](https://secdb.nttzen.cloud/cve/card/CVE-2026-125880)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125880)

### [CVE-2026-125881](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125881)

Server-Side request forgery (SSRF) vulnerability in N-able N-central allows Server Side Request Forgery.

This issue affects N-central: before 26.4.1.

[![CVE-2026-125881](https://secdb.nttzen.cloud/cve/card/CVE-2026-125881)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125881)

### [CVE-2026-125882](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125882)

Relative path traversal vulnerability in N-able N-central allows Path Traversal.

This issue affects N-central: before 26.4.1.

[![CVE-2026-125882](https://secdb.nttzen.cloud/cve/card/CVE-2026-125882)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125882)

### [CVE-2026-125883](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125883)

Improper restriction of XML external entity reference vulnerability in N-able N-central allows XML Schema Poisoning.

This issue affects N-central: before 26.4.1.

[![CVE-2026-125883](https://secdb.nttzen.cloud/cve/card/CVE-2026-125883)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-125883)

### [CVE-2026-91000](https://secdb.nttzen.cloud/cve/detail/CVE-2026-91000)

Missing authentication for critical function vulnerability in N-able N-central allows Privilege Escalation.

This issue affects N-central: before 2026.4.1.

[![CVE-2026-91000](https://secdb.nttzen.cloud/cve/card/CVE-2026-91000)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-91000)


---

## SSHole

**Disclosure date:** 2026-11-05

### References
- https://sshhole.com/ (*sshole, research)


### [CVE-2026-123158](https://secdb.nttzen.cloud/cve/detail/CVE-2026-123158)

sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be a password hash). For some configurations of accounts, any password between 256 and 1024 characters succeeds. An example of a platform using musl libc without PAM is Alpine Linux.

[![CVE-2026-123158](https://secdb.nttzen.cloud/cve/card/CVE-2026-123158)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-123158)


---

## Broccoli2Shell

**Disclosure date:** 2026-10-22

### References
- https://broccoli2shell.com/ (Broccoli2Shell: Brotli decoder out-of-bounds write (CVE-2026-111497), research)


### [CVE-2026-111497](https://secdb.nttzen.cloud/cve/detail/CVE-2026-111497)

A buffer overflow vulnerability in the Brotli decoder (c/dec/decode.c) in Google Brotli versions 1.0.3 through 1.2.0 on all platforms allows a remote unauthenticated attacker to corrupt adjacent decoder state memory, disclose sensitive memory contents, cause a denial of service, or potentially execute arbitrary code using a crafted Brotli-compressed stream.





Users need to update any Brotli libraries or binaries between 1.0.3 through 1.2.0 to the latest available version: 1.0.10 or 1.1.1 or 1.2.1.

[![CVE-2026-111497](https://secdb.nttzen.cloud/cve/card/CVE-2026-111497)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-111497)


---

## PHP2Shell

**Disclosure date:** 2026-10-20

### References
- https://www.php2shell.com/ (PHP2Shell - AI uncovers critical vulnerabilities in the backbone of the web, research)


### [CVE-2026-109618](https://secdb.nttzen.cloud/cve/detail/CVE-2026-109618)

PHP uses longjmp() for out-of-memory (OOM) errors to exit the current context and abort handling of the request. Some contexts may not properly account for this scenario and leave request memory in an uninitialized state before performing an allocation. The subsequent request cleanup procedure may read or branch on this memory. Multiple OOM strategies can consistently trigger this condition and lead to remote code execution (RCE).

[![CVE-2026-109618](https://secdb.nttzen.cloud/cve/card/CVE-2026-109618)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-109618)

### [CVE-2026-109619](https://secdb.nttzen.cloud/cve/detail/CVE-2026-109619)

PHP has various global state that temporarily points into request memory. In some scenarios, global state may not be correctly reset, or may be repopulated after being reset. The global state may then refer to request memory even after it has been freed. Subsequent requests may read or branch on this stale state before it is fully initialized. Multiple strategies can trigger this condition and produce remote code execution (RCE).

[![CVE-2026-109619](https://secdb.nttzen.cloud/cve/card/CVE-2026-109619)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-109619)


---

## Plex2Shell

**Disclosure date:** 2026-10-16

### References
- https://zmain.info/blog/plex2shell (Plex2Shell: Unauthenticated RCE in Plex Media Server, research)


### [CVE-2026-96652](https://secdb.nttzen.cloud/cve/detail/CVE-2026-96652)

Plex Media Server before 1.43.3.10861 allows SSRF via '/player/timeline'. An attacker using any X-Plex-Token value can include a full URL in the 'protocol' parameter and force the Plex server to POST to the attacker's chosen destination.

[![CVE-2026-96652](https://secdb.nttzen.cloud/cve/card/CVE-2026-96652)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-96652)

### [CVE-2026-96654](https://secdb.nttzen.cloud/cve/detail/CVE-2026-96654)

Plex Media Server before 1.43.3.10861 does not correctly neutralize URL values included in 'searchOne,' allowing an attacker to call other plugins' functions and supply their own parameters.

[![CVE-2026-96654](https://secdb.nttzen.cloud/cve/card/CVE-2026-96654)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-96654)

### [CVE-2026-96655](https://secdb.nttzen.cloud/cve/detail/CVE-2026-96655)

Plex Media Server before 1.43.3.10861 allows an authenticated user to request arbitrary internal or external addresses via the '/video/:/transcode/universal' path parameter.

[![CVE-2026-96655](https://secdb.nttzen.cloud/cve/card/CVE-2026-96655)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-96655)

### [CVE-2026-96656](https://secdb.nttzen.cloud/cve/detail/CVE-2026-96656)

Plex Media Server before 1.43.3.10861 allows an admin user to write arbitrary files that may be executed on load. The preference TranscoderH264Options is appended verbatim to x264's option string on every transcode. At startup, all .so files are run without signature, execute bit, or symbol checks.

[![CVE-2026-96656](https://secdb.nttzen.cloud/cve/card/CVE-2026-96656)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-96656)


---

## PwnEscape

**Disclosure date:** 2026-10-15

### References
- https://pwn.ai/blog/pwnescape (PwnEscape: Guest-to-Host KVM Escape (CVE-2026-99999), research)


### [CVE-2026-99999](https://secdb.nttzen.cloud/cve/detail/CVE-2026-99999)

In the Linux kernel, the following vulnerability has been resolved:

ipv4: validate checksum_start before completing checksum

If a packet with bad checksum metadata gets into the ipv4 stack,
skb_checksum_help can corrupt the network header and cause a bunch of
mischief.

This was discovered and reported by Paulos, and has been reporoduced
by others independently since.

We really shouldn't allow such packets in, but as a defence
in depth measure, let's also check before we complete the checksum.

A more complete validation at input is forthcoming, but needs more work.

[![CVE-2026-99999](https://secdb.nttzen.cloud/cve/card/CVE-2026-99999)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-99999)


---

## Vghost

**Disclosure date:** 2026-10-12

### References
- https://matrix.tencent.com/en/2026/10/12/vghost-cve-2026-74580 (Vghost: Beyond the Privilege Boundary, blog)


### [CVE-2026-74580](https://secdb.nttzen.cloud/cve/detail/CVE-2026-74580)

In the Linux kernel, the following vulnerability has been resolved:

vhost: reset the vring metadata cache on vring reconfiguration

vq->meta_iotlb[] caches the vhost_iotlb_map that backs each vring
metadata region, and iotlb_access_ok() returns early on a cache hit,
taking the hit as proof that the region has already been validated:

	if (vhost_vq_meta_fetch(vq, addr, len, type))
		return true;

The cache is reset on VHOST_IOTLB_UPDATE and VHOST_IOTLB_INVALIDATE, on
device IOTLB (re)initialisation and on vq reset, but not when
VHOST_SET_VRING_ADDR replaces vq->desc, vq->avail and vq->used, nor when
VHOST_SET_VRING_NUM changes the region sizes.

With a device IOTLB attached both ioctls are accepted while the vq is
live, and neither validates the addresses at ioctl time: vq_access_ok()
and vq_log_used_access_ok() return true early because the addresses are
GIOVAs, deferring validation to prefetch time.  Once the cache has been
populated that deferred validation no longer runs -- vq_meta_prefetch()
hits the stale entry and returns true -- and vhost_vq_meta_fetch() keeps
translating through the old mapping as

	map->addr + addr - map->start

for an address the mapping no longer covers.  vhost_copy_to_user() and
vhost_copy_from_user() consume the result with __copy_to_user() and
__copy_from_user(), which do not check it either, so a subsequent used
ring update or descriptor fetch accesses memory outside the region the
IOTLB actually maps.

Reset the metadata cache whenever the vring is reconfigured, so the new
addresses are pushed back through iotlb_access_ok()'s slow path.

[![CVE-2026-74580](https://secdb.nttzen.cloud/cve/card/CVE-2026-74580)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-74580)


---

## DirtyAH6

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-09-18

### [CVE-2026-80844](https://secdb.nttzen.cloud/cve/detail/CVE-2026-80844)

In the Linux kernel, the following vulnerability has been resolved:

xfrm: ah6: validate routing header segments_left

AH6 rearranges routing-header addresses before computing or verifying the
ICV. ipv6_rearrange_rthdr() assumes that segments_left is not larger than
the number of addresses described by the routing header's hdrlen field.

That assumption does not hold for raw IPv6 HDRINCL packets. A packet with
hdrlen equal to 2 describes one address, but can carry an arbitrary
segments_left value. With segments_left equal to 255, the function moves
its address pointer 4,064 bytes backwards and passes a 4,064-byte length to
memmove(), resulting in an out-of-bounds access.

Validate the invariant locally before modifying the routing header or
performing any address-pointer arithmetic, and propagate malformed-header
errors to the existing AH6 input and output error paths.

[![CVE-2026-80844](https://secdb.nttzen.cloud/cve/card/CVE-2026-80844)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-80844)


---

## TUNderflow

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-09-18

### [CVE-2026-81000](https://secdb.nttzen.cloud/cve/detail/CVE-2026-81000)

In the Linux kernel, the following vulnerability has been resolved:

net: tun: bound receive headroom

tun_get_user() uses tun->align both as skb headroom and when choosing how
much packet data to keep linear. OVS can propagate an oversized headroom
request from another port to TUN or TAP.

When align is larger than the usable space in a one-page skb head,
SKB_MAX_HEAD(align) underflows and the result becomes negative when stored
in good_linear. That value later wraps when assigned to the size_t linear
variable, and tun_alloc_skb() can place skb->data outside the allocated
head.

Bound the headroom stored by TUN to the one-page skb-head budget and the
largest non-sentinel 16-bit skb header offset. Leave one linear byte for
raw TUN and a complete Ethernet header for TAP, including NET_IP_ALIGN.

Also pull the raw-TUN protocol byte and the TAP Ethernet header before
accessing them, so these checks remain safe for nonlinear skbs supplied by
other allocation paths.

[![CVE-2026-81000](https://secdb.nttzen.cloud/cve/card/CVE-2026-81000)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-81000)


---

## PPPoEject

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-09-18

### [CVE-2026-68121](https://secdb.nttzen.cloud/cve/detail/CVE-2026-68121)

In the Linux kernel, the following vulnerability has been resolved:

pppoe: reload header pointer after dev_hard_header()

pppoe_sendmsg() saves a pointer to the PPPoE header before calling
dev_hard_header(). Device header callbacks are allowed to reallocate the
skb head, invalidating pointers into it.

This can happen when a send is blocked in copy_from_user() while the first
non-Ethernet port is added to an empty team device. The team's delegated
GRE header callback then expands the skb head. PPPoE subsequently writes
six bytes through the stale pointer into the freed head.

Reload the PPPoE header through the skb's network-header offset after
device header creation. pskb_expand_head() updates that offset when it
relocates the head.

[![CVE-2026-68121](https://secdb.nttzen.cloud/cve/card/CVE-2026-68121)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-68121)


---

## DiagSpill

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-09-18

### [CVE-2026-74469](https://secdb.nttzen.cloud/cve/detail/CVE-2026-74469)

In the Linux kernel, the following vulnerability has been resolved:

sctp: prevent peer transport count overflow

sctp_assoc_add_peer() increments the association's 16-bit transport_count
for every new unique peer. Adding the 65,536th transport wraps the count to
zero.

SCTP sock_diag uses transport_count to reserve the INET_DIAG_PEERS payload,
then copies one sockaddr_storage for every entry in transport_addr_list.
After the wrap, a diagnostic dump reserves an empty payload and writes
8 MiB of peer addresses past the skb tail.

Reject a new unique peer when transport_count has reached U16_MAX. Perform
the check after the existing-peer lookup so a duplicate address continues
to return its existing transport at the limit.

[![CVE-2026-74469](https://secdb.nttzen.cloud/cve/card/CVE-2026-74469)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-74469)


---

## Comment2Shell

**Category:** Cross‑Site Scripting, Remote Code Execution

**Disclosure date:** 2026-09-17

### [CVE-2026-93485](https://secdb.nttzen.cloud/cve/detail/CVE-2026-93485)

Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') vulnerability in Automattic WordPress wordpress allows DOM-Based XSS.This issue affects WordPress: from n/a through 7.1.

[![CVE-2026-93485](https://secdb.nttzen.cloud/cve/card/CVE-2026-93485)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-93485)


---

## PhantomFix

**Category:** Code/Command/Log/Template Injection, Remote Code Execution

**Disclosure date:** 2026-09-14

### References
- https://agyn.io/blog/sentry-seer-autofix-vulnerability (PhantomFix: a fabricated bug that hijacks an AI autofix agent (CVE-2026-90999), blog)


### [CVE-2026-90999](https://secdb.nttzen.cloud/cve/detail/CVE-2026-90999)

Sentry Seer is vulnerable to a multi-stage trust-boundary violation that allows unauthenticated attacker-controlled telemetry to become code that is executed by an agent in a privileged automation environment. An external attacker can submit fabricated Sentry events without having access to the victim’s Sentry account, source repository, or infrastructure.

[![CVE-2026-90999](https://secdb.nttzen.cloud/cve/card/CVE-2026-90999)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-90999)


---

## ZcopyReaper

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-09-07

### [CVE-2026-43502](https://secdb.nttzen.cloud/cve/detail/CVE-2026-43502)

In the Linux kernel, the following vulnerability has been resolved:

net/rds: handle zerocopy send cleanup before the message is queued

A zerocopy send can fail after user pages have been pinned but before
the message is attached to the sending socket.

The purge path currently infers zerocopy state from rm->m_rs, so an
unqueued message can be cleaned up as if it owned normal payload pages.
However, zerocopy ownership is really determined by the presence of
op_mmp_znotifier, regardless of whether the message has reached the
socket queue.

Capture op_mmp_znotifier up front in rds_message_purge() and use it as
the cleanup discriminator. If the message is already associated with a
socket, keep the existing completion path. Otherwise, drop the pinned
page accounting directly and release the notifier before putting the
payload pages.

This keeps early send failure cleanup consistent with the zerocopy
lifetime rules without changing the normal queued completion path.

[![CVE-2026-43502](https://secdb.nttzen.cloud/cve/card/CVE-2026-43502)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-43502)


---

## Zoomsday

**Disclosure date:** 2026-08-11

### [CVE-2026-53413](https://secdb.nttzen.cloud/cve/detail/CVE-2026-53413)

Missing bounds check in the annotator function of Zoom Clients allows buffer over-write, which may allow a meeting participant to achieve remote code execution of another participant via network access.

[![CVE-2026-53413](https://secdb.nttzen.cloud/cve/card/CVE-2026-53413)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-53413)


---

## XSS2shell

**Category:** Remote Code Execution, Cross‑Site Scripting

**Disclosure date:** 2026-08-07

### References
- https://pwn.ai/blog/xss2shell (XSS2Shell: WordPress Preauth XSS to RCE Chain (CVE-2026-64638), blog)


### [CVE-2026-64638](https://secdb.nttzen.cloud/cve/detail/CVE-2026-64638)

WordPress is vulnerable to a pre-auth reflected XSS vulnerability on the login screen.

Via a specially crafted malicious third-party website hosted by an attacker, it is possible for this to be escalated to an RCE vulnerability with conditions outside of the attackers control. This requires successful social engineering of and explicit interaction by the target victim.

This issue affects all versions of WordPress. Version 7.0.3 has been released, containing a fix for the vulnerability, and as a courtesy to users on older branches the fix has been backported to all branches back to 4.7.

Discovered and responsibly disclosed by [the team at pwn.ai](https://pwn.ai/).

[![CVE-2026-64638](https://secdb.nttzen.cloud/cve/card/CVE-2026-64638)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-64638)


---

## SCTPhantom

**Disclosure date:** 2026-08-06

### [CVE-2026-64564](https://secdb.nttzen.cloud/cve/detail/CVE-2026-64564)

In the Linux kernel, the following vulnerability has been resolved:

sctp: don't free the ASCONF's own transport in DEL-IP processing

sctp_process_asconf() caches the transport the ASCONF chunk is processed
against in asconf->transport (== chunk->transport, set once in sctp_rcv()).
For an ASCONF located through its Address Parameter by
__sctp_rcv_asconf_lookup(), that cached transport corresponds to the
Address Parameter, which need not be the packet's source address.

sctp_process_asconf_param() rejects a DEL-IP for the packet source address
(ADDIP D8, SCTP_ERROR_DEL_SRC_IP), but nothing protects asconf->transport.
A single ASCONF can therefore carry, in order:

    [Address Parameter L] [DEL-IP L] [DEL-IP 0.0.0.0]

where L differs from the source. The DEL-IP for L passes the D8 check and
calls sctp_assoc_rm_peer() on the transport that asconf->transport still
points at, freeing it (RCU-deferred). The following wildcard DEL-IP then
reuses the now-dangling asconf->transport in sctp_assoc_set_primary() and
sctp_assoc_del_nonprimary_peers(): set_primary() dereferences the freed
transport (->ipaddr, ->state) and plants the dangling pointer into
asoc->peer.primary_path / active_path, and del_nonprimary_peers(), keeping
only the pointer that is no longer on the list, removes every real
transport, leaving the association with a transport_count of 0 and
primary_path/active_path pointing at freed memory.

Reject a DEL-IP that targets the transport the ASCONF is being processed
against, mirroring the existing source-address guard, so the wildcard
branch can never reuse a freed transport.

[![CVE-2026-64564](https://secdb.nttzen.cloud/cve/card/CVE-2026-64564)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-64564)


---

## Zapscape

**Disclosure date:** 2026-08-06

### [CVE-2026-64561](https://secdb.nttzen.cloud/cve/detail/CVE-2026-64561)

In the Linux kernel, the following vulnerability has been resolved:

KVM: x86: Check for invalid/obsolete root *after* making MMU pages available

Check for a "stale" page fault, i.e. for an invalid and/or obsolete root,
after making MMU pages available for the shadow MMU.  If reclaiming shadow
pages zaps an in-use root, i.e. marks it invalid, then KVM will attempt to
map memory into an invalid root.  On its own, populating an invalid root is
"fine", but because child shadow pages inherit their parent's role, any
children created during the map/fetch will be created as invalid pages,
thus violating KVM's invariant that invalid pages are never on the list of
active MMU pages.

Note, the underlying flaw has existed since KVM first started tracking
invalid roots in 2008 (commit 2e53d63acba7, "KVM: MMU: ignore zapped root
pagetables"), but the true badness only came along in 2020 (Linux 5.9)
with the invariant that invalid shadow pages can't be on the list of
active pages.

Note #2, inheriting role.invalid when creating child shadow pages is also
far from ideal; that flaw will be addressed separately.

[![CVE-2026-64561](https://secdb.nttzen.cloud/cve/card/CVE-2026-64561)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-64561)


---

## RefluXFS

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-07-22

### References
- https://blog.qualys.com/vulnerabilities-threat-research/2026/07/22/refluxfs-a-linux-kernel-local-privilege-escalation-to-root-in-xfs-cve-2026-64600 (RefluXFS: A Linux Kernel Local Privilege Escalation to Root in XFS (CVE-2026-64600), blog)
- https://cdn2.qualys.com/advisory/2026/07/22/RefluXFS.txt (RefluXFS: Local Privilege Escalation via XFS reflink direct-I/O race (CVE-2026-64600), advisory)


### [CVE-2026-64600](https://secdb.nttzen.cloud/cve/detail/CVE-2026-64600)

In the Linux kernel, the following vulnerability has been resolved:

xfs: resample the data fork mapping after cycling ILOCK

xfs_reflink_fill_{cow_hole,delalloc} are both presented with an inode,
a data fork mapping, and a cow fork mapping.  Unfortunately, these two
helpers cycle the ILOCK to grab a transaction, which means that the
mappings are stale as soon as we reacquire the ILOCK.  Currently we
refresh the cow fork mapping by re-calling xfs_find_trim_cow_extent, but
we don't refresh the data fork mapping beforehand, which means that the
xfs_bmap_trim_cow in that function queries the refcount btree about the
wrong physical blocks and returns an inaccurate value in *shared.

If *shared is now false, the directio write proceeds with a stale data
fork mapping.  Fix this by querying the data fork mapping if the
sequence counter changes across the ILOCK cycle.

[![CVE-2026-64600](https://secdb.nttzen.cloud/cve/card/CVE-2026-64600)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-64600)


---

## wp2shell

**Category:** Remote Code Execution

**Disclosure date:** 2026-07-17

### References
- https://wp2shell.com/ (Pre Authentication RCE in WordPress Core, official-website)
- https://slcyber.io/research-center/wp2shell-pre-authentication-rce-in-wordpress-core (wp2shell: Pre Authentication RCE in WordPress Core, research)


### [CVE-2026-60137](https://secdb.nttzen.cloud/cve/detail/CVE-2026-60137)

WordPress 6.8.x before 6.8.6, 6.9.x before 6.9.5, and 7.0.x before 7.0.2 does not properly sanitise the author__not_in parameter of WP_Query, which could allow SQL Injection when a plugin or theme passes untrusted input to the parameter.

[![CVE-2026-60137](https://secdb.nttzen.cloud/cve/card/CVE-2026-60137)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-60137)

### [CVE-2026-63030](https://secdb.nttzen.cloud/cve/detail/CVE-2026-63030)

WordPress 6.9.x before 6.9.5 and 7.0.x before 7.0.2 is affected by a REST API batch endpoint route confusion issue which, combined with the author__not_in WP_Query SQL Injection (CVE-2026-60137), could allow an attacker to perform SQL Injection and achieve Remote Code Execution.

[![CVE-2026-63030](https://secdb.nttzen.cloud/cve/card/CVE-2026-63030)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-63030)


---

## GhostLock

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-07-07

### References
- https://nebusec.ai/research/ionstack-part-2/ (IonStack part II: GhostLock, a stack-UAF that has existed in ALL Linux distributions for 15 years, Research)


### [CVE-2026-43499](https://secdb.nttzen.cloud/cve/detail/CVE-2026-43499)

In the Linux kernel, the following vulnerability has been resolved:

rtmutex: Use waiter::task instead of current in remove_waiter()

remove_waiter() is used by the slowlock paths, but it is also used for
proxy-lock rollback in rt_mutex_start_proxy_lock() when invoked from
futex_requeue().

In the latter case waiter::task is not current, but remove_waiter()
operates on current for the dequeue operation. That results in several
problems:

  1) the rbtree dequeue happens without waiter::task::pi_lock being held

  2) the waiter task's pi_blocked_on state is not cleared, which leaves a
     dangling pointer primed for UAF around.

  3) rt_mutex_adjust_prio_chain() operates on the wrong top priority waiter
     task

Use waiter::task instead of current in all related operations in
remove_waiter() to cure those problems.

[ tglx: Fixup rt_mutex_adjust_prio_chain(), add a comment and amend the
  	changelog ]

[![CVE-2026-43499](https://secdb.nttzen.cloud/cve/card/CVE-2026-43499)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-43499)


---

## Januscape

**Category:** Memory Corruption (buffer overflow, UAF, heap overflow), Denial of Service, Remote Code Execution, Local Privilege Escalation

**Disclosure date:** 2026-07-04

### References
- https://github.com/V4bel/Januscape (Januscape: Guest-to-Host Escape in KVM/x86, PoC)


### [CVE-2026-53359](https://secdb.nttzen.cloud/cve/detail/CVE-2026-53359)

In the Linux kernel, the following vulnerability has been resolved:

KVM: x86: Fix shadow paging use-after-free due to unexpected role

Commit 0cb2af2ea66ad ("KVM: x86: Fix shadow paging use-after-free due
to unexpected GFN") fixed a shadow paging mismatch between stored and
computed GFNs; the bug could be triggered by changing a PDE mapping from
outside the guest, and then deleting a memslot.  The rmap_remove()
call would miss entries created after the PDE change because the GFN
of the leaf SPTE does not match the GFN of the struct kvm_mmu_page.

A similar hole however remains if the modified PDE points to a non-leaf
page.  In this case the gfn can be made to match, but the role does not
match: the original large 2MB page creates a kvm_mmu_page with direct=1,
while the new 4KB needs a kvm_mmu_page with direct=0.  However,
kvm_mmu_get_child_sp() does not compare the role, and therefore reuses
the page.

The next step is installing a leaf (4KB) SPTE on the new path which
records an rmap entry under the gfn resolved by the walk.  But when
that child is zapped its parent kvm_mmu_page has direct=1 and
kvm_mmu_page_get_gfn() computes the gfn for the 4KB page as
sp->gfn + index instead of using sp->shadowed_translation[] (or sp->gfns[]
in older kernels).  It therefore fails to remove the recorded entry.

When the memslot is dropped the shadow page is freed but the rmap
entry survives, as in the scenario that was already fixed.  Code that
later walks that gfn (dirty logging, MMU notifier invalidation, and
so on) dereferences an sptep that lies in the freed page, causing the
use-after-free.

[![CVE-2026-53359](https://secdb.nttzen.cloud/cve/card/CVE-2026-53359)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-53359)


---

## DirtyClone

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-06-25

### [CVE-2026-43503](https://secdb.nttzen.cloud/cve/detail/CVE-2026-43503)

In the Linux kernel, the following vulnerability has been resolved:

net: skbuff: propagate shared-frag marker through frag-transfer helpers

Two frag-transfer helpers (__pskb_copy_fclone() and skb_shift()) fail
to propagate the SKBFL_SHARED_FRAG bit in skb_shinfo()->flags when
moving frags from source to destination.  __pskb_copy_fclone() defers
the rest of the shinfo metadata to skb_copy_header() after copying
frag descriptors, but that helper only carries over gso_{size,segs,
type} and never touches skb_shinfo()->flags; skb_shift() moves frag
descriptors directly and leaves flags untouched.  As a result, the
destination skb keeps a reference to the same externally-owned or
page-cache-backed pages while reporting skb_has_shared_frag() as
false.

The mismatch is harmful in any in-place writer that uses
skb_has_shared_frag() to decide whether shared pages must be detoured
through skb_cow_data().  ESP input is one such writer (esp4.c,
esp6.c), and a single nft 'dup to <local>' rule -- or any other
nf_dup_ipv4() / xt_TEE caller -- is enough to land a pskb_copy()'d
skb in esp_input() with the marker stripped, letting an unprivileged
user write into the page cache of a root-owned read-only file via
authencesn-ESN stray writes.

Set SKBFL_SHARED_FRAG on the destination whenever frag descriptors
were actually moved from the source.  skb_copy() and skb_copy_expand()
share skb_copy_header() too but linearize all paged data into freshly
allocated head storage and emerge with nr_frags == 0, so
skb_has_shared_frag() returns false on its own; they need no change.

The same omission exists in skb_gro_receive() and skb_gro_receive_list().
The former moves the incoming skb's frag descriptors into the
accumulator's last sub-skb via two paths (a direct frag-move loop and
the head_frag + memcpy path); the latter chains the incoming skb whole
onto p's frag_list.  Downstream skb_segment() reads only
skb_shinfo(p)->flags, and skb_segment_list() reuses each sub-skb's
shinfo as the nskb -- both p and lp must carry the marker.

The same omission also exists in tcp_clone_payload(), which builds an
MTU probe skb by moving frag descriptors from skbs on sk_write_queue
into a freshly allocated nskb.  The helper falls into the same family
and warrants the same fix for consistency; no TCP TX-side in-place
writer is currently known to reach a user page through this gap, but
a future consumer depending on the marker would regress silently.

The same omission exists in skb_segment(): the per-iteration flag
merge takes only head_skb's flag, and the inner switch that rebinds
frag_skb to list_skb on head_skb-frags exhaustion does not fold the
new frag_skb's flag into nskb.  Fold frag_skb's flag at both sites
so segments drawing frags from frag_list members carry the marker.

[![CVE-2026-43503](https://secdb.nttzen.cloud/cve/card/CVE-2026-43503)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-43503)


---

## Bad Epoll

**Disclosure date:** 2026-06-24

### References
- https://badepoll.com/ (Bad Epoll: The bug missed by Mythos, Research)


### [CVE-2026-46242](https://secdb.nttzen.cloud/cve/detail/CVE-2026-46242)

In the Linux kernel, the following vulnerability has been resolved:

eventpoll: fix ep_remove struct eventpoll / struct file UAF

ep_remove() (via ep_remove_file()) cleared file->f_ep under
file->f_lock but then kept using @file inside the critical section
(is_file_epoll(), hlist_del_rcu() through the head, spin_unlock).
A concurrent __fput() taking the eventpoll_release() fastpath in
that window observed the transient NULL, skipped
eventpoll_release_file() and ran to f_op->release / file_free().

For the epoll-watches-epoll case, f_op->release is
ep_eventpoll_release() -> ep_clear_and_put() -> ep_free(), which
kfree()s the watched struct eventpoll. Its embedded ->refs
hlist_head is exactly where epi->fllink.pprev points, so the
subsequent hlist_del_rcu()'s "*pprev = next" scribbles into freed
kmalloc-192 memory.

In addition, struct file is SLAB_TYPESAFE_BY_RCU, so the slot
backing @file could be recycled by alloc_empty_file() --
reinitializing f_lock and f_ep -- while ep_remove() is still
nominally inside that lock. The upshot is an attacker-controllable
kmem_cache_free() against the wrong slab cache.

Pin @file via epi_fget() at the top of ep_remove() and gate the
critical section on the pin succeeding. With the pin held @file
cannot reach refcount zero, which holds __fput() off and
transitively keeps the watched struct eventpoll alive across the
hlist_del_rcu() and the f_lock use, closing both UAFs.

If the pin fails @file has already reached refcount zero and its
__fput() is in flight. Because we bailed before clearing f_ep,
that path takes the eventpoll_release() slow path into
eventpoll_release_file() and blocks on ep->mtx until the waiter
side's ep_clear_and_put() drops it. The bailed epi's share of
ep->refcount stays intact, so the trailing ep_refcount_dec_and_test()
in ep_clear_and_put() cannot free the eventpoll out from under
eventpoll_release_file(); the orphaned epi is then cleaned up
there.

A successful pin also proves we are not racing
eventpoll_release_file() on this epi, so drop the now-redundant
re-check of epi->dying under f_lock. The cheap lockless
READ_ONCE(epi->dying) fast-path bailout stays.

[![CVE-2026-46242](https://secdb.nttzen.cloud/cve/card/CVE-2026-46242)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-46242)


---

## Squidbleed

**Disclosure date:** 2026-06-12

### [CVE-2026-47729](https://secdb.nttzen.cloud/cve/detail/CVE-2026-47729)

Squid is a caching proxy for the Web. Prior to 7.6, due to an improper validation of syntactic correctness of input in the FTP gateway (src/clients/FtpGateway.cc), Squid is vulnerable to an out-of-bounds read: when a listing entry date in the TypeA or TypeB directory-listing formats is not followed by a filename, parsing was not restricted to the input buffer, so a trusted client accessing a misbehaving FTP server through Squid's gateway feature could read memory from random unrelated transactions. This issue is fixed in version 7.6.

[![CVE-2026-47729](https://secdb.nttzen.cloud/cve/card/CVE-2026-47729)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-47729)


---

## RoguePlanet

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-06-09

### [CVE-2026-50656](https://secdb.nttzen.cloud/cve/detail/CVE-2026-50656)

Microsoft is aware of an elevation of privilege in the Microsoft Malware Protection Engine in Microsoft Defender publicly referred to as &quot;RoguePlanet &quot;.

[![CVE-2026-50656](https://secdb.nttzen.cloud/cve/card/CVE-2026-50656)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-50656)


---

## HTTP/2 Bomb

**Category:** Denial of Service

**Disclosure date:** 2026-05-27

### [CVE-2026-49975](https://secdb.nttzen.cloud/cve/detail/CVE-2026-49975)

Memory Allocation with Excessive Size Value vulnerability in Apache HTTP Server's mod_http leads to denial of service via malicious HTTP requests.

This issue affects Apache HTTP Server: from 2.4.17 through 2.4.67.

[![CVE-2026-49975](https://secdb.nttzen.cloud/cve/card/CVE-2026-49975)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-49975)


---

## nginx-poolslip

**Disclosure date:** 2026-05-21

### [CVE-2026-9256](https://secdb.nttzen.cloud/cve/detail/CVE-2026-9256)

NGINX Plus and NGINX Open Source have a vulnerability in the ngx_http_rewrite_module module. This vulnerability exists when a rewrite directive uses a regex pattern with distinct, overlapping Perl-Compatible Regular Expression (PCRE) captures (for example, ^/((.*))$) and a replacement string that references multiple such captures (for example, $1$2) in a redirect or arguments context. An unauthenticated attacker along with conditions beyond their control can exploit this vulnerability by sending crafted HTTP requests. This may cause a heap buffer overflow in the NGINX worker process leading to a restart. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR. 


Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

[![CVE-2026-9256](https://secdb.nttzen.cloud/cve/card/CVE-2026-9256)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-9256)


---

## YellowKey

**Disclosure date:** 2026-05-20

### [CVE-2026-45585](https://secdb.nttzen.cloud/cve/detail/CVE-2026-45585)

Microsoft is aware of a security feature bypass vulnerability in Windows publicly referred to as &quot;YellowKey&quot;. The proof of concept for this vulnerability has been made public violating coordinated vulnerability best practices.
We are issuing this CVE to provide mitigation guidance that can be implemented to protect against this vulnerability until the security update is made available.
Mitigation FAQs
Should I leverage the temporary mitigation?
Microsoft recommends that you consider implementing these mitigations if you are concerned your devices and data are at risk of being compromised or stolen. For example, if your organization’s employees take their work devices home or on business travel.
What impact to service availability/management could be caused by implementing the mitigations?
Implementing these mitigations will not impact service availability or management operations.
Do customers need to revert the changes made to mitigate the vulnerability once the security update to protect against this vulnerability is available?
No. The security update will maintain the mitigation's behavior once the security update is installed.
I am using TPM+PIN, am I at risk of this vulnerability being exploited
No, if you are using TPM+PIN the vulnerability is not exploitable.

[![CVE-2026-45585](https://secdb.nttzen.cloud/cve/card/CVE-2026-45585)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-45585)


---

## ssh-keysign-pwn

**Disclosure date:** 2026-05-15

### [CVE-2026-46333](https://secdb.nttzen.cloud/cve/detail/CVE-2026-46333)

In the Linux kernel, the following vulnerability has been resolved:

ptrace: slightly saner 'get_dumpable()' logic

The 'dumpability' of a task is fundamentally about the memory image of
the task - the concept comes from whether it can core dump or not - and
makes no sense when you don't have an associated mm.

And almost all users do in fact use it only for the case where the task
has a mm pointer.

But we have one odd special case: ptrace_may_access() uses 'dumpable' to
check various other things entirely independently of the MM (typically
explicitly using flags like PTRACE_MODE_READ_FSCREDS).  Including for
threads that no longer have a VM (and maybe never did, like most kernel
threads).

It's not what this flag was designed for, but it is what it is.

The ptrace code does check that the uid/gid matches, so you do have to
be uid-0 to see kernel thread details, but this means that the
traditional "drop capabilities" model doesn't make any difference for
this all.

Make it all make a *bit* more sense by saying that if you don't have a
MM pointer, we'll use a cached "last dumpability" flag if the thread
ever had a MM (it will be zero for kernel threads since it is never
set), and require a proper CAP_SYS_PTRACE capability to override.

[![CVE-2026-46333](https://secdb.nttzen.cloud/cve/card/CVE-2026-46333)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-46333)


---

## Fragnesia

**Disclosure date:** 2026-05-13

### [CVE-2026-46300](https://secdb.nttzen.cloud/cve/detail/CVE-2026-46300)

In the Linux kernel, the following vulnerability has been resolved:

net: skbuff: preserve shared-frag marker during coalescing

skb_try_coalesce() can attach paged frags from @from to @to.  If @from
has SKBFL_SHARED_FRAG set, the resulting @to skb can contain the same
externally-owned or page-cache-backed frags, but the shared-frag marker
is currently lost.

That breaks the invariant relied on by later in-place writers.  In
particular, ESP input checks skb_has_shared_frag() before deciding
whether an uncloned nonlinear skb can skip skb_cow_data().  If TCP
receive coalescing has moved shared frags into an unmarked skb, ESP can
see skb_has_shared_frag() as false and decrypt in place over page-cache
backed frags.

Propagate SKBFL_SHARED_FRAG when skb_try_coalesce() transfers paged
frags.  The tailroom copy path does not need the marker because it copies
bytes into @to's linear data rather than transferring frag descriptors.

[![CVE-2026-46300](https://secdb.nttzen.cloud/cve/card/CVE-2026-46300)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-46300)


---

## NGINX Rift

**Disclosure date:** 2026-05-13

### References
- https://depthfirst.com/research/nginx-rift-achieving-nginx-rce-via-an-18-year-old-vulnerability (NGINX Rift: Achieving NGINX Remote Code Execution via an 18-Year-Old Vulnerability, Research)


### [CVE-2026-42945](https://secdb.nttzen.cloud/cve/detail/CVE-2026-42945)

NGINX Plus and NGINX Open Source have a vulnerability in the ngx_http_rewrite_module module. This vulnerability exists when the rewrite directive is followed by a rewrite, if, or set directive and an unnamed Perl-Compatible Regular Expression (PCRE) capture (for example, $1, $2) with a replacement string that includes a question mark (?). An unauthenticated attacker along with conditions beyond its control can exploit this vulnerability by sending crafted HTTP requests. This may cause a heap buffer overflow in the NGINX worker process leading to a restart. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR.  Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

[![CVE-2026-42945](https://secdb.nttzen.cloud/cve/card/CVE-2026-42945)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-42945)


---

## Dead.Letter

**Disclosure date:** 2026-05-12

### References
- https://xbow.com/blog/dead-letter-cve-2026-45185-xbow-found-rce-exim (Dead.Letter (CVE-2026-45185) How XBOW Found an Unauthenticated RCE on Exim, Research)


### [CVE-2026-45185](https://secdb.nttzen.cloud/cve/detail/CVE-2026-45185)

Exim before 4.99.3, in certain GnuTLS configurations, has a remotely reachable use-after-free in the BDAT body parsing path. It is triggered when a client sends a TLS close_notify mid-body during a CHUNKING transfer, followed by a final cleartext byte on the same TCP connection. This can lead to heap corruption. An unauthenticated network attacker exploiting this vulnerability could execute arbitrary code.

[![CVE-2026-45185](https://secdb.nttzen.cloud/cve/card/CVE-2026-45185)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-45185)


---

## DirtyDecrypt

**Alternative names:** DirtyCBC

**Disclosure date:** 2026-05-09

### [CVE-2026-31635](https://secdb.nttzen.cloud/cve/detail/CVE-2026-31635)

In the Linux kernel, the following vulnerability has been resolved:

rxrpc: fix oversized RESPONSE authenticator length check

rxgk_verify_response() decodes auth_len from the packet and is supposed
to verify that it fits in the remaining bytes. The existing check is
inverted, so oversized RESPONSE authenticators are accepted and passed
to rxgk_decrypt_skb(), which can later reach skb_to_sgvec() with an
impossible length and hit BUG_ON(len).

Decoded from the original latest-net reproduction logs with
scripts/decode_stacktrace.sh:

RIP: __skb_to_sgvec()
  [net/core/skbuff.c:5285 (discriminator 1)]
Call Trace:
 skb_to_sgvec() [net/core/skbuff.c:5305]
 rxgk_decrypt_skb() [net/rxrpc/rxgk_common.h:81]
 rxgk_verify_response() [net/rxrpc/rxgk.c:1268]
 rxrpc_process_connection()
   [net/rxrpc/conn_event.c:266 net/rxrpc/conn_event.c:364
    net/rxrpc/conn_event.c:386]
 process_one_work() [kernel/workqueue.c:3281]
 worker_thread()
   [kernel/workqueue.c:3353 kernel/workqueue.c:3440]
 kthread() [kernel/kthread.c:436]
 ret_from_fork() [arch/x86/kernel/process.c:164]

Reject authenticator lengths that exceed the remaining packet payload.

[![CVE-2026-31635](https://secdb.nttzen.cloud/cve/card/CVE-2026-31635)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-31635)


---

## Dirty Frag

**Disclosure date:** 2026-05-07

### References
- https://dirtyfrag.io/ (Dirty Frag, Official Website)


### [CVE-2026-43284](https://secdb.nttzen.cloud/cve/detail/CVE-2026-43284)

In the Linux kernel, the following vulnerability has been resolved:

xfrm: esp: avoid in-place decrypt on shared skb frags

MSG_SPLICE_PAGES can attach pages from a pipe directly to an skb. TCP
marks such skbs with SKBFL_SHARED_FRAG after skb_splice_from_iter(),
so later paths that may modify packet data can first make a private
copy. The IPv4/IPv6 datagram append paths did not set this flag when
splicing pages into UDP skbs.

That leaves an ESP-in-UDP packet made from shared pipe pages looking
like an ordinary uncloned nonlinear skb. ESP input then takes the no-COW
fast path for uncloned skbs without a frag_list and decrypts in place
over data that is not owned privately by the skb.

Mark IPv4/IPv6 datagram splice frags with SKBFL_SHARED_FRAG, matching
TCP. Also make ESP input fall back to skb_cow_data() when the flag is
present, so ESP does not decrypt externally backed frags in place.
Private nonlinear skb frags still use the existing fast path.

This intentionally does not change ESP output. In esp_output_head(),
the path that appends the ESP trailer to existing skb tailroom without
calling skb_cow_data() is not reachable for nonlinear skbs:
skb_tailroom() returns zero when skb->data_len is nonzero, while ESP
tailen is positive. Thus ESP output will either use the separate
destination-frag path or fall back to skb_cow_data().

[![CVE-2026-43284](https://secdb.nttzen.cloud/cve/card/CVE-2026-43284)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-43284)

### [CVE-2026-43500](https://secdb.nttzen.cloud/cve/detail/CVE-2026-43500)

In the Linux kernel, the following vulnerability has been resolved:

rxrpc: Also unshare DATA/RESPONSE packets when paged frags are present

The DATA-packet handler in rxrpc_input_call_event() and the RESPONSE
handler in rxrpc_verify_response() copy the skb to a linear one before
calling into the security ops only when skb_cloned() is true.  An skb
that is not cloned but still carries externally-owned paged fragments
(e.g. SKBFL_SHARED_FRAG set by splice() into a UDP socket via
__ip_append_data, or a chained skb_has_frag_list()) falls through to
the in-place decryption path, which binds the frag pages directly into
the AEAD/skcipher SGL via skb_to_sgvec().

Extend the gate to also unshare when skb_has_frag_list() or
skb_has_shared_frag() is true.  This catches the splice-loopback vector
and other externally-shared frag sources while preserving the
zero-copy fast path for skbs whose frags are kernel-private (e.g. NIC
page_pool RX, GRO).  The OOM/trace handling already in place is reused.

[![CVE-2026-43500](https://secdb.nttzen.cloud/cve/card/CVE-2026-43500)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-43500)


---

## Copy Fail

**Disclosure date:** 2026-04-29

### References
- https://copy.fail/ (Copy Fail, Official Website)


### [CVE-2026-31431](https://secdb.nttzen.cloud/cve/detail/CVE-2026-31431)

In the Linux kernel, the following vulnerability has been resolved:

crypto: algif_aead - Revert to operating out-of-place

This mostly reverts commit 72548b093ee3 except for the copying of
the associated data.

There is no benefit in operating in-place in algif_aead since the
source and destination come from different mappings.  Get rid of
all the complexity added for in-place operation and just copy the
AD directly.

[![CVE-2026-31431](https://secdb.nttzen.cloud/cve/card/CVE-2026-31431)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-31431)


---

## Pack2TheRoot

**Disclosure date:** 2026-04-22

### [CVE-2026-41651](https://secdb.nttzen.cloud/cve/detail/CVE-2026-41651)

PackageKit is a a D-Bus abstraction layer that allows the user to manage packages in a secure way using a cross-distro, cross-architecture API. PackageKit between and including versions 1.0.2 and 1.3.4 is vulnerable to a time-of-check time-of-use (TOCTOU) race condition on transaction flags that allows unprivileged users to install packages as root and thus leads to a local privilege escalation. This is patched in version 1.3.5.

A local unprivileged user can install arbitrary RPM packages as root, including executing RPM scriptlets, without authentication. The vulnerability is a TOCTOU race condition on `transaction->cached_transaction_flags`  combined with a silent state-machine guard that discards illegal backward transitions while leaving corrupted flags in place. Three bugs exist in `src/pk-transaction.c`:
1. Unconditional flag overwrite (line 4036): `InstallFiles()` writes caller-supplied flags to `transaction->cached_transaction_flags` without checking whether the transaction has already been  authorized/started. A second call blindly overwrites the flags even while the transaction is RUNNING.
2. Silent state-transition rejection (lines 873–882): `pk_transaction_set_state()` silently discards backward state transitions (e.g. `RUNNING` → `WAITING_FOR_AUTH`) but the flag overwrite at step 1 already happened. The transaction continues running with corrupted flags.
3. Late flag read at execution time (lines 2273–2277): The scheduler's idle callback reads cached_transaction_flags at dispatch time, not at authorization time. If flags were overwritten between authorization and execution, the backend sees the attacker's flags.

[![CVE-2026-41651](https://secdb.nttzen.cloud/cve/card/CVE-2026-41651)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-41651)


---

## RedSun

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-04-16

### [CVE-2026-41091](https://secdb.nttzen.cloud/cve/detail/CVE-2026-41091)

Improper link resolution before file access ('link following') in Microsoft Defender allows an authorized attacker to elevate privileges locally.

[![CVE-2026-41091](https://secdb.nttzen.cloud/cve/card/CVE-2026-41091)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-41091)


---

## UnDefend

**Category:** Denial of Service

**Disclosure date:** 2026-04-16

### [CVE-2026-45498](https://secdb.nttzen.cloud/cve/detail/CVE-2026-45498)

Uncontrolled resource consumption in Microsoft Defender allows an unauthorized attacker to deny service locally.

[![CVE-2026-45498](https://secdb.nttzen.cloud/cve/card/CVE-2026-45498)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-45498)


---

## BlueHammer

**Category:** Local Privilege Escalation

**Disclosure date:** 2026-04-03

### [CVE-2026-33825](https://secdb.nttzen.cloud/cve/detail/CVE-2026-33825)

Insufficient granularity of access control in Microsoft Defender allows an authorized attacker to elevate privileges locally.

[![CVE-2026-33825](https://secdb.nttzen.cloud/cve/card/CVE-2026-33825)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-33825)


---

## RegPwn

**Disclosure date:** 2026-03-18

### [CVE-2026-24291](https://secdb.nttzen.cloud/cve/detail/CVE-2026-24291)

Incorrect permission assignment for critical resource in Windows Accessibility Infrastructure (ATBroker.exe) allows an authorized attacker to elevate privileges locally.

[![CVE-2026-24291](https://secdb.nttzen.cloud/cve/card/CVE-2026-24291)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-24291)


---

## Metro4Shell

**Disclosure date:** 2026-02-03

### [CVE-2025-11953](https://secdb.nttzen.cloud/cve/detail/CVE-2025-11953)

The Metro Development Server, which is opened by the React Native Community CLI, binds to external interfaces by default. The server exposes an endpoint that is vulnerable to OS command injection. This allows unauthenticated network attackers to send a POST request to the server and run arbitrary executables. On Windows, the attackers can also execute arbitrary shell commands with fully controlled arguments.

[![CVE-2025-11953](https://secdb.nttzen.cloud/cve/card/CVE-2025-11953)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-11953)


---

## WhisperPair

**Disclosure date:** 2026-01-12

### [CVE-2025-36911](https://secdb.nttzen.cloud/cve/detail/CVE-2025-36911)

In key-based pairing, there is a possible ID due to a logic error in the code. This could lead to remote (proximal/adjacent) information disclosure of user's conversations and location with no additional execution privileges needed. User interaction is not needed for exploitation.

[![CVE-2025-36911](https://secdb.nttzen.cloud/cve/card/CVE-2025-36911)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-36911)


---

## Ni8mare

**Disclosure date:** 2026-01-07

### References
- https://www.cyera.com/research-labs/ni8mare-unauthenticated-remote-code-execution-in-n8n-cve-2026-21858 (Ni8mare - Unauthenticated Remote Code Execution in n8n (CVE-2026-21858), Research)


### [CVE-2026-21858](https://secdb.nttzen.cloud/cve/detail/CVE-2026-21858)

n8n is an open source workflow automation platform. Versions starting with 1.65.0 and below 1.121.0 enable an attacker to access files on the underlying server through execution of certain form-based workflows. A vulnerable workflow could grant access to an unauthenticated remote attacker, resulting in exposure of sensitive information stored on the system and may enable further compromise depending on deployment configuration and workflow usage. This issue is fixed in version 1.121.0.

[![CVE-2026-21858](https://secdb.nttzen.cloud/cve/card/CVE-2026-21858)](https://secdb.nttzen.cloud/cve/detail/CVE-2026-21858)


---

## Mongobleed

**Disclosure date:** 2025-12-19

### [CVE-2025-14847](https://secdb.nttzen.cloud/cve/detail/CVE-2025-14847)

Mismatched length fields in Zlib compressed protocol headers may allow a read of uninitialized heap memory by an unauthenticated client. This issue affects all MongoDB Server v7.0 prior to 7.0.28 versions, MongoDB Server v8.0 versions prior to 8.0.17, MongoDB Server v8.2 versions prior to 8.2.3, MongoDB Server v6.0 versions prior to 6.0.27, MongoDB Server v5.0 versions prior to 5.0.32, MongoDB Server v4.4 versions prior to 4.4.30, MongoDB Server v4.2 versions greater than or equal to 4.2.0, MongoDB Server v4.0 versions greater than or equal to 4.0.0, and MongoDB Server v3.6 versions greater than or equal to 3.6.0.

[![CVE-2025-14847](https://secdb.nttzen.cloud/cve/card/CVE-2025-14847)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-14847)


---

## React2Shell

**Disclosure date:** 2025-12-03

### References
- https://react2shell.com/ (React2Shell (CVE-2025-55182), Official Website)


### [CVE-2025-55182](https://secdb.nttzen.cloud/cve/detail/CVE-2025-55182)

A pre-authentication remote code execution vulnerability exists in React Server Components versions 19.0.0, 19.1.0, 19.1.1, and 19.2.0 including the following packages: react-server-dom-parcel, react-server-dom-turbopack, and react-server-dom-webpack. The vulnerable code unsafely deserializes payloads from HTTP requests to Server Function endpoints.

[![CVE-2025-55182](https://secdb.nttzen.cloud/cve/card/CVE-2025-55182)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-55182)


---

## TARmageddon

**Disclosure date:** 2025-10-21

### References
- https://edera.dev/stories/tarmageddon (TARmageddon (CVE-2025-62518): RCE Vulnerability Highlights the Challenges of Open Source Abandonware, Research)


### [CVE-2025-62518](https://secdb.nttzen.cloud/cve/detail/CVE-2025-62518)

astral-tokio-tar is a tar archive reading/writing library for async Rust. Versions of astral-tokio-tar prior to 0.5.6 contain a boundary parsing vulnerability that allows attackers to smuggle additional archive entries by exploiting inconsistent PAX/ustar header handling. When processing archives with PAX-extended headers containing size overrides, the parser incorrectly advances stream position based on ustar header size (often zero) instead of the PAX-specified size, causing it to interpret file content as legitimate tar headers. This issue has been patched in version 0.5.6. There are no workarounds.

[![CVE-2025-62518](https://secdb.nttzen.cloud/cve/card/CVE-2025-62518)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-62518)


---

## ToolShell

**Disclosure date:** 2025-07-08

### [CVE-2025-49704](https://secdb.nttzen.cloud/cve/detail/CVE-2025-49704)

Improper control of generation of code ('code injection') in Microsoft Office SharePoint allows an authorized attacker to execute code over a network.

[![CVE-2025-49704](https://secdb.nttzen.cloud/cve/card/CVE-2025-49704)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-49704)

### [CVE-2025-49706](https://secdb.nttzen.cloud/cve/detail/CVE-2025-49706)

Improper authentication in Microsoft Office SharePoint allows an unauthorized attacker to perform spoofing over a network.

[![CVE-2025-49706](https://secdb.nttzen.cloud/cve/card/CVE-2025-49706)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-49706)

### [CVE-2025-53770](https://secdb.nttzen.cloud/cve/detail/CVE-2025-53770)

Deserialization of untrusted data in on-premises Microsoft SharePoint Server allows an unauthorized attacker to execute code over a network.
Microsoft is aware that an exploit for CVE-2025-53770 exists in the wild.
Microsoft is preparing and fully testing a comprehensive update to address this vulnerability.  In the meantime, please make sure that the mitigation provided in this CVE documentation is in place so that you are protected from exploitation.

[![CVE-2025-53770](https://secdb.nttzen.cloud/cve/card/CVE-2025-53770)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-53770)

### [CVE-2025-53771](https://secdb.nttzen.cloud/cve/detail/CVE-2025-53771)

Improper authentication in Microsoft Office SharePoint allows an unauthorized attacker to perform spoofing over a network.

[![CVE-2025-53771](https://secdb.nttzen.cloud/cve/card/CVE-2025-53771)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-53771)


---

## chwoot

**Disclosure date:** 2025-06-30

### References
- https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/ (Sudo chroot elevation of privilege, Research)


### [CVE-2025-32463](https://secdb.nttzen.cloud/cve/detail/CVE-2025-32463)

Sudo before 1.9.17p1 allows local users to obtain root access because /etc/nsswitch.conf from a user-controlled directory is used with the --chroot option.

[![CVE-2025-32463](https://secdb.nttzen.cloud/cve/card/CVE-2025-32463)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-32463)


---

## CitrixBleed 2

**Disclosure date:** 2025-06-17

### [CVE-2025-5777](https://secdb.nttzen.cloud/cve/detail/CVE-2025-5777)

Insufficient input validation leading to memory overread when the NetScaler is configured as a Gateway (VPN virtual server, ICA Proxy, CVPN, RDP Proxy) OR AAA virtual server

[![CVE-2025-5777](https://secdb.nttzen.cloud/cve/card/CVE-2025-5777)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-5777)


---

## ReVault

**Disclosure date:** 2025-06-13

### [CVE-2025-24311](https://secdb.nttzen.cloud/cve/detail/CVE-2025-24311)

An out-of-bounds read vulnerability exists in the cv_send_blockdata 
functionality of Dell ControlVault3 prior to 5.15.10.14 and Dell ControlVault3 Plus prior to 6.2.26.36. A specially crafted 
ControlVault API call can lead to an information leak. An attacker can 
issue an API call to trigger this vulnerability.

[![CVE-2025-24311](https://secdb.nttzen.cloud/cve/card/CVE-2025-24311)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-24311)

### [CVE-2025-24919](https://secdb.nttzen.cloud/cve/detail/CVE-2025-24919)

A deserialization of untrusted input vulnerability exists in the cvhDecapsulateCmd functionality of Dell ControlVault3 prior to 5.15.10.14 and ControlVault3 Plus prior to 6.2.26.36. A specially crafted ControlVault response to a command can lead to arbitrary code execution. An attacker can compromise a ControlVault firmware and have it craft a malicious response to trigger this vulnerability.

[![CVE-2025-24919](https://secdb.nttzen.cloud/cve/card/CVE-2025-24919)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-24919)

### [CVE-2025-24922](https://secdb.nttzen.cloud/cve/detail/CVE-2025-24922)

A stack-based buffer overflow vulnerability exists in the 
securebio_identify functionality of Dell ControlVault3 prior to 5.15.10.14 and Dell ControlVault3 Plus prior to 6.2.26.36. A 
specially crafted malicious cv_object can lead to a arbitrary code 
execution. An attacker can issue an API call to trigger this 
vulnerability.

[![CVE-2025-24922](https://secdb.nttzen.cloud/cve/card/CVE-2025-24922)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-24922)

### [CVE-2025-25050](https://secdb.nttzen.cloud/cve/detail/CVE-2025-25050)

An out-of-bounds write vulnerability exists in the 
cv_upgrade_sensor_firmware functionality of Dell ControlVault3 prior to 5.15.10.14 and Dell ControlVault 3 Plus prior to 6.2.26.36.
 A specially crafted ControlVault API call can lead to an out-of-bounds 
write. An attacker can issue an API call to trigger this vulnerability.

[![CVE-2025-25050](https://secdb.nttzen.cloud/cve/card/CVE-2025-25050)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-25050)

### [CVE-2025-25215](https://secdb.nttzen.cloud/cve/detail/CVE-2025-25215)

An arbitrary free vulnerability exists in the cv_close functionality of 
Dell ControlVault3 prior to 5.15.10.14 and Dell ControlVault3 Plus prior to 6.2.26.36. A specially crafted ControlVault API call 
can lead to an arbitrary free. An attacker can forge a fake session to 
trigger this vulnerability.

[![CVE-2025-25215](https://secdb.nttzen.cloud/cve/card/CVE-2025-25215)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-25215)


---

## IngressNightmare

**Disclosure date:** 2025-03-24

### References
- https://www.wiz.io/blog/ingress-nginx-kubernetes-vulnerabilities (IngressNightmare: CVE-2025-1974 - 9.8 Critical Unauthenticated Remote Code Execution Vulnerabilities in Ingress NGINX, Research)


### [CVE-2025-1097](https://secdb.nttzen.cloud/cve/detail/CVE-2025-1097)

A security issue was discovered in  ingress-nginx https://github.com/kubernetes/ingress-nginx  where the `auth-tls-match-cn` Ingress annotation can be used to inject configuration into nginx. This can lead to arbitrary code execution in the context of the ingress-nginx controller, and disclosure of Secrets accessible to the controller. (Note that in the default installation, the controller can access all Secrets cluster-wide.)

[![CVE-2025-1097](https://secdb.nttzen.cloud/cve/card/CVE-2025-1097)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-1097)

### [CVE-2025-1098](https://secdb.nttzen.cloud/cve/detail/CVE-2025-1098)

A security issue was discovered in  ingress-nginx https://github.com/kubernetes/ingress-nginx  where the `mirror-target` and `mirror-host` Ingress annotations can be used to inject arbitrary configuration into nginx. This can lead to arbitrary code execution in the context of the ingress-nginx controller, and disclosure of Secrets accessible to the controller. (Note that in the default installation, the controller can access all Secrets cluster-wide.)

[![CVE-2025-1098](https://secdb.nttzen.cloud/cve/card/CVE-2025-1098)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-1098)

### [CVE-2025-1974](https://secdb.nttzen.cloud/cve/detail/CVE-2025-1974)

A security issue was discovered in Kubernetes where under certain conditions, an unauthenticated attacker with access to the pod network can achieve arbitrary code execution in the context of the ingress-nginx controller. This can lead to disclosure of Secrets accessible to the controller. (Note that in the default installation, the controller can access all Secrets cluster-wide.)

[![CVE-2025-1974](https://secdb.nttzen.cloud/cve/card/CVE-2025-1974)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-1974)

### [CVE-2025-24513](https://secdb.nttzen.cloud/cve/detail/CVE-2025-24513)

A security issue was discovered in  ingress-nginx https://github.com/kubernetes/ingress-nginx  where attacker-provided data are included in a filename by the ingress-nginx Admission Controller feature, resulting in directory traversal within the container. This could result in denial of service, or when combined with other vulnerabilities, limited disclosure of Secret objects from the cluster.

[![CVE-2025-24513](https://secdb.nttzen.cloud/cve/card/CVE-2025-24513)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-24513)

### [CVE-2025-24514](https://secdb.nttzen.cloud/cve/detail/CVE-2025-24514)

A security issue was discovered in  ingress-nginx https://github.com/kubernetes/ingress-nginx  where the `auth-url` Ingress annotation can be used to inject configuration into nginx. This can lead to arbitrary code execution in the context of the ingress-nginx controller, and disclosure of Secrets accessible to the controller. (Note that in the default installation, the controller can access all Secrets cluster-wide.)

[![CVE-2025-24514](https://secdb.nttzen.cloud/cve/card/CVE-2025-24514)](https://secdb.nttzen.cloud/cve/detail/CVE-2025-24514)


---

## LDAP Nightmare

**Disclosure date:** 2025-01-01

### [CVE-2024-49112](https://secdb.nttzen.cloud/cve/detail/CVE-2024-49112)

Windows Lightweight Directory Access Protocol (LDAP) Remote Code Execution Vulnerability

[![CVE-2024-49112](https://secdb.nttzen.cloud/cve/card/CVE-2024-49112)](https://secdb.nttzen.cloud/cve/detail/CVE-2024-49112)

### [CVE-2024-49113](https://secdb.nttzen.cloud/cve/detail/CVE-2024-49113)

Windows Lightweight Directory Access Protocol (LDAP) Denial of Service Vulnerability

[![CVE-2024-49113](https://secdb.nttzen.cloud/cve/card/CVE-2024-49113)](https://secdb.nttzen.cloud/cve/detail/CVE-2024-49113)


---

## MadLicense

**Disclosure date:** 2024-08-06

### [CVE-2024-38077](https://secdb.nttzen.cloud/cve/detail/CVE-2024-38077)

Windows Remote Desktop Licensing Service Remote Code Execution Vulnerability

[![CVE-2024-38077](https://secdb.nttzen.cloud/cve/card/CVE-2024-38077)](https://secdb.nttzen.cloud/cve/detail/CVE-2024-38077)


---

## Copy2Pwn

**Disclosure date:** 2024-08-06

### [CVE-2024-38213](https://secdb.nttzen.cloud/cve/detail/CVE-2024-38213)

Windows Mark of the Web Security Feature Bypass Vulnerability

[![CVE-2024-38213](https://secdb.nttzen.cloud/cve/card/CVE-2024-38213)](https://secdb.nttzen.cloud/cve/detail/CVE-2024-38213)


---

## regreSSHion

**Disclosure date:** 2024-07-01

### [CVE-2024-6387](https://secdb.nttzen.cloud/cve/detail/CVE-2024-6387)

A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.

[![CVE-2024-6387](https://secdb.nttzen.cloud/cve/card/CVE-2024-6387)](https://secdb.nttzen.cloud/cve/detail/CVE-2024-6387)


---

## SSID Confusion Attack

**Disclosure date:** 2024-05-15

### [CVE-2023-52424](https://secdb.nttzen.cloud/cve/detail/CVE-2023-52424)

The IEEE 802.11 standard sometimes enables an adversary to trick a victim into connecting to an unintended or untrusted network with Home WEP, Home WPA3 SAE-loop. Enterprise 802.1X/EAP, Mesh AMPE, or FILS, aka an "SSID Confusion" issue. This occurs because the SSID is not always used to derive the pairwise master key or session keys, and because there is not a protected exchange of an SSID during a 4-way handshake.

[![CVE-2023-52424](https://secdb.nttzen.cloud/cve/card/CVE-2023-52424)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-52424)


---

## TunnelVision

**Disclosure date:** 2024-05-06

### [CVE-2024-3661](https://secdb.nttzen.cloud/cve/detail/CVE-2024-3661)

DHCP can add routes to a client’s routing table via the classless static route option (121). VPN-based security solutions that rely on routes to redirect traffic can be forced to leak traffic over the physical interface. An attacker on the same local network can read, disrupt, or possibly modify network traffic that was expected to be protected by the VPN.

[![CVE-2024-3661](https://secdb.nttzen.cloud/cve/card/CVE-2024-3661)](https://secdb.nttzen.cloud/cve/detail/CVE-2024-3661)


---

## Wall-Escape

**Disclosure date:** 2024-03-27

### [CVE-2024-28085](https://secdb.nttzen.cloud/cve/detail/CVE-2024-28085)

wall in util-linux through 2.40, often installed with setgid tty permissions, allows escape sequences to be sent to other users' terminals through argv. (Specifically, escape sequences received from stdin are blocked, but escape sequences received from argv are not blocked.) There may be plausible scenarios where this leads to account takeover.

[![CVE-2024-28085](https://secdb.nttzen.cloud/cve/card/CVE-2024-28085)](https://secdb.nttzen.cloud/cve/detail/CVE-2024-28085)


---

## Flipping Pages

**Disclosure date:** 2024-03-26

### References
- https://pwning.tech/nftables/ (Flipping Pages: An analysis of a new Linux vulnerability in nf_tables and hardened exploitation techniques, Resource)


### [CVE-2024-1086](https://secdb.nttzen.cloud/cve/detail/CVE-2024-1086)

A use-after-free vulnerability in the Linux kernel's netfilter: nf_tables component can be exploited to achieve local privilege escalation.



The nft_verdict_init() function allows positive values as drop error within the hook verdict, and hence the nf_hook_slow() function can cause a double free vulnerability when NF_DROP is issued with a drop error which resembles NF_ACCEPT.



We recommend upgrading past commit f342de4e2f33e0e39165d8639387aa6c19dff660.

[![CVE-2024-1086](https://secdb.nttzen.cloud/cve/card/CVE-2024-1086)](https://secdb.nttzen.cloud/cve/detail/CVE-2024-1086)


---

## KeyTrap

**Disclosure date:** 2024-02-13

### [CVE-2023-50387](https://secdb.nttzen.cloud/cve/detail/CVE-2023-50387)

Certain DNSSEC aspects of the DNS protocol (in RFC 4033, 4034, 4035, 6840, and related RFCs) allow remote attackers to cause a denial of service (CPU consumption) via one or more DNSSEC responses, aka the "KeyTrap" issue. One of the concerns is that, when there is a zone with many DNSKEY and RRSIG records, the protocol specification implies that an algorithm must evaluate all combinations of DNSKEY and RRSIG records.

[![CVE-2023-50387](https://secdb.nttzen.cloud/cve/card/CVE-2023-50387)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-50387)


---

## Terrapin

**Disclosure date:** 2023-12-18

### [CVE-2023-48795](https://secdb.nttzen.cloud/cve/detail/CVE-2023-48795)

The SSH transport protocol with certain OpenSSH extensions, found in OpenSSH before 9.6 and other products, allows remote attackers to bypass integrity checks such that some packets are omitted (from the extension negotiation message), and a client and server may consequently end up with a connection for which some security features have been downgraded or disabled, aka a Terrapin attack. This occurs because the SSH Binary Packet Protocol (BPP), implemented by these extensions, mishandles the handshake phase and mishandles use of sequence numbers. For example, there is an effective attack against SSH's use of ChaCha20-Poly1305 (and CBC with Encrypt-then-MAC). The bypass occurs in chacha20-poly1305@openssh.com and (if CBC is used) the -etm@openssh.com MAC algorithms. This also affects Maverick Synergy Java SSH API before 3.1.0-SNAPSHOT, Dropbear through 2022.83, Ssh before 5.1.1 in Erlang/OTP, PuTTY before 0.80, AsyncSSH before 2.14.2, golang.org/x/crypto before 0.17.0, libssh before 0.10.6, libssh2 through 1.11.0, Thorn Tech SFTP Gateway before 3.4.6, Tera Term before 5.1, Paramiko before 3.4.0, jsch before 0.2.15, SFTPGo before 2.5.6, Netgate pfSense Plus through 23.09.1, Netgate pfSense CE through 2.7.2, HPN-SSH through 18.2.0, ProFTPD before 1.3.8b (and before 1.3.9rc2), ORYX CycloneSSH before 2.3.4, NetSarang XShell 7 before Build 0144, CrushFTP before 10.6.0, ConnectBot SSH library before 2.2.22, Apache MINA sshd through 2.11.0, sshj through 0.37.0, TinySSH through 20230101, trilead-ssh2 6401, LANCOM LCOS and LANconfig, FileZilla before 3.66.4, Nova before 11.8, PKIX-SSH before 14.4, SecureCRT before 9.4.3, Transmit5 before 5.10.4, Win32-OpenSSH before 9.5.0.0p1-Beta, WinSCP before 6.2.2, Bitvise SSH Server before 9.32, Bitvise SSH Client before 9.33, KiTTY through 0.76.1.13, the net-ssh gem 7.2.0 for Ruby, the mscdex ssh2 module before 1.15.0 for Node.js, the thrussh library before 0.35.1 for Rust, and the Russh crate before 0.40.2 for Rust.

[![CVE-2023-48795](https://secdb.nttzen.cloud/cve/card/CVE-2023-48795)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-48795)


---

## LogoFAIL

**Disclosure date:** 2023-12-06

### [CVE-2023-40238](https://secdb.nttzen.cloud/cve/detail/CVE-2023-40238)

A LogoFAIL issue was discovered in BmpDecoderDxe in Insyde InsydeH2O with kernel 5.2 before 05.28.47, 5.3 before 05.37.47, 5.4 before 05.45.47, 5.5 before 05.53.47, and 5.6 before 05.60.47 for certain Lenovo devices. Image parsing of crafted BMP logo files can copy data to a specific address during the DXE phase of UEFI execution. This occurs because of an integer signedness error involving PixelHeight and PixelWidth during RLE4/RLE8 compression.

[![CVE-2023-40238](https://secdb.nttzen.cloud/cve/card/CVE-2023-40238)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-40238)


---

## Reptar

**Disclosure date:** 2023-11-14

### [CVE-2023-23583](https://secdb.nttzen.cloud/cve/detail/CVE-2023-23583)

Sequence of processor instructions leads to unexpected behavior for some Intel(R) Processors may allow an authenticated user to potentially enable escalation of privilege and/or information disclosure and/or denial of service via local access.

[![CVE-2023-23583](https://secdb.nttzen.cloud/cve/card/CVE-2023-23583)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-23583)


---

## HTTP/2 Rapid Reset Attack

**Disclosure date:** 2023-10-10

### [CVE-2023-44487](https://secdb.nttzen.cloud/cve/detail/CVE-2023-44487)

The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.

[![CVE-2023-44487](https://secdb.nttzen.cloud/cve/card/CVE-2023-44487)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-44487)


---

## CitrixBleed

**Disclosure date:** 2023-10-10

### [CVE-2023-4966](https://secdb.nttzen.cloud/cve/detail/CVE-2023-4966)

Sensitive information disclosure in NetScaler ADC and NetScaler Gateway when configured as a Gateway (VPN virtual server, ICA Proxy, CVPN, RDP Proxy) or AAA  virtual server.

[![CVE-2023-4966](https://secdb.nttzen.cloud/cve/card/CVE-2023-4966)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-4966)


---

## Looney Tunables

**Disclosure date:** 2023-10-03

### [CVE-2023-4911](https://secdb.nttzen.cloud/cve/detail/CVE-2023-4911)

A buffer overflow was discovered in the GNU C Library's dynamic loader ld.so while processing the GLIBC_TUNABLES environment variable. This issue could allow a local attacker to use maliciously crafted GLIBC_TUNABLES environment variables when launching binaries with SUID permission to execute code with elevated privileges.

[![CVE-2023-4911](https://secdb.nttzen.cloud/cve/card/CVE-2023-4911)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-4911)


---

## ShellTorch

**Disclosure date:** 2023-10-02

### [CVE-2023-43654](https://secdb.nttzen.cloud/cve/detail/CVE-2023-43654)

TorchServe is a tool for serving and scaling PyTorch models in production. TorchServe default configuration lacks proper input validation, enabling third parties to invoke remote HTTP download requests and write files to the disk. This issue could be taken advantage of to compromise the integrity of the system and sensitive data. This issue is present in versions 0.1.0 to 0.8.1. A user is able to load the model of their choice from any URL that they would like to use. The user of TorchServe is responsible for configuring both the allowed_urls and specifying the model URL to be used. A pull request to warn the user when the default value for allowed_urls is used has been merged in PR #2534. TorchServe release 0.8.2 includes this change. Users are advised to upgrade. There are no known workarounds for this issue.

[![CVE-2023-43654](https://secdb.nttzen.cloud/cve/card/CVE-2023-43654)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-43654)


---

## Downfall

**Disclosure date:** 2023-08-08

### [CVE-2022-40982](https://secdb.nttzen.cloud/cve/detail/CVE-2022-40982)

Information exposure through microarchitectural state after transient execution in certain vector execution units for some Intel(R) Processors may allow an authenticated user to potentially enable information disclosure via local access.

[![CVE-2022-40982](https://secdb.nttzen.cloud/cve/card/CVE-2022-40982)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-40982)


---

## GameOver(lay)

**Disclosure date:** 2023-07-26

### [CVE-2023-2640](https://secdb.nttzen.cloud/cve/detail/CVE-2023-2640)

On Ubuntu kernels carrying both c914c0e27eb0 and "UBUNTU: SAUCE: overlayfs: Skip permission checking for trusted.overlayfs.* xattrs", an unprivileged user may set privileged extended attributes on the mounted files, leading them to be set on the upper files without the appropriate security checks.

[![CVE-2023-2640](https://secdb.nttzen.cloud/cve/card/CVE-2023-2640)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-2640)

### [CVE-2023-32629](https://secdb.nttzen.cloud/cve/detail/CVE-2023-32629)

Local privilege escalation vulnerability in Ubuntu Kernels overlayfs ovl_copy_up_meta_inode_data skip permission checks when calling ovl_do_setxattr on Ubuntu kernels

[![CVE-2023-32629](https://secdb.nttzen.cloud/cve/card/CVE-2023-32629)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-32629)


---

## Zenbleed

**Disclosure date:** 2023-07-24

### [CVE-2023-20593](https://secdb.nttzen.cloud/cve/detail/CVE-2023-20593)

An issue in “Zen 2” CPUs, under specific microarchitectural circumstances, may allow an attacker to potentially access sensitive information.

[![CVE-2023-20593](https://secdb.nttzen.cloud/cve/card/CVE-2023-20593)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-20593)


---

## StackRot

**Disclosure date:** 2023-07-05

### [CVE-2023-3269](https://secdb.nttzen.cloud/cve/detail/CVE-2023-3269)

A vulnerability exists in the memory management subsystem of the Linux kernel. The lock handling for accessing and updating virtual memory areas (VMAs) is incorrect, leading to use-after-free problems. This issue can be successfully exploited to execute arbitrary kernel code, escalate containers, and gain root privileges.

[![CVE-2023-3269](https://secdb.nttzen.cloud/cve/card/CVE-2023-3269)](https://secdb.nttzen.cloud/cve/detail/CVE-2023-3269)


---

## SpookySSL

**Disclosure date:** 2022-11-01

### [CVE-2022-3602](https://secdb.nttzen.cloud/cve/detail/CVE-2022-3602)

A buffer overrun can be triggered in X.509 certificate verification, specifically in name constraint checking. Note that this occurs after certificate chain signature verification and requires either a CA to have signed the malicious certificate or for the application to continue certificate verification despite failure to construct a path to a trusted issuer. An attacker can craft a malicious email address to overflow four attacker-controlled bytes on the stack. This buffer overflow could result in a crash (causing a denial of service) or potentially remote code execution. Many platforms implement stack overflow protections which would mitigate against the risk of remote code execution. The risk may be further mitigated based on stack layout for any given platform/compiler. Pre-announcements of CVE-2022-3602 described this issue as CRITICAL. Further analysis based on some of the mitigating factors described above have led this to be downgraded to HIGH. Users are still encouraged to upgrade to a new version as soon as possible. In a TLS client, this can be triggered by connecting to a malicious server. In a TLS server, this can be triggered if the server requests client authentication and a malicious client connects. Fixed in OpenSSL 3.0.7 (Affected 3.0.0,3.0.1,3.0.2,3.0.3,3.0.4,3.0.5,3.0.6).

[![CVE-2022-3602](https://secdb.nttzen.cloud/cve/card/CVE-2022-3602)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-3602)

### [CVE-2022-3786](https://secdb.nttzen.cloud/cve/detail/CVE-2022-3786)

A buffer overrun can be triggered in X.509 certificate verification, specifically in name constraint checking. Note that this occurs after certificate chain signature verification and requires either a CA to have signed a malicious certificate or for an application to continue certificate verification despite failure to construct a path to a trusted issuer. An attacker can craft a malicious email address in a certificate to overflow an arbitrary number of bytes containing the `.' character (decimal 46) on the stack. This buffer overflow could result in a crash (causing a denial of service). In a TLS client, this can be triggered by connecting to a malicious server. In a TLS server, this can be triggered if the server requests client authentication and a malicious client connects.

[![CVE-2022-3786](https://secdb.nttzen.cloud/cve/card/CVE-2022-3786)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-3786)


---

## Text4Shell

**Disclosure date:** 2022-10-17

### [CVE-2022-42889](https://secdb.nttzen.cloud/cve/detail/CVE-2022-42889)

Apache Commons Text performs variable interpolation, allowing properties to be dynamically evaluated and expanded. The standard format for interpolation is "${prefix:name}", where "prefix" is used to locate an instance of org.apache.commons.text.lookup.StringLookup that performs the interpolation. Starting with version 1.5 and continuing through 1.9, the set of default Lookup instances included interpolators that could result in arbitrary code execution or contact with remote servers. These lookups are: - "script" - execute expressions using the JVM script execution engine (javax.script) - "dns" - resolve dns records - "url" - load values from urls, including from remote servers Applications using the interpolation defaults in the affected versions may be vulnerable to remote code execution or unintentional contact with remote servers if untrusted configuration values are used. Users are recommended to upgrade to Apache Commons Text 1.10.0, which disables the problematic interpolators by default.

[![CVE-2022-42889](https://secdb.nttzen.cloud/cve/card/CVE-2022-42889)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-42889)


---

## ProxyNotShell

**Disclosure date:** 2022-09-29

### [CVE-2022-41040](https://secdb.nttzen.cloud/cve/detail/CVE-2022-41040)

Microsoft Exchange Server Elevation of Privilege Vulnerability

[![CVE-2022-41040](https://secdb.nttzen.cloud/cve/card/CVE-2022-41040)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-41040)

### [CVE-2022-41082](https://secdb.nttzen.cloud/cve/detail/CVE-2022-41082)

Microsoft Exchange Server Remote Code Execution Vulnerability

[![CVE-2022-41082](https://secdb.nttzen.cloud/cve/card/CVE-2022-41082)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-41082)


---

## Retbleed

**Disclosure date:** 2022-07-12

### [CVE-2022-29900](https://secdb.nttzen.cloud/cve/detail/CVE-2022-29900)

Mis-trained branch predictions for return instructions may allow arbitrary speculative code execution under certain microarchitecture-dependent conditions.

[![CVE-2022-29900](https://secdb.nttzen.cloud/cve/card/CVE-2022-29900)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-29900)

### [CVE-2022-29901](https://secdb.nttzen.cloud/cve/detail/CVE-2022-29901)

Intel microprocessor generations 6 to 8 are affected by a new Spectre variant that is able to bypass their retpoline mitigation in the kernel to leak arbitrary data. An attacker with unprivileged user access can hijack return instructions to achieve arbitrary speculative code execution under certain microarchitecture-dependent conditions.

[![CVE-2022-29901](https://secdb.nttzen.cloud/cve/card/CVE-2022-29901)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-29901)


---

## Follina

**Disclosure date:** 2022-05-27

### [CVE-2022-30190](https://secdb.nttzen.cloud/cve/detail/CVE-2022-30190)

A remote code execution vulnerability exists when MSDT is called using the URL protocol from a calling application such as Word. An attacker who successfully exploits this vulnerability can run arbitrary code with the privileges of the calling application. The attacker can then install programs, view, change, or delete data, or create new accounts in the context allowed by the user’s rights.
Please see the MSRC Blog Entry for important information about steps you can take to protect your system from this vulnerability.

[![CVE-2022-30190](https://secdb.nttzen.cloud/cve/card/CVE-2022-30190)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-30190)


---

## Spring4Shell

**Disclosure date:** 2022-03-31

### [CVE-2022-22965](https://secdb.nttzen.cloud/cve/detail/CVE-2022-22965)

A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding. The specific exploit requires the application to run on Tomcat as a WAR deployment. If the application is deployed as a Spring Boot executable jar, i.e. the default, it is not vulnerable to the exploit. However, the nature of the vulnerability is more general, and there may be other ways to exploit it.

[![CVE-2022-22965](https://secdb.nttzen.cloud/cve/card/CVE-2022-22965)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-22965)


---

## Dirty Pipe

**Disclosure date:** 2022-03-07

### References
- https://dirtypipe.cm4all.com (The Dirty Pipe Vulnerability, Official Website)


### [CVE-2022-0847](https://secdb.nttzen.cloud/cve/detail/CVE-2022-0847)

A flaw was found in the way the "flags" member of the new pipe buffer structure was lacking proper initialization in copy_page_to_iter_pipe and push_pipe functions in the Linux kernel and could thus contain stale values. An unprivileged local user could use this flaw to write to pages in the page cache backed by read only files and as such escalate their privileges on the system.

[![CVE-2022-0847](https://secdb.nttzen.cloud/cve/card/CVE-2022-0847)](https://secdb.nttzen.cloud/cve/detail/CVE-2022-0847)


---

## PwnKit

**Disclosure date:** 2022-01-25

### [CVE-2021-4034](https://secdb.nttzen.cloud/cve/detail/CVE-2021-4034)

A local privilege escalation vulnerability was found on polkit's pkexec utility. The pkexec application is a setuid tool designed to allow unprivileged users to run commands as privileged users according predefined policies. The current version of pkexec doesn't handle the calling parameters count correctly and ends trying to execute environment variables as commands. An attacker can leverage this by crafting environment variables in such a way it'll induce pkexec to execute arbitrary code. When successfully executed the attack can cause a local privilege escalation given unprivileged users administrative rights on the target machine.

[![CVE-2021-4034](https://secdb.nttzen.cloud/cve/card/CVE-2021-4034)](https://secdb.nttzen.cloud/cve/detail/CVE-2021-4034)


---

## Log4Shell

**Disclosure date:** 2021-12-09

### References
- https://en.wikipedia.org/wiki/Log4Shell (Log4Shell, Wikipedia)
- https://log4shell.com (Log4Shell, Official Website)


### [CVE-2021-44228](https://secdb.nttzen.cloud/cve/detail/CVE-2021-44228)

Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled. From log4j 2.15.0, this behavior has been disabled by default. From version 2.16.0 (along with 2.12.2, 2.12.3, and 2.3.1), this functionality has been completely removed. Note that this vulnerability is specific to log4j-core and does not affect log4net, log4cxx, or other Apache Logging Services projects.

[![CVE-2021-44228](https://secdb.nttzen.cloud/cve/card/CVE-2021-44228)](https://secdb.nttzen.cloud/cve/detail/CVE-2021-44228)


---

## PrintNightmare

**Disclosure date:** 2021-06-29

### [CVE-2021-1675](https://secdb.nttzen.cloud/cve/detail/CVE-2021-1675)

Windows Print Spooler Remote Code Execution Vulnerability

[![CVE-2021-1675](https://secdb.nttzen.cloud/cve/card/CVE-2021-1675)](https://secdb.nttzen.cloud/cve/detail/CVE-2021-1675)

### [CVE-2021-34527](https://secdb.nttzen.cloud/cve/detail/CVE-2021-34527)

A remote code execution vulnerability exists when the Windows Print Spooler service improperly performs privileged file operations. An attacker who successfully exploited this vulnerability could run arbitrary code with SYSTEM privileges. An attacker could then install programs; view, change, or delete data; or create new accounts with full user rights.
UPDATE July 7, 2021: The security update for Windows Server 2012, Windows Server 2016 and Windows 10, Version 1607 have been released. Please see the Security Updates table for the applicable update for your system. We recommend that you install these updates immediately. If you are unable to install these updates, see the FAQ and Workaround sections in this CVE for information on how to help protect your system from this vulnerability.
In addition to installing the updates, in order to secure your system, you must confirm that the following registry settings are set to 0 (zero) or are not defined (Note: These registry keys do not exist by default, and therefore are already at the secure setting.), also that your Group Policy setting are correct (see FAQ):

HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint
NoWarningNoElevationOnInstall = 0 (DWORD) or not defined (default setting)
UpdatePromptSettings = 0 (DWORD) or not defined (default setting)

Having NoWarningNoElevationOnInstall set to 1 makes your system vulnerable by design.
UPDATE July 6, 2021: Microsoft has completed the investigation and has released security updates to address this vulnerability. Please see the Security Updates table for the applicable update for your system. We recommend that you install these updates immediately. If you are unable to install these updates, see the FAQ and Workaround sections in this CVE for information on how to help protect your system from this vulnerability. See also KB5005010: Restricting installation of new printer drivers after applying the July 6, 2021 updates.
Note that the security updates released on and after July 6, 2021 contain protections for CVE-2021-1675 and the additional remote code execution exploit in the Windows Print Spooler service known as “PrintNightmare”, documented in CVE-2021-34527.

[![CVE-2021-34527](https://secdb.nttzen.cloud/cve/card/CVE-2021-34527)](https://secdb.nttzen.cloud/cve/detail/CVE-2021-34527)


---

## SMBGhost

**Disclosure date:** 2020-03-10

### [CVE-2020-0796](https://secdb.nttzen.cloud/cve/detail/CVE-2020-0796)

A remote code execution vulnerability exists in the way that the Microsoft Server Message Block 3.1.1 (SMBv3) protocol handles certain requests, aka 'Windows SMBv3 Client/Server Remote Code Execution Vulnerability'.

[![CVE-2020-0796](https://secdb.nttzen.cloud/cve/card/CVE-2020-0796)](https://secdb.nttzen.cloud/cve/detail/CVE-2020-0796)


---

## BlueKeep

**Disclosure date:** 2019-05-14

### [CVE-2019-0708](https://secdb.nttzen.cloud/cve/detail/CVE-2019-0708)

A remote code execution vulnerability exists in Remote Desktop Services formerly known as Terminal Services when an unauthenticated attacker connects to the target system using RDP and sends specially crafted requests, aka 'Remote Desktop Services Remote Code Execution Vulnerability'.

[![CVE-2019-0708](https://secdb.nttzen.cloud/cve/card/CVE-2019-0708)](https://secdb.nttzen.cloud/cve/detail/CVE-2019-0708)


---

## Microarchitectural Data Sampling (MDS)

**Disclosure date:** 2019-05-14

### [CVE-2018-12126](https://secdb.nttzen.cloud/cve/detail/CVE-2018-12126)

Microarchitectural Store Buffer Data Sampling (MSBDS): Store buffers on some microprocessors utilizing speculative execution may allow an authenticated user to potentially enable information disclosure via a side channel with local access. A list of impacted products can be found here: https://www.intel.com/content/dam/www/public/us/en/documents/corporate-information/SA00233-microcode-update-guidance_05132019.pdf

[![CVE-2018-12126](https://secdb.nttzen.cloud/cve/card/CVE-2018-12126)](https://secdb.nttzen.cloud/cve/detail/CVE-2018-12126)

### [CVE-2018-12127](https://secdb.nttzen.cloud/cve/detail/CVE-2018-12127)

Microarchitectural Load Port Data Sampling (MLPDS): Load ports on some microprocessors utilizing speculative execution may allow an authenticated user to potentially enable information disclosure via a side channel with local access. A list of impacted products can be found here: https://www.intel.com/content/dam/www/public/us/en/documents/corporate-information/SA00233-microcode-update-guidance_05132019.pdf

[![CVE-2018-12127](https://secdb.nttzen.cloud/cve/card/CVE-2018-12127)](https://secdb.nttzen.cloud/cve/detail/CVE-2018-12127)

### [CVE-2018-12130](https://secdb.nttzen.cloud/cve/detail/CVE-2018-12130)

Microarchitectural Fill Buffer Data Sampling (MFBDS): Fill buffers on some microprocessors utilizing speculative execution may allow an authenticated user to potentially enable information disclosure via a side channel with local access. A list of impacted products can be found here: https://www.intel.com/content/dam/www/public/us/en/documents/corporate-information/SA00233-microcode-update-guidance_05132019.pdf

[![CVE-2018-12130](https://secdb.nttzen.cloud/cve/card/CVE-2018-12130)](https://secdb.nttzen.cloud/cve/detail/CVE-2018-12130)

### [CVE-2019-11091](https://secdb.nttzen.cloud/cve/detail/CVE-2019-11091)

Microarchitectural Data Sampling Uncacheable Memory (MDSUM): Uncacheable memory on some microprocessors utilizing speculative execution may allow an authenticated user to potentially enable information disclosure via a side channel with local access. A list of impacted products can be found here: https://www.intel.com/content/dam/www/public/us/en/documents/corporate-information/SA00233-microcode-update-guidance_05132019.pdf

[![CVE-2019-11091](https://secdb.nttzen.cloud/cve/card/CVE-2019-11091)](https://secdb.nttzen.cloud/cve/detail/CVE-2019-11091)


---

## Foreshadow

**Disclosure date:** 2018-08-14

### [CVE-2018-3615](https://secdb.nttzen.cloud/cve/detail/CVE-2018-3615)

Systems with microprocessors utilizing speculative execution and Intel software guard extensions (Intel SGX) may allow unauthorized disclosure of information residing in the L1 data cache from an enclave to an attacker with local user access via a side-channel analysis.

[![CVE-2018-3615](https://secdb.nttzen.cloud/cve/card/CVE-2018-3615)](https://secdb.nttzen.cloud/cve/detail/CVE-2018-3615)

### [CVE-2018-3620](https://secdb.nttzen.cloud/cve/detail/CVE-2018-3620)

Systems with microprocessors utilizing speculative execution and address translations may allow unauthorized disclosure of information residing in the L1 data cache to an attacker with local user access via a terminal page fault and a side-channel analysis.

[![CVE-2018-3620](https://secdb.nttzen.cloud/cve/card/CVE-2018-3620)](https://secdb.nttzen.cloud/cve/detail/CVE-2018-3620)

### [CVE-2018-3646](https://secdb.nttzen.cloud/cve/detail/CVE-2018-3646)

Systems with microprocessors utilizing speculative execution and address translations may allow unauthorized disclosure of information residing in the L1 data cache to an attacker with local user access with guest OS privilege via a terminal page fault and a side-channel analysis.

[![CVE-2018-3646](https://secdb.nttzen.cloud/cve/card/CVE-2018-3646)](https://secdb.nttzen.cloud/cve/detail/CVE-2018-3646)


---

## SigSpoof

**Disclosure date:** 2018-06-13

### [CVE-2018-12020](https://secdb.nttzen.cloud/cve/detail/CVE-2018-12020)

mainproc.c in GnuPG before 2.2.8 mishandles the original filename during decryption and verification actions, which allows remote attackers to spoof the output that GnuPG sends on file descriptor 2 to other programs that use the "--status-fd 2" option. For example, the OpenPGP data might represent an original filename that contains line feed characters in conjunction with GOODSIG or VALIDSIG status codes.

[![CVE-2018-12020](https://secdb.nttzen.cloud/cve/card/CVE-2018-12020)](https://secdb.nttzen.cloud/cve/detail/CVE-2018-12020)


---

## EFAIL

**Disclosure date:** 2018-05-14

### References
- https://efail.de (EFAIL, Official Website)


### [CVE-2017-17688](https://secdb.nttzen.cloud/cve/detail/CVE-2017-17688)

The OpenPGP specification allows a Cipher Feedback Mode (CFB) malleability-gadget attack that can indirectly lead to plaintext exfiltration, aka EFAIL. NOTE: third parties report that this is a problem in applications that mishandle the Modification Detection Code (MDC) feature or accept an obsolete packet type, not a problem in the OpenPGP specification

[![CVE-2017-17688](https://secdb.nttzen.cloud/cve/card/CVE-2017-17688)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-17688)

### [CVE-2017-17689](https://secdb.nttzen.cloud/cve/detail/CVE-2017-17689)

The S/MIME specification allows a Cipher Block Chaining (CBC) malleability-gadget attack that can indirectly lead to plaintext exfiltration, aka EFAIL.

[![CVE-2017-17689](https://secdb.nttzen.cloud/cve/card/CVE-2017-17689)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-17689)


---

## Meltdown

**Disclosure date:** 2018-01-03

### [CVE-2017-5754](https://secdb.nttzen.cloud/cve/detail/CVE-2017-5754)

Systems with microprocessors utilizing speculative execution and indirect branch prediction may allow unauthorized disclosure of information to an attacker with local user access via a side-channel analysis of the data cache.

[![CVE-2017-5754](https://secdb.nttzen.cloud/cve/card/CVE-2017-5754)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-5754)


---

## Spectre

**Disclosure date:** 2018-01-03

### [CVE-2017-5715](https://secdb.nttzen.cloud/cve/detail/CVE-2017-5715)

Systems with microprocessors utilizing speculative execution and indirect branch prediction may allow unauthorized disclosure of information to an attacker with local user access via a side-channel analysis.

[![CVE-2017-5715](https://secdb.nttzen.cloud/cve/card/CVE-2017-5715)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-5715)

### [CVE-2017-5753](https://secdb.nttzen.cloud/cve/detail/CVE-2017-5753)

Systems with microprocessors utilizing speculative execution and branch prediction may allow unauthorized disclosure of information to an attacker with local user access via a side-channel analysis.

[![CVE-2017-5753](https://secdb.nttzen.cloud/cve/card/CVE-2017-5753)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-5753)


---

## KRACK

**Disclosure date:** 2017-10-16

### References
- https://en.wikipedia.org/wiki/KRACK (KRACK, Wikipedia)


### [CVE-2017-13077](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13077)

Wi-Fi Protected Access (WPA and WPA2) allows reinstallation of the Pairwise Transient Key (PTK) Temporal Key (TK) during the four-way handshake, allowing an attacker within radio range to replay, decrypt, or spoof frames.

[![CVE-2017-13077](https://secdb.nttzen.cloud/cve/card/CVE-2017-13077)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13077)

### [CVE-2017-13078](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13078)

Wi-Fi Protected Access (WPA and WPA2) allows reinstallation of the Group Temporal Key (GTK) during the four-way handshake, allowing an attacker within radio range to replay frames from access points to clients.

[![CVE-2017-13078](https://secdb.nttzen.cloud/cve/card/CVE-2017-13078)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13078)

### [CVE-2017-13079](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13079)

Wi-Fi Protected Access (WPA and WPA2) that supports IEEE 802.11w allows reinstallation of the Integrity Group Temporal Key (IGTK) during the four-way handshake, allowing an attacker within radio range to spoof frames from access points to clients.

[![CVE-2017-13079](https://secdb.nttzen.cloud/cve/card/CVE-2017-13079)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13079)

### [CVE-2017-13080](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13080)

Wi-Fi Protected Access (WPA and WPA2) allows reinstallation of the Group Temporal Key (GTK) during the group key handshake, allowing an attacker within radio range to replay frames from access points to clients.

[![CVE-2017-13080](https://secdb.nttzen.cloud/cve/card/CVE-2017-13080)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13080)

### [CVE-2017-13081](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13081)

Wi-Fi Protected Access (WPA and WPA2) that supports IEEE 802.11w allows reinstallation of the Integrity Group Temporal Key (IGTK) during the group key handshake, allowing an attacker within radio range to spoof frames from access points to clients.

[![CVE-2017-13081](https://secdb.nttzen.cloud/cve/card/CVE-2017-13081)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13081)

### [CVE-2017-13082](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13082)

Wi-Fi Protected Access (WPA and WPA2) that supports IEEE 802.11r allows reinstallation of the Pairwise Transient Key (PTK) Temporal Key (TK) during the fast BSS transmission (FT) handshake, allowing an attacker within radio range to replay, decrypt, or spoof frames.

[![CVE-2017-13082](https://secdb.nttzen.cloud/cve/card/CVE-2017-13082)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13082)

### [CVE-2017-13084](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13084)

Wi-Fi Protected Access (WPA and WPA2) allows reinstallation of the Station-To-Station-Link (STSL) Transient Key (STK) during the PeerKey handshake, allowing an attacker within radio range to replay, decrypt, or spoof frames.

[![CVE-2017-13084](https://secdb.nttzen.cloud/cve/card/CVE-2017-13084)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13084)

### [CVE-2017-13086](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13086)

Wi-Fi Protected Access (WPA and WPA2) allows reinstallation of the Tunneled Direct-Link Setup (TDLS) Peer Key (TPK) during the TDLS handshake, allowing an attacker within radio range to replay, decrypt, or spoof frames.

[![CVE-2017-13086](https://secdb.nttzen.cloud/cve/card/CVE-2017-13086)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13086)

### [CVE-2017-13087](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13087)

Wi-Fi Protected Access (WPA and WPA2) that support 802.11v allows reinstallation of the Group Temporal Key (GTK) when processing a Wireless Network Management (WNM) Sleep Mode Response frame, allowing an attacker within radio range to replay frames from access points to clients.

[![CVE-2017-13087](https://secdb.nttzen.cloud/cve/card/CVE-2017-13087)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13087)

### [CVE-2017-13088](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13088)

Wi-Fi Protected Access (WPA and WPA2) that support 802.11v allows reinstallation of the Integrity Group Temporal Key (IGTK) when processing a Wireless Network Management (WNM) Sleep Mode Response frame, allowing an attacker within radio range to replay frames from access points to clients.

[![CVE-2017-13088](https://secdb.nttzen.cloud/cve/card/CVE-2017-13088)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-13088)


---

## ROCA

**Disclosure date:** 2017-10-16

### [CVE-2017-15361](https://secdb.nttzen.cloud/cve/detail/CVE-2017-15361)

The Infineon RSA library 1.02.013 in Infineon Trusted Platform Module (TPM) firmware, such as versions before 0000000000000422 - 4.34, before 000000000000062b - 6.43, and before 0000000000008521 - 133.33, mishandles RSA key generation, which makes it easier for attackers to defeat various cryptographic protection mechanisms via targeted attacks, aka ROCA. Examples of affected technologies include BitLocker with TPM 1.2, YubiKey 4 (before 4.3.5) PGP key generation, and the Cached User Data encryption feature in Chrome OS.

[![CVE-2017-15361](https://secdb.nttzen.cloud/cve/card/CVE-2017-15361)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-15361)


---

## BlueBorne

**Disclosure date:** 2017-09-12

### [CVE-2017-0781](https://secdb.nttzen.cloud/cve/detail/CVE-2017-0781)

A remote code execution vulnerability in the Android system (bluetooth). Product: Android. Versions: 4.4.4, 5.0.2, 5.1.1, 6.0, 6.0.1, 7.0, 7.1.1, 7.1.2, 8.0. Android ID: A-63146105.

[![CVE-2017-0781](https://secdb.nttzen.cloud/cve/card/CVE-2017-0781)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-0781)

### [CVE-2017-0782](https://secdb.nttzen.cloud/cve/detail/CVE-2017-0782)

A remote code execution vulnerability in the Android system (bluetooth). Product: Android. Versions: 4.4.4, 5.0.2, 5.1.1, 6.0, 6.0.1, 7.0, 7.1.1, 7.1.2, 8.0. Android ID: A-63146237.

[![CVE-2017-0782](https://secdb.nttzen.cloud/cve/card/CVE-2017-0782)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-0782)

### [CVE-2017-0783](https://secdb.nttzen.cloud/cve/detail/CVE-2017-0783)

A information disclosure vulnerability in the Android system (bluetooth). Product: Android. Versions: 4.4.4, 5.0.2, 5.1.1, 6.0, 6.0.1, 7.0, 7.1.1, 7.1.2, 8.0. Android ID: A-63145701.

[![CVE-2017-0783](https://secdb.nttzen.cloud/cve/card/CVE-2017-0783)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-0783)

### [CVE-2017-0785](https://secdb.nttzen.cloud/cve/detail/CVE-2017-0785)

A information disclosure vulnerability in the Android system (bluetooth). Product: Android. Versions: 4.4.4, 5.0.2, 5.1.1, 6.0, 6.0.1, 7.0, 7.1.1, 7.1.2, 8.0. Android ID: A-63146698.

[![CVE-2017-0785](https://secdb.nttzen.cloud/cve/card/CVE-2017-0785)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-0785)

### [CVE-2017-1000250](https://secdb.nttzen.cloud/cve/detail/CVE-2017-1000250)

All versions of the SDP server in BlueZ 5.46 and earlier are vulnerable to an information disclosure vulnerability which allows remote attackers to obtain sensitive information from the bluetoothd process memory. This vulnerability lies in the processing of SDP search attribute requests.

[![CVE-2017-1000250](https://secdb.nttzen.cloud/cve/card/CVE-2017-1000250)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-1000250)

### [CVE-2017-1000251](https://secdb.nttzen.cloud/cve/detail/CVE-2017-1000251)

The native Bluetooth stack in the Linux Kernel (BlueZ), starting at the Linux kernel version 2.6.32 and up to and including 4.13.1, are vulnerable to a stack overflow vulnerability in the processing of L2CAP configuration responses resulting in Remote code execution in kernel space.

[![CVE-2017-1000251](https://secdb.nttzen.cloud/cve/card/CVE-2017-1000251)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-1000251)

### [CVE-2017-14315](https://secdb.nttzen.cloud/cve/detail/CVE-2017-14315)

In Apple iOS 7 through 9, due to a BlueBorne flaw in the implementation of LEAP (Low Energy Audio Protocol), a large audio command can be sent to a targeted device and lead to a heap overflow with attacker-controlled data. Since the audio commands sent via LEAP are not properly validated, an attacker can use this overflow to gain full control of the device through the relatively high privileges of the Bluetooth stack in iOS. The attack bypasses Bluetooth access control; however, the default "Bluetooth On" value must be present in Settings.

[![CVE-2017-14315](https://secdb.nttzen.cloud/cve/card/CVE-2017-14315)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-14315)

### [CVE-2017-8628](https://secdb.nttzen.cloud/cve/detail/CVE-2017-8628)

Microsoft Bluetooth Driver in Windows Server 2008 SP2, Windows 7 SP1, Windows 8.1, Windows RT 8.1, Windows 10 Gold, 1511, 1607, 1703 allows a spoofing vulnerability due to Microsoft's implementation of the Bluetooth stack, aka "Microsoft Bluetooth Driver Spoofing Vulnerability".

[![CVE-2017-8628](https://secdb.nttzen.cloud/cve/card/CVE-2017-8628)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-8628)


---

## EternalBlue

**Disclosure date:** 2017-04-14

### [CVE-2017-0144](https://secdb.nttzen.cloud/cve/detail/CVE-2017-0144)

The SMBv1 server in Microsoft Windows Vista SP2; Windows Server 2008 SP2 and R2 SP1; Windows 7 SP1; Windows 8.1; Windows Server 2012 Gold and R2; Windows RT 8.1; and Windows 10 Gold, 1511, and 1607; and Windows Server 2016 allows remote attackers to execute arbitrary code via crafted packets, aka "Windows SMB Remote Code Execution Vulnerability." This vulnerability is different from those described in CVE-2017-0143, CVE-2017-0145, CVE-2017-0146, and CVE-2017-0148.

[![CVE-2017-0144](https://secdb.nttzen.cloud/cve/card/CVE-2017-0144)](https://secdb.nttzen.cloud/cve/detail/CVE-2017-0144)


---

## Dirty COW

**Disclosure date:** 2016-10-20

### [CVE-2016-5195](https://secdb.nttzen.cloud/cve/detail/CVE-2016-5195)

Race condition in mm/gup.c in the Linux kernel 2.x through 4.x before 4.8.3 allows local users to gain privileges by leveraging incorrect handling of a copy-on-write (COW) feature to write to a read-only memory mapping, as exploited in the wild in October 2016, aka "Dirty COW."

[![CVE-2016-5195](https://secdb.nttzen.cloud/cve/card/CVE-2016-5195)](https://secdb.nttzen.cloud/cve/detail/CVE-2016-5195)


---

## HPACK Bomb

**Category:** Denial of Service

**Disclosure date:** 2016-08-04

### [CVE-2016-6581](https://secdb.nttzen.cloud/cve/detail/CVE-2016-6581)

A HTTP/2 implementation built using any version of the Python HPACK library between v1.0.0 and v2.2.0 could be targeted for a denial of service attack, specifically a so-called "HPACK Bomb" attack. This attack occurs when an attacker inserts a header field that is exactly the size of the HPACK dynamic header table into the dynamic header table. The attacker can then send a header block that is simply repeated requests to expand that field in the dynamic table. This can lead to a gigantic compression ratio of 4,096 or better, meaning that 16kB of data can decompress to 64MB of data on the target machine.

[![CVE-2016-6581](https://secdb.nttzen.cloud/cve/card/CVE-2016-6581)](https://secdb.nttzen.cloud/cve/detail/CVE-2016-6581)


---

## DROWN

**Disclosure date:** 2016-03-01

### [CVE-2016-0800](https://secdb.nttzen.cloud/cve/detail/CVE-2016-0800)

The SSLv2 protocol, as used in OpenSSL before 1.0.1s and 1.0.2 before 1.0.2g and other products, requires a server to send a ServerVerify message before establishing that a client possesses certain plaintext RSA data, which makes it easier for remote attackers to decrypt TLS ciphertext data by leveraging a Bleichenbacher RSA padding oracle, aka a "DROWN" attack.

[![CVE-2016-0800](https://secdb.nttzen.cloud/cve/card/CVE-2016-0800)](https://secdb.nttzen.cloud/cve/detail/CVE-2016-0800)


---

## POODLE

**Disclosure date:** 2014-10-14

### [CVE-2014-3566](https://secdb.nttzen.cloud/cve/detail/CVE-2014-3566)

The SSL protocol 3.0, as used in OpenSSL through 1.0.1i and other products, uses nondeterministic CBC padding, which makes it easier for man-in-the-middle attackers to obtain cleartext data via a padding-oracle attack, aka the "POODLE" issue.

[![CVE-2014-3566](https://secdb.nttzen.cloud/cve/card/CVE-2014-3566)](https://secdb.nttzen.cloud/cve/detail/CVE-2014-3566)


---

## ShellShock

**Disclosure date:** 2014-09-24

### [CVE-2014-6271](https://secdb.nttzen.cloud/cve/detail/CVE-2014-6271)

GNU Bash through 4.3 processes trailing strings after function definitions in the values of environment variables, which allows remote attackers to execute arbitrary code via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution, aka "ShellShock."  NOTE: the original fix for this issue was incorrect; CVE-2014-7169 has been assigned to cover the vulnerability that is still present after the incorrect fix.

[![CVE-2014-6271](https://secdb.nttzen.cloud/cve/card/CVE-2014-6271)](https://secdb.nttzen.cloud/cve/detail/CVE-2014-6271)

### [CVE-2014-6277](https://secdb.nttzen.cloud/cve/detail/CVE-2014-6277)

GNU Bash through 4.3 bash43-026 does not properly parse function definitions in the values of environment variables, which allows remote attackers to execute arbitrary code or cause a denial of service (uninitialized memory access, and untrusted-pointer read and write operations) via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution.  NOTE: this vulnerability exists because of an incomplete fix for CVE-2014-6271 and CVE-2014-7169.

[![CVE-2014-6277](https://secdb.nttzen.cloud/cve/card/CVE-2014-6277)](https://secdb.nttzen.cloud/cve/detail/CVE-2014-6277)

### [CVE-2014-6278](https://secdb.nttzen.cloud/cve/detail/CVE-2014-6278)

GNU Bash through 4.3 bash43-026 does not properly parse function definitions in the values of environment variables, which allows remote attackers to execute arbitrary commands via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution.  NOTE: this vulnerability exists because of an incomplete fix for CVE-2014-6271, CVE-2014-7169, and CVE-2014-6277.

[![CVE-2014-6278](https://secdb.nttzen.cloud/cve/card/CVE-2014-6278)](https://secdb.nttzen.cloud/cve/detail/CVE-2014-6278)

### [CVE-2014-7169](https://secdb.nttzen.cloud/cve/detail/CVE-2014-7169)

GNU Bash through 4.3 bash43-025 processes trailing strings after certain malformed function definitions in the values of environment variables, which allows remote attackers to write to files or possibly have unknown other impact via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution.  NOTE: this vulnerability exists because of an incomplete fix for CVE-2014-6271.

[![CVE-2014-7169](https://secdb.nttzen.cloud/cve/card/CVE-2014-7169)](https://secdb.nttzen.cloud/cve/detail/CVE-2014-7169)

### [CVE-2014-7186](https://secdb.nttzen.cloud/cve/detail/CVE-2014-7186)

The redirection implementation in parse.y in GNU Bash through 4.3 bash43-026 allows remote attackers to cause a denial of service (out-of-bounds array access and application crash) or possibly have unspecified other impact via crafted use of here documents, aka the "redir_stack" issue.

[![CVE-2014-7186](https://secdb.nttzen.cloud/cve/card/CVE-2014-7186)](https://secdb.nttzen.cloud/cve/detail/CVE-2014-7186)

### [CVE-2014-7187](https://secdb.nttzen.cloud/cve/detail/CVE-2014-7187)

Off-by-one error in the read_token_word function in parse.y in GNU Bash through 4.3 bash43-026 allows remote attackers to cause a denial of service (out-of-bounds array access and application crash) or possibly have unspecified other impact via deeply nested for loops, aka the "word_lineno" issue.

[![CVE-2014-7187](https://secdb.nttzen.cloud/cve/card/CVE-2014-7187)](https://secdb.nttzen.cloud/cve/detail/CVE-2014-7187)


---

## Heartbleed

**Disclosure date:** 2014-04-07

### [CVE-2014-0160](https://secdb.nttzen.cloud/cve/detail/CVE-2014-0160)

The (1) TLS and (2) DTLS implementations in OpenSSL 1.0.1 before 1.0.1g do not properly handle Heartbeat Extension packets, which allows remote attackers to obtain sensitive information from process memory via crafted packets that trigger a buffer over-read, as demonstrated by reading private keys, related to d1_both.c and t1_lib.c, aka the Heartbleed bug.

[![CVE-2014-0160](https://secdb.nttzen.cloud/cve/card/CVE-2014-0160)](https://secdb.nttzen.cloud/cve/detail/CVE-2014-0160)


---

Visit [SecDB](https://secdb.nttzen.cloud).
