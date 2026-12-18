![GHSA](https://img.shields.io/badge/GHSA-p5g3--j7jh--pm7r-yellow)

# GHSA-p5g3-j7jh-pm7r — Rufus Denial of Service via Unbounded PE Offsets in `efi_image_parse()` and `FindResourceRva()`

> Published GitHub repository security advisory for Rufus. **No CVE ID has been assigned.**

## Overview

Two functions in Rufus' UEFI-bootloader scan trust offsets read from a PE file without checking them against the buffer length. A crafted `/efi/boot/bootx64.efi` inside an ISO makes Rufus read far outside the buffer, or recurse until the stack overflows. This is a sibling of GHSA-6xgr-6q48-jwxr, whose fix (`5d75854`) bounded `GetPeSignatureData`, `GetPeArch`, `GetPeSection` and `RvaToPhysical` but did not change the two functions below.

**Advisory ID:** GHSA-p5g3-j7jh-pm7r
**CVE ID:** None assigned
**Product:** Rufus (`pbatard/rufus`)
**Affected Versions:** <= 4.16 (master `639936e`)
**Patched Versions:** 4.17
**Severity:** Low (CVSS 3.3)
**CVSS v3.1 Vector:** `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L`
**CWE:** CWE-125 (Out-of-bounds Read), CWE-674 (Uncontrolled Recursion)
**Published:** 2026-12-17
**Reporter:** [0x5t4l1n](https://github.com/0x5t4l1n)

---

## Affected Code

- `efi_image_parse()` / `PE256Buffer()` in `src/hash.c`
- `FindResourceRva()` in `src/parser.c`

## Description

**`efi_image_parse()`** is called from `PE256Buffer()` inside `IsBootloaderRevoked()`, after `GetIssuerCertificateInfo()` returns a value greater than 0 for the bootloader's signature. It uses the following values with no check against `len`:

- `nt->FileHeader.NumberOfSections` and `SizeOfOptionalHeader` to locate and index the section table;
- `opt->SizeOfHeaders` as a region end;
- each section's `PointerToRawData` and `SizeOfRawData` as a memory range.

`efi_image_region_add()` stores the pointers without comparing them to the buffer, and `PE256Buffer()` then passes them to `sha256_write()`. A `PointerToRawData` of `0x7FFFF000` makes Rufus hash memory about 2 GB past the buffer.

**`FindResourceRva()`** is called from `IsRevokedBySvn()`. It takes no buffer length. It reads `root + NameOffset` and `root + OffsetToData`, and recurses into `&root[OffsetToDirectory]` for any directory entry, with no depth limit. A directory entry whose `OffsetToData` is `0x80000000` points back at its own directory, so the recursion never ends (stack overflow). An `OffsetToDirectory` of `0x7FFFF000` gives an out-of-bounds read instead.

## Verification Performed

Both functions were compiled verbatim from the source at `639936e` into a test program (MinGW gcc, Windows 11), with the buffer placed at the end of a committed region followed by a no-access page:

| Case | Input | Result |
|------|-------|--------|
| Control | one section, `PointerToRawData=0x200`, `SizeOfRawData=0x200` | returns TRUE, 5 regions, all hash without a fault |
| 1 | `PointerToRawData=0x7FFFF000`, `SizeOfRawData=0x1000` | `EXCEPTION_ACCESS_VIOLATION` when reading the first region |
| 2 | `FindResourceRva`, `OffsetToData=0x80000000` | exit `0xC00000FD` (`STATUS_STACK_OVERFLOW`) |
| 3 | `FindResourceRva`, `OffsetToData=0xFFFFF000` (`0x80000000` combined with `0x7FFFF000`) | `EXCEPTION_ACCESS_VIOLATION` |

**Not verified:** the tampered ISO was not run end to end through a full elevated Rufus 4.16. The chain from ISO scan to these functions (`ImageScanThread` → `GetBootladerInfo` → `IsBootloaderRevoked` → `PE256Buffer` / `IsRevokedBySvn`) comes from reading the source, plus the tests on the functions themselves.

## Impact

A crafted ISO makes Rufus crash while the image is scanned, before the user starts any write. The out-of-bounds reads only feed a SHA-256 value, and no information disclosure or code execution path was found. The impact is a denial of service of the local application, which runs elevated.

## Suggested Fix

Pass `len` to `efi_image_parse()` and reject the file unless the NT headers, the whole section table, `SizeOfHeaders` and every `PointerToRawData + aligned SizeOfRawData` fit inside `len`. Give `FindResourceRva()` the buffer end and a depth limit, and check each `NameOffset`, `OffsetToData` and `OffsetToDirectory` against it.

## References

- [GitHub repository advisory GHSA-p5g3-j7jh-pm7r](https://github.com/pbatard/rufus/security/advisories/GHSA-p5g3-j7jh-pm7r)
- [Rufus](https://github.com/pbatard/rufus)
