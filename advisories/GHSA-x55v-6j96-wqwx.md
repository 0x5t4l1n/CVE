![GHSA](https://img.shields.io/badge/GHSA-x55v--6j96--wqwx-yellow)

# GHSA-x55v-6j96-wqwx — SumatraPDF Heap Out-of-Bounds Read in the Bundled HEIC/AVIF Decoder (`box_iter_next`)

> Published GitHub repository security advisory for SumatraPDF. **No CVE ID has been assigned.**

## Overview

The HEIC/AVIF decoder bundled with SumatraPDF checks ISOBMFF box sizes with an addition that can wrap around. A box that declares a 64-bit size of `0xFFFFFFFFFFFFFFFF` passes the bounds check, and the parsers for its child boxes then read past the end of the file buffer.

**Advisory ID:** GHSA-x55v-6j96-wqwx
**CVE ID:** None assigned
**Product:** SumatraPDF (`sumatrapdfreader/sumatrapdf`), vendored decoder `ext/heicdec`
**Affected Versions:** `master` (the advisory lists no release numbers)
**Patched Versions:** None listed in the advisory
**Severity:** Low
**CVSS:** Not provided in the advisory (GitHub lists severity only)
**CWE:** CWE-190 (Integer Overflow or Wraparound), CWE-125 (Out-of-bounds Read)
**Published:** 2026-12-20
**Reporter:** [0x5t4l1n](https://github.com/0x5t4l1n)

---

## Affected Code

- `box_iter_next()` in `ext/heicdec/heic.c`, the same code as upstream `kjk/heicdec` `dist/heic.c`
- Reached from `src/shared/AvifReader.cpp` (`PixmapFromAvifData` calls `heic_doc_open`) for any opened `.heic`, `.heif` or `.avif` file
- Child-box parsers that read from the oversized box include `parse_meta` and `parse_iref`

## Description

`box_iter_next()` validates a box with:

```c
box_end = off + size_usize;
if (box_end > it->len) return 0;
```

A box whose 64-bit `largesize` is `0xFFFFFFFFFFFFFFFF` makes `off + size_usize` wrap to `off - 1`. The check passes, and the box is accepted with a `content_len` of about 2^64. The parsers for child boxes then read beyond the end of the file buffer.

## Reproduction (from the advisory)

The decoder was built from current master with `clang -fsanitize=address,undefined -msse4.1`, and a small harness called `heic_ctx_new` and `heic_doc_open(data, len)` on the file bytes.

The 76-byte input is an `ftyp` box followed by a `meta` box with `size32 = 1` and `largesize = 0xFFFFFFFFFFFFFFFF`, a full-box header, and four 8-byte `free` boxes. In base64:

```
AAAAGGZ0eXBoZWljAAAAAG1pZjFoZWljAAAAAW1ldGH//////////wAAAAAAAAAIZnJlZQAAAAhmcmVlAAAACGZyZWUAAAAIZnJlZQ==
```

AddressSanitizer reports a `heap-buffer-overflow` (READ of size 1) at `heic_rb32` (`heic.c:281`), called from `box_iter_next` (`heic.c:1828`), `parse_meta` (`heic.c:4454`), `heic_container_parse` (`heic.c:4503`) and `heic_doc_open` (`heic.c:4811`). A 64-byte input found by a fuzzer, with an `iref` box of the same size, hits the same bug at `parse_iref` (`heic.c:3207`).

## Verification

| Item | Result |
|------|--------|
| ASAN build, both inputs | heap-buffer-overflow in the unmodified code |
| ASAN build, with the fix below | both inputs run clean |
| Uninstrumented build | no crash on these two files (the read lands in adjacent heap memory) |

**Not verified:** reproduction was done in a Linux harness built from the vendored source, not by opening a crafted file in a SumatraPDF release build. No way to leak data or to write was found.

## Impact

Reading a file that is shorter than the declared box size makes the decoder read out-of-bounds heap memory while a crafted `.heic` or `.avif` file is opened. The realistic effect is a possible crash (denial of service). The advisory rates it Low.

## Suggested Fix

Replace the wrapping addition with a comparison that cannot overflow (`off <= len - 8` is already guaranteed at that point):

```c
if (size_usize > it->len - off) return 0;
box_end = off + size_usize;
```

The same line is in upstream `kjk/heicdec` `dist/heic.c`, so it needs fixing there as well. The advisory notes that the JXL decoder's box parsing (`ext/jxldec`) already uses the safe form `box_size > len - pos`.

## Disclosure Note

The advisory states that the fuzz harness and analysis were produced with AI assistance, and that the proof of concept and fix were verified by running them.

## References

- [GitHub repository advisory GHSA-x55v-6j96-wqwx](https://github.com/sumatrapdfreader/sumatrapdf/security/advisories/GHSA-x55v-6j96-wqwx)
- [SumatraPDF](https://github.com/sumatrapdfreader/sumatrapdf)
- [kjk/heicdec](https://github.com/kjk/heicdec)
