# Upstream fix verification report

Review date: 25 Dec 2026. Source: [Project manifest (17 cases)](https://github.com/sumit-aryaa/llm-vul4c-research/blob/main/data/reference_fixes/manifest.json).

Markdown copy of `data/reference_fixes/Upstream Fix Verification Report.xlsx` (PR #12), with the same content, so it can be read and compared on GitHub.

## Reference review results

| Evidence classification | Cases | Interpretation | Verification rule |
|---|---|---|---|
| Direct NVD match | 7 | Exact SHA | NVD reference lists the same full commit hash. |
| NVD-linked match | 6 | Exact SHA via advisory | An advisory linked by NVD lists the same full commit hash. |
| Independent match | 3 | Corroborated | A separate authoritative security record or upstream issue identifies the same commit. |
| Inconclusive | 1 | Unresolved | Available references do not establish the selected commit as the fix. |
| Total cases reviewed | 17 | Manifest total | 17 |

## Findings requiring follow-up

| CVE | Status | Evidence | Recommended action |
|---|---|---|---|
| CVE-2016-9398 | Unresolved | [Gentoo report](https://blogs.gentoo.org/ago/2016/11/16/jasper-multiple-assertion-failure/) | The NVD-linked report does not identify a fix commit for this CVE. Confirm c6f9fb6 in the benchmark sandbox before accepting it. |
| CVE-2017-8363 | Check extra patch | [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2017-8363) | The NVD-linked advisory matches fd0484a. Debian also lists cd7da8dbf6ee4310d21d9e44b385d6797160d9e8. Assess whether that second patch is needed. |
| Additional patch |  | [Upstream commit](https://github.com/erikd/libsndfile/commit/cd7da8dbf6ee4310d21d9e44b385d6797160d9e8) | Additional reference only. Do not change the manifest without team review. |

## Scope and handoff

- **Review scope:** AI-assisted comparison of all 17 manifest entries against official NVD reference lists and corroborating security sources. No source-code or runtime validation performed.
- **Human sign-off:** Pending. A human reviewer should confirm the evidence and resolve the flagged cases before accepting the reference fixes for the research benchmark.
- **Repository changes:** None. manifest.json was not modified.
- **Next action:** Review findings with Sumit, determine required follow-up, and record any agreed changes separately.

## Upstream fix verification (17 cases)

| CVE | Project | Method | Priority | Manifest commit (full SHA) | NVD record | Reference evidence | Result | Verification note |
|---|---|---|---|---|---|---|---|---|
| CVE-2016-10248 | JasPer | file-match | Standard | 2e82fa00466ae525339754bb3ab0a0474a31d4bd | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2016-10248) | [NVD commit](https://github.com/mdadams/jasper/commit/2e82fa00466ae525339754bb3ab0a0474a31d4bd) | Direct NVD match | Full SHA identical. |
| CVE-2016-10251 | JasPer | file-match | Standard | 1f0dfe5a42911b6880a1445f13f6d615ddb55387 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2016-10251) | [NVD commit](https://github.com/mdadams/jasper/commit/1f0dfe5a42911b6880a1445f13f6d615ddb55387) | Direct NVD match | Full SHA identical. |
| CVE-2016-8884 | JasPer | file-match | Standard | 5d66894d2313e3f3469f19066e149e08ff076698 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2016-8884) | [NVD commit](https://github.com/mdadams/jasper/commit/5d66894d2313e3f3469f19066e149e08ff076698) | Direct NVD match | Full SHA identical. |
| CVE-2016-8887 | JasPer | file-match | Standard | e24bdc716c3327b067c551bc6cfb97fd2370358d | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2016-8887) | [NVD commit](https://github.com/mdadams/jasper/commit/e24bdc716c3327b067c551bc6cfb97fd2370358d) | Direct NVD match | Full SHA identical. |
| CVE-2016-9398 | JasPer | pickaxe | Priority | c6f9fb6ec7fc97a5c4213f9077faf8622685d160 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2016-9398) | [NVD-linked report](https://blogs.gentoo.org/ago/2016/11/16/jasper-multiple-assertion-failure/) | Inconclusive | Report lists no fix commit for this CVE. Validate selected workaround separately. |
| CVE-2016-9560 | JasPer | pickaxe | Priority | 1abc2e5a401a4bf1d5ca4df91358ce5df111f495 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2016-9560) | [NVD commit](https://github.com/mdadams/jasper/commit/1abc2e5a401a4bf1d5ca4df91358ce5df111f495) | Direct NVD match | Full SHA identical. |
| CVE-2016-9827 | libming | pickaxe | Priority | 459fa79d04dcd240996765727a726e5dc5c38f34 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2016-9827) | [Gentoo report](https://blogs.gentoo.org/ago/2016/12/01/libming-listswf-heap-based-buffer-overflow-in-_iprintf-outputtxt-c/) | NVD-linked match | NVD links to report; report lists identical SHA. |
| CVE-2016-9831 | libming | pickaxe | Priority | 94b25ed1b038b5392fdaa6b845f6f501aba54130 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2016-9831) | [Gentoo report](https://blogs.gentoo.org/ago/2016/12/01/libming-listswf-heap-based-buffer-overflow-in-parseswf_rgba-parser-c/) | NVD-linked match | NVD links to report; report lists identical SHA. |
| CVE-2017-8361 | libsndfile | sibling | Standard | fd0484aba8e51d16af1e3a880f9b8b857b385eb3 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2017-8361) | [Gentoo report](https://blogs.gentoo.org/ago/2017/04/29/libsndfile-global-buffer-overflow-in-flac_buffer_copy-flac-c/) | NVD-linked match | NVD-linked report lists identical SHA. |
| CVE-2017-8363 | libsndfile | pickaxe | Priority | fd0484aba8e51d16af1e3a880f9b8b857b385eb3 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2017-8363) | [Gentoo report](https://blogs.gentoo.org/ago/2017/04/29/libsndfile-heap-based-buffer-overflow-in-flac_buffer_copy-flac-c/) | NVD-linked match | Identical SHA; Debian also lists a second patch (see Summary). |
| CVE-2017-8365 | libsndfile | pickaxe | Priority | fd0484aba8e51d16af1e3a880f9b8b857b385eb3 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2017-8365) | [Gentoo report](https://blogs.gentoo.org/ago/2017/04/29/libsndfile-global-buffer-overflow-in-i2les_array-pcm-c/) | NVD-linked match | NVD-linked report lists identical SHA. |
| CVE-2016-10266 | libtiff | file-match | Standard | 438274f938e046d33cb0e1230b41da32ffe223e1 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2016-10266) | [NVD commit](https://github.com/vadz/libtiff/commit/438274f938e046d33cb0e1230b41da32ffe223e1) | Direct NVD match | Full SHA identical. |
| CVE-2016-10272 | libtiff | file-match | Standard | 9657bbe3cdce4aaa90e07d50c1c70ae52da0ba6a | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2016-10272) | [NVD commit](https://github.com/vadz/libtiff/commit/9657bbe3cdce4aaa90e07d50c1c70ae52da0ba6a) | Direct NVD match | Full SHA identical. |
| CVE-2017-7598 | libtiff | pickaxe | Priority | 3cfd62d77c2a7e147a05bd678524c345fa9c2bb8 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2017-7598) | [Gentoo report](https://blogs.gentoo.org/ago/2017/04/01/libtiff-multiple-ubsan-crashes) | NVD-linked match | NVD-linked report lists identical SHA. |
| CVE-2017-9209 | QPDF | file-match | Standard | 315092dd98d5230ef0efa18b294d464d0e9f79d0 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2017-9209) | [Upstream issue #100](https://github.com/qpdf/qpdf/issues/100) | Independent match | Debian links issue #100; maintainer closed it with identical full SHA. |
| CVE-2017-5974 | zziplib | file-match | Standard | 03de3beabbf570474a9ac05d6dc6b42cdb184cd1 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2017-5974) | [Arch Linux CVE](https://security.archlinux.org/CVE-2017-5974) | Independent match | Arch CVE record lists identical SHA; NVD report has no fix SHA. |
| CVE-2017-5976 | zziplib | file-match | Standard | 03de3beabbf570474a9ac05d6dc6b42cdb184cd1 | [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2017-5976) | [Arch Linux CVE](https://security.archlinux.org/CVE-2017-5976) | Independent match | Arch CVE record lists identical SHA; NVD report has no fix SHA. |
