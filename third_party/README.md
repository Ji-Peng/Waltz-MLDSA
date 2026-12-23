# Third-Party Dependencies

## mldsa-native

- **Directory**: `third_party/mldsa-native`
- **Upstream**: https://github.com/pq-code-package/mldsa-native
- **Version / Tag**: `v2.1.0`
- **Exact Commit**: `c9999d77599a9f0f0281ad745ad59a83f177b22c`
- **License**: Apache-2.0 OR ISC OR MIT (see `third_party/mldsa-native/LICENSE` for complete terms and per-file SPDX notices)

Only the library sources (`mldsa/`), metadata (`META.yml`), license, and top-level documentation are kept. Upstream tests, examples, and formal proof scripts are omitted to keep the repository compact.

## emp-tool and emp-ot

Used only by the authenticated Boolean triple backend (`src/bool/`, option
`TPC_BUILD_TINYOT`). They are not vendored: `cmake/emp.cmake` downloads the
source archives of the pinned commits at configure time and verifies their
SHA-256 digests.

| Library | Upstream | Exact Commit | Archive SHA-256 | License |
| --- | --- | --- | --- | --- |
| emp-tool | https://github.com/emp-toolkit/emp-tool | `951a17c1b7362497909619d6a209d94dfeaff70f` | `c0bfe282afd4b2d89d65f0de037d03ba9ee1eeca12699aca73fe881f542593d3` | Apache-2.0 |
| emp-ot | https://github.com/emp-toolkit/emp-ot | `9a370029f8fe523ed586dc58aeac854eba9d89ac` | `4c846bab88535f9eaedb84ed28e368a494a757249be9de4955e605bcebf8ce10` | Apache-2.0 |

Both carry their own third-party notices (`THIRD_PARTY_NOTICES.md` upstream):
emp-tool includes sse2neon (MIT) and optionally BLAKE3 (CC0 / Apache-2.0);
emp-ot vendors mlkem-native (Apache-2.0 OR ISC OR MIT) and FrodoKEM (MIT).
emp-tool requires OpenSSL >= 3.0 (development headers) and C++20.

For an offline build, configure with
`-DFETCHCONTENT_SOURCE_DIR_EMP-TOOL=<dir> -DFETCHCONTENT_SOURCE_DIR_EMP-OT=<dir>`,
set the environment variables `TPC_EMP_TOOL_SOURCE_DIR` and
`TPC_EMP_OT_SOURCE_DIR`, or place checkouts of the commits above in
`third_party/emp-tool` and `third_party/emp-ot`. The container image built from
`repro/Dockerfile` pre-fetches and verifies both archives during `docker build`
and exports `TPC_EMP_TOOL_SOURCE_DIR` and `TPC_EMP_OT_SOURCE_DIR` automatically.
