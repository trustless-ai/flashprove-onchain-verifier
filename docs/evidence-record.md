# Evidence record: accepted CPU Groth16 run (step9, 2026-12-02/03)

This page is the sanitized public record for the completed step9 CPU Groth16 end-to-end run
described in [the reproduction report](end-to-end-cpu-groth16.md). It records identity, artifact
hashes, local transaction hashes and the verification matrix. It contains no private repository
link, no internal absolute path and no credential.

The run used source commit `5d1afd74a6537473b8ee252398cf15be2da7a110`. The raw logs and complete
private archive are not included in this repository. The step9 POST-PROOF report SHA-256 is
`d5893738ef826238dbbfd475987cdaa53340df316d6b1c42d84aded9dfcbc5fc`; the private archive and its
backup are not distributed with this record.

## Identity

| Field | Value |
|---|---|
| Guest ELF size | 12,241,992 B |
| Guest ELF SHA-256 | `997a0f1090e00dc68cf22d0e908bffeb17c740ef8230255a1de5e9726987cac0` |
| Program vkey | `0x00b7a890fd9e87e628a3e61afcf69513c75e084c8b685693477678d7bec59e50` |
| SP1 SDK / circuit | 6.10.0 / v6.1.0 |
| Input digest | `0xe0ea24c85e2fe7e6458b8d574aa429bb0e9e7ce0a25b6efc605e4afbd3294392` |
| Commitment ID | `0x79a5a2bc7a469b40df73dedf40abeb740671e8ae8077738bd3743897aeb22183` |
| Output hash | `0x0af488bb91e0d3b3b645a7f44f990968e50312a40ff4c88b0d606283e9b4ec43` |

The input digest and commitment ID are unchanged from the earlier accepted input; the identity
changed because the guest ELF and program vkey changed. The accepted run used an independent
frozen config (`6c348aea…`) and vkey record (`7ab44a04…`); the committed `config/vkey.json` is not
this identity and was not rewritten.

## Accepted artifacts

| File | Size (B) | SHA-256 |
|---|---:|---|
| `proof.bin` | 1,822 | `9938aec96bf0e671f829c186754a465a990e0486e8700ee1c0a7c64e404e25ee` |
| `proof.bytes` | 356 | `9b9f75248d1da45c3c8fc50f8ec48c00fd1467bba5b1c66147f9c27c98c874dc` |
| `public_values.bin` | 128 | `83996c635c7acb17a9b91ff96d4b67ac93b3346dddf50fc91a8a3c8eb4686e4a` |
| `public_values.hex` | 259 | `dd6965490f5cde5b695bac11b74e875cdee7c0da2c42b58d466d29aabf9f0b6f` |
| `bundle.bin` | 640 | `f12d63c4945b0bb1fabdc59fb0767554b9c035b8c1eaf577dca76773a2f50a6c` |
| `bundle.hex` | 1,283 | `b0b13c686bf09599579e43029232375a00f3b88881ed18d7f97f8ecef810dde1` |
| `pv.bin` | 128 | `83996c635c7acb17a9b91ff96d4b67ac93b3346dddf50fc91a8a3c8eb4686e4a` |
| `summary.json` | 914 | `980c38236a8984b1783476d6871c80660a1498e4fbebb87e2c24a29a37b5aa06` |

Accepted `summary.json` fields: `verdict=YES`, `call_status=0`, `proof_mode=groth16`,
`proof_bytes=356`, `public_values_bytes=128`, `bundle_bytes=640`,
`proof_seconds=115111.714964549`.

Machine-readable exact values: `proof_bin_bytes=1822`, `proof_bytes_bytes=356`, `public_values_bytes=128`, `bundle_bytes=640`, `valid_gas=312779`, `repeat_gas=44930`, `tamper_proof_gas=2827965`, `tamper_pv_gas=285752`.

Gas figures are observed from one local run. A reproduction does not need to match them exactly; acceptance is determined by the event and `usedTasks` results.

## Local on-chain verification

Recorded local chain: Anvil 1.10.0, chain ID 31337, RPC on loopback. Official verifier:
`sp1-contracts` v6.1.0, commit `2ac5ecbbe473421a963d67e55f182e9a36576f7c`.

| Item | SHA-256 / value |
|---|---|
| `SP1VerifierGroth16.sol` source | `48e1db5baca3b102242ebd88280b3689a088076688146cd0d98876f5dacb76d0` |
| Complete verifier artifact JSON | `501cb171d70f4e98decfdca0b8e5f370727107f1f7e6c6dff91ca52df7d15ebe` |
| Deployed official runtime bytecode | `33234020e6c444e888bf61444ee23141f6e2c6f5ebeb4631f2caca30b49a679b` |
| `VERSION()` | `v6.1.0` |
| `VERIFIER_HASH()` | `0x4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696` |
| `VK_ROOT()` | `0x002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352` |

The source hash, artifact hash and runtime hash are distinct; none is `VERIFIER_HASH()`.

| Contract | Local address |
|---|---|
| Official `SP1Verifier` | `0x5fbdb2315678afecb367f032d93f642f64180aa3` |
| `FlashProveZKVerifier` | `0xe7f1725e7734ce288f8367e1bb143e90bb3f0512` |
| `ExampleAgentVerifier` | `0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0` |

All three deployment transactions had receipt status `0x1` (gas: 2,634,905 / 641,090 / 906,129).

| Test | Task ID | Transaction | Event `valid` | `usedTasks` after | Gas used |
|---|---|---|---|---:|---:|
| Tampered proof (byte 355) | `0x0562e422fc96c72286118581e7fb61674766761f93f07fcf4f6d35248068e8a0` | `0xebf4c31b188fb7f419b4f937d5b7380204c7ce32cb9f77a27ac7fee600496643` | false | false | 2,827,965 |
| Tampered public values (byte 127) | `0xf4c59564abbde9779eb2a4dabd9c3a0df775c6c1394bb1bd048f373290b5da2a` | `0x9f3d35dbcbfbc881e3d608d110ea99b4b97b37caff8b6ffa9ee34c5426568fda` | false | false | 285,752 |
| Valid new bundle | `0xd5af4f8c65b7d514552140b8715a98e7f54fbb6c735df57dada5f4370e1ac14b` | `0x9fb97f76fd4f8db1c0c572793cd7308c186d6bbb3234a612c27c838c0a08f305` | **true** | **true** | 312,779 |
| Repeat of valid task | `0xd5af4f8c65b7d514552140b8715a98e7f54fbb6c735df57dada5f4370e1ac14b` | `0x3954061d0bc95fcd15bb9665f430f1e12d5d04eaa0ed1ecfe62a0e125d972662` | false | true (remains) | 44,930 |

All four transactions had receipt status `0x1`; rejected calls emitted `valid=false` rather than
reverting. The valid call's calldata decoded to the exact 640-byte bundle; topic1/task,
topic2/agent and topic3/verificationDigest were independently checked. Direct calls to the
deployed official verifier accepted the valid public-values/proof pair and rejected the one-bit
tampered proof and one-bit tampered public values with `ProofInvalid` (custom error
`0x7fcdd1f4`). No mock verifier was used.

## Third-party components

| Component | Version / identity | Source |
|---|---|---|
| SP1 SDK / CLI | 6.10.0 | Succinct |
| SP1 guest image | base `ghcr.io/succinctlabs/sp1:v6.10.0`; actual build used the derived `fpov-sp1:v6.10.0-mirror` described in the report | Succinct base image; local derived build |
| SP1 Groth16 circuit | v6.1.0 | Succinct circuit archive |
| `sp1-contracts` verifier | v6.1.0, commit `2ac5ecbb…`, source `48e1db5b…`, artifact `501cb171…` | Succinct |
| Foundry / Anvil | 1.10.0 | Foundry |
| Rust host / guest | 1.100.0 / 1.96.0-dev | Rust project / SP1 toolchain |
| FlashProve reference implementation and fixtures | upstream submodule `9e2bdd8` | Anthropic FlashProve |

## Licensing and attribution

No third-party binaries or source packages are redistributed by this page. The run used SP1
(SDK/CLI 6.10.0 and the v6.1.0 circuit), the `sp1-contracts` verifier at commit `2ac5ecbb…`,
Foundry/Anvil 1.10.0, Rust 1.100.0 / SP1 guest rustc 1.96.0-dev, and the Anthropic FlashProve
reference implementation and fixtures. The repository's `LICENSE`, `NOTICE`, `THIRD_PARTY.md` and
the upstream components govern their respective material; this page does not relicense any of it.
Proof data (`proof.bin`, `proof.bytes`, public values, `bundle.bin`/`bundle.hex`, `pv.bin`) and
non-sensitive local receipts are generated run data. The guest ELF and any official verifier
bytecode are object-code distributions that require the applicable license texts, notices and
attribution. The full raw logs and private archive remain private pending publication review.

## Availability and verification boundary

The public v1.0.0/v1.0.1/v1.1.0 release assets predate this run and are not this ELF or proof.
For step9 proof replay, use the matching proof and public-values assets, pinned CPU vkey,
and official verifier. Rebuilding source `5d1afd74…` is a separate step; compare ELF SHA-256
against `997a0f10…cac0` before treating the result as the recorded guest.

This record supports the specific accepted example and the local Anvil run above. It does not
establish a public chain deployment, a CUDA run, input legitimacy, weight hiding, or deterministic
rebuild bytes. The full raw logs and private archive remain private pending publication review.
