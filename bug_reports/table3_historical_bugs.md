# Table 3 historical bugs

Table 3 reports historical-bug reproduction counts: OpenFHE 3, SEAL 3, HElib 2, TFHE 2.

| # | Library | Upstream issue | Title | Opened | Closed |
| --- | --- | --- | --- | --- | --- |
| 1 | OpenFHE | [#239](https://github.com/openfheorg/openfhe-development/issues/239) | Segmentation Fault in binFHE serial examples | 2022-11-22 | 2022-11-29 |
| 2 | OpenFHE | [#366](https://github.com/openfheorg/openfhe-development/issues/366) | Simultaneous SetKeySwitchTechnique(BV) and SetEncryptionTechnique(EXTENDED) Causing Crashes in BGV/CKKS | 2023-04-18 | 2023-05-13 |
| 3 | OpenFHE | [#826](https://github.com/openfheorg/openfhe-development/issues/826) | DeserializeEvalMultKey overwrites keymap content (when we deal with more than one secret key) | 2024-07-02 | 2024-07-17 |
| 4 | SEAL | [#249](https://github.com/microsoft/SEAL/issues/249) | GaloisKeys serialization crash | 2020-12-06 | 2020-12-09 |
| 5 | SEAL | [#166](https://github.com/microsoft/SEAL/issues/166) | Bug: multiply_plain[_inplace] - incorrect product if the plaintext holds negative encoded values | 2020-04-30 | 2020-04-30 |
| 6 | SEAL | [#432](https://github.com/microsoft/SEAL/issues/432) | SEAL 3.7.0+: Crash when using SEAL_USE_INTEL_HEXL=ON | 2021-12-20 | 2022-05-18 |
| 7 | HElib | [#208](https://github.com/homenc/HElib/issues/208) | Key Switching Matrix not found | 2018-05-29 | 2018-05-29 |
| 8 | HElib | [#282](https://github.com/homenc/HElib/issues/282) | HElib segfault | 2019-02-12 | 2019-02-16 |
| 9 | TFHE | [#210](https://github.com/tfhe/tfhe/issues/210) | Segfault after tLweSymDecrypt | 2019-09-09 | 2019-09-10 |
| 10 | TFHE | [#255](https://github.com/tfhe/tfhe/issues/255) | Memory leak in gate bootstrapping API | 2023-02-01 | still open |
