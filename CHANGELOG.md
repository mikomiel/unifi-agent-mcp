# Changelog

## [1.2.0](https://github.com/mikomiel/unifi-agent-mcp/compare/v1.1.0...v1.2.0) (2026-12-28)


### Features

* **audit:** add unifi_acl_rules, unifi_audit_gateway, schema compaction, and 5 gateway prompts ([#110](https://github.com/mikomiel/unifi-agent-mcp/issues/110)) ([35bc500](https://github.com/mikomiel/unifi-agent-mcp/commit/35bc500f8eca580963060fee92bf95a2e3a7e248))
* **broker:** add Component-Version header, upgrade guide, proxy templates, and 2-track agent setup ([#108](https://github.com/mikomiel/unifi-agent-mcp/issues/108)) ([a275c4a](https://github.com/mikomiel/unifi-agent-mcp/commit/a275c4a3bf5a0dd472b1e78c24f64d523ce43675))
* **cli:** add --check, doctor, pin-cert, and init-scope subcommands ([#111](https://github.com/mikomiel/unifi-agent-mcp/issues/111)) ([6c5f51d](https://github.com/mikomiel/unifi-agent-mcp/commit/6c5f51d4e41ec2a9a2372495d7c70d9e62242b9d))
* **cli:** add check-update subcommand and --demo synthetic sandbox ([#115](https://github.com/mikomiel/unifi-agent-mcp/issues/115)) ([b696a25](https://github.com/mikomiel/unifi-agent-mcp/commit/b696a25642d85ca0fca6bac1b74cc2e53f769e07))
* **gateway:** add opt-in read-only UniFi Gateway OS SSH diagnostics ([#109](https://github.com/mikomiel/unifi-agent-mcp/issues/109)) ([37c2a82](https://github.com/mikomiel/unifi-agent-mcp/commit/37c2a828401c9217f618facedb7dfb0078ac97f9)), refs [#105](https://github.com/mikomiel/unifi-agent-mcp/issues/105)
* **release:** add Windows wheels, standalone archives, and GHCR OCI image ([#116](https://github.com/mikomiel/unifi-agent-mcp/issues/116)) ([8bf330f](https://github.com/mikomiel/unifi-agent-mcp/commit/8bf330fea0d95ba49db529b9d9600309097749c9)), refs [#98](https://github.com/mikomiel/unifi-agent-mcp/issues/98)


### Bug Fixes

* **gatewayssh:** add Windows build support and Wave 1 cleanups ([#113](https://github.com/mikomiel/unifi-agent-mcp/issues/113)) ([9f0b9c7](https://github.com/mikomiel/unifi-agent-mcp/commit/9f0b9c769758e43df13ea14ee0d28f2fa5d7f2c0))

## [1.1.0](https://github.com/mikomiel/unifi-agent-mcp/compare/v1.0.1...v1.1.0) (2026-12-27)


### Features

* **firewall:** implement single-zone-pair policy_batch across Mode 2 and Mode 3 ([#94](https://github.com/mikomiel/unifi-agent-mcp/issues/94)) ([48f4135](https://github.com/mikomiel/unifi-agent-mcp/commit/48f413588d5d255ae0463ec2e3574829c35fc666))
* **mcp:** add typed write schemas, mode-aware instructions, titles, and prompts ([#103](https://github.com/mikomiel/unifi-agent-mcp/issues/103)) ([4448f65](https://github.com/mikomiel/unifi-agent-mcp/commit/4448f650c83cee660aa18c8068e4227b4eb30700)), refs [#96](https://github.com/mikomiel/unifi-agent-mcp/issues/96)

## [1.0.1](https://github.com/mikomiel/unifi-agent-mcp/compare/v1.0.0...v1.0.1) (2026-12-26)


### Bug Fixes

* **unifi:** recover panics inside FetchConcurrent workers ([#86](https://github.com/mikomiel/unifi-agent-mcp/issues/86)) ([a468cb7](https://github.com/mikomiel/unifi-agent-mcp/commit/a468cb7b85972272498038bed42cad7defc32cc7))
* **writes:** distinguish unknown write outcomes after dispatch ([#85](https://github.com/mikomiel/unifi-agent-mcp/issues/85)) ([6da6aa5](https://github.com/mikomiel/unifi-agent-mcp/commit/6da6aa51acca03e99428d5a041834510e7da434f))
* **writes:** preserve broker HTTP status, Mode 3 panic audit, and ops docs ([#89](https://github.com/mikomiel/unifi-agent-mcp/issues/89)) ([f0daa69](https://github.com/mikomiel/unifi-agent-mcp/commit/f0daa69faea9240e24bde12433b7ad39ef5e3247))

## [1.0.0](https://github.com/mikomiel/unifi-agent-mcp/compare/v0.5.1...v1.0.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* unifi-agent-mcp v1 ships static Go binaries inside platform wheels; legacy Python modules under src/unifi_agent_mcp/ and pyproject.toml/uv.lock are removed.

### Features

* add Go 1.27.5 module skeleton and CI/Dependabot wiring ([#59](https://github.com/mikomiel/unifi-agent-mcp/issues/59)) ([cb68f80](https://github.com/mikomiel/unifi-agent-mcp/commit/cb68f80f76b8a0befb7b958b5e2079e9d2018632))
* **broker:** add mTLS client, request listing, and Ed25519 grant verifier ([#66](https://github.com/mikomiel/unifi-agent-mcp/issues/66)) ([5c59595](https://github.com/mikomiel/unifi-agent-mcp/commit/5c595959b943ceaa5b256960e7e6d77813d2426a)), refs [#30](https://github.com/mikomiel/unifi-agent-mcp/issues/30) [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#48](https://github.com/mikomiel/unifi-agent-mcp/issues/48) [#55](https://github.com/mikomiel/unifi-agent-mcp/issues/55)
* **cmd:** wire unifi-agent-mcp CLI, Modes 1-3, HTTP/SSE/stdio, auth, and sd_notify ([#76](https://github.com/mikomiel/unifi-agent-mcp/issues/76)) ([18f2ebf](https://github.com/mikomiel/unifi-agent-mcp/commit/18f2ebfefd63c9683a3163f9cbce72781228ed16)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#46](https://github.com/mikomiel/unifi-agent-mcp/issues/46) [#47](https://github.com/mikomiel/unifi-agent-mcp/issues/47) [#48](https://github.com/mikomiel/unifi-agent-mcp/issues/48) [#55](https://github.com/mikomiel/unifi-agent-mcp/issues/55) [#30](https://github.com/mikomiel/unifi-agent-mcp/issues/30) [#31](https://github.com/mikomiel/unifi-agent-mcp/issues/31)
* **diagnostics:** add 5 UniFi v11 read-only diagnostic builders ([#72](https://github.com/mikomiel/unifi-agent-mcp/issues/72)) ([250e55d](https://github.com/mikomiel/unifi-agent-mcp/commit/250e55d15509d0b436a2f39f5c39240f6cf2a780)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#46](https://github.com/mikomiel/unifi-agent-mcp/issues/46) [#31](https://github.com/mikomiel/unifi-agent-mcp/issues/31)
* **diagnostics:** add core 4 read-only builders and single-pass trace ([#70](https://github.com/mikomiel/unifi-agent-mcp/issues/70)) ([c18dcdc](https://github.com/mikomiel/unifi-agent-mcp/commit/c18dcdc6839bc25a2e35895b593a09f38b134a60)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#46](https://github.com/mikomiel/unifi-agent-mcp/issues/46)
* **diagnostics:** add UniFi v11 ACL rule matching to endpoint trace ([#71](https://github.com/mikomiel/unifi-agent-mcp/issues/71)) ([4906e90](https://github.com/mikomiel/unifi-agent-mcp/commit/4906e9010e6e9f6991b0f10137f17509b20198f6)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#46](https://github.com/mikomiel/unifi-agent-mcp/issues/46)
* **firewall,executor:** implement Go firewall engine and executor CLI ([#68](https://github.com/mikomiel/unifi-agent-mcp/issues/68)) ([e4e80df](https://github.com/mikomiel/unifi-agent-mcp/commit/e4e80dfcd55b954f309c9a98b2a573b021f2709a)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#47](https://github.com/mikomiel/unifi-agent-mcp/issues/47) [#48](https://github.com/mikomiel/unifi-agent-mcp/issues/48) [#55](https://github.com/mikomiel/unifi-agent-mcp/issues/55) [#56](https://github.com/mikomiel/unifi-agent-mcp/issues/56)
* **policy,broker,unifi:** add Proposal validator and int64 JSON decode ([#67](https://github.com/mikomiel/unifi-agent-mcp/issues/67)) ([87ebe34](https://github.com/mikomiel/unifi-agent-mcp/commit/87ebe341192275048ae56e47726508550b399f35)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#48](https://github.com/mikomiel/unifi-agent-mcp/issues/48)
* **policy:** add policy schema, v11 selectors, traffic lists, and reference scan ([#65](https://github.com/mikomiel/unifi-agent-mcp/issues/65)) ([93cac6a](https://github.com/mikomiel/unifi-agent-mcp/commit/93cac6ac92eda107edf07c7c86d354c78a94bcc3)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#48](https://github.com/mikomiel/unifi-agent-mcp/issues/48)
* **policy:** add Python-exact canonical JSON, PolicyScope, and RuleOrder ([#63](https://github.com/mikomiel/unifi-agent-mcp/issues/63)) ([22047c3](https://github.com/mikomiel/unifi-agent-mcp/commit/22047c3d99b40b1fd0db3ac265c396b0e22ded52)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#48](https://github.com/mikomiel/unifi-agent-mcp/issues/48) [#55](https://github.com/mikomiel/unifi-agent-mcp/issues/55)
* retire legacy Python package and switch release automation to Go v1 ([#79](https://github.com/mikomiel/unifi-agent-mcp/issues/79)) ([b76518c](https://github.com/mikomiel/unifi-agent-mcp/commit/b76518ce7b4b250940619878be4d84abfbc3fe5a)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44)
* **runtime:** add shared config errors, secret files, sd_notify, and CLI helper ([#61](https://github.com/mikomiel/unifi-agent-mcp/issues/61)) ([b580b01](https://github.com/mikomiel/unifi-agent-mcp/commit/b580b01a002254fb040d61f5203fcee69bfa6995)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#55](https://github.com/mikomiel/unifi-agent-mcp/issues/55)
* **tools:** add go-sdk v1.9.1 MCP core and 9 read-only diagnostic tools ([#74](https://github.com/mikomiel/unifi-agent-mcp/issues/74)) ([b29416e](https://github.com/mikomiel/unifi-agent-mcp/commit/b29416ed53e3ad3a027def96de43470b05be3981)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44)
* **tools:** add Mode 2 approval/list and Mode 3 direct MCP tools ([#75](https://github.com/mikomiel/unifi-agent-mcp/issues/75)) ([8e4ceac](https://github.com/mikomiel/unifi-agent-mcp/commit/8e4ceac1fe4afd92dc98ce300b695c72fbf77298)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#47](https://github.com/mikomiel/unifi-agent-mcp/issues/47) [#48](https://github.com/mikomiel/unifi-agent-mcp/issues/48) [#30](https://github.com/mikomiel/unifi-agent-mcp/issues/30)
* **unifi:** add pooled TLS-pinned Integration API client and error codes ([#62](https://github.com/mikomiel/unifi-agent-mcp/issues/62)) ([bc41b89](https://github.com/mikomiel/unifi-agent-mcp/commit/bc41b89e623ee7dd1daed42f398a1c17a3e50a08)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44) [#46](https://github.com/mikomiel/unifi-agent-mcp/issues/46) [#55](https://github.com/mikomiel/unifi-agent-mcp/issues/55)


### Bug Fixes

* **unifi:** harden path guard, ForceQuery, truncation, and context cancel ([#64](https://github.com/mikomiel/unifi-agent-mcp/issues/64)) ([cd10706](https://github.com/mikomiel/unifi-agent-mcp/commit/cd107063b5b8a818536ae73f76c5b33548584649)), refs [#44](https://github.com/mikomiel/unifi-agent-mcp/issues/44)

## [0.5.1](https://github.com/mikomiel/unifi-agent-mcp/compare/v0.5.0...v0.5.1) (2026-12-22)


### Bug Fixes

* report the package version to MCP clients ([#39](https://github.com/mikomiel/unifi-agent-mcp/issues/39)) ([bd2353c](https://github.com/mikomiel/unifi-agent-mcp/commit/bd2353cdad72e9d40bc1019a3382f0fda3eec544))

## [0.5.0](https://github.com/mikomiel/unifi-agent-mcp/compare/v0.4.0...v0.5.0) (2026-12-22)


### Features

* install the server from PyPI ([#36](https://github.com/mikomiel/unifi-agent-mcp/issues/36)) ([ea2f8f9](https://github.com/mikomiel/unifi-agent-mcp/commit/ea2f8f956a712b7d32ccc32fa0f4b654c1153c71))

## [0.4.0](https://github.com/mikomiel/unifi-agent-mcp/compare/v0.3.0...v0.4.0) (2026-12-18)


### Features

* add HTTP readiness/health, policy ordering inspection, executor outcome logs, and auth/trace fixes ([#28](https://github.com/mikomiel/unifi-agent-mcp/issues/28)) ([50a69d3](https://github.com/mikomiel/unifi-agent-mcp/commit/50a69d307ada1045a452a72556e71e3228675d76))

## [0.3.0](https://github.com/mikomiel/unifi-agent-mcp/compare/v0.2.1...v0.3.0) (2026-12-18)


### Features

* add executor daemon mode, isolated-approval CLI, file secrets, and deployment examples ([#22](https://github.com/mikomiel/unifi-agent-mcp/issues/22)) ([44f4c75](https://github.com/mikomiel/unifi-agent-mcp/commit/44f4c75c7c997dbff27d86d5a74752e1e02f32c2))

## [0.2.1](https://github.com/mikomiel/unifi-agent-mcp/compare/v0.2.0...v0.2.1) (2026-12-17)


### Bug Fixes

* **firewall:** match controller true default for reportFlowEnabled ([#18](https://github.com/mikomiel/unifi-agent-mcp/issues/18)) ([d95e0ab](https://github.com/mikomiel/unifi-agent-mcp/commit/d95e0ab20b0ceaffe81ef9b9bb983c522cb3ac07))

## [0.2.0](https://github.com/mikomiel/unifi-agent-mcp/compare/v0.1.1...v0.2.0) (2026-12-14)


### Features

* complete selector inspection and add an isolated approval endpoint ([#13](https://github.com/mikomiel/unifi-agent-mcp/issues/13)) ([4c84e83](https://github.com/mikomiel/unifi-agent-mcp/commit/4c84e83e9201377f86b29f9e195abe4c12be038a)), closes [#10](https://github.com/mikomiel/unifi-agent-mcp/issues/10)
* support full firewall policy selectors in approval requests ([#14](https://github.com/mikomiel/unifi-agent-mcp/issues/14)) ([f36f4fe](https://github.com/mikomiel/unifi-agent-mcp/commit/f36f4fed4890502ae030bdd853b3c7b0b6e05614)), closes [#11](https://github.com/mikomiel/unifi-agent-mcp/issues/11)
* support zone-pair ordering and traffic-matching-list approvals ([#15](https://github.com/mikomiel/unifi-agent-mcp/issues/15)) ([1019abb](https://github.com/mikomiel/unifi-agent-mcp/commit/1019abbbf1be1df3c0b33b80ef64e7d9decd7b87)), closes [#12](https://github.com/mikomiel/unifi-agent-mcp/issues/12)

## [0.1.1](https://github.com/mikomiel/unifi-agent-mcp/compare/v0.1.0...v0.1.1) (2026-11-19)


### Bug Fixes

* **release:** stage wheels before immutable publication ([#7](https://github.com/mikomiel/unifi-agent-mcp/issues/7)) ([ae9b7b1](https://github.com/mikomiel/unifi-agent-mcp/commit/ae9b7b156cb7fe5b943f7678e7210d420c9d604f)), closes [#4](https://github.com/mikomiel/unifi-agent-mcp/issues/4)

## 0.1.0 (2026-11-18)


### Features

* add UniFi inspection and approval-backed firewall management ([#5](https://github.com/mikomiel/unifi-agent-mcp/issues/5)) ([6d02fa9](https://github.com/mikomiel/unifi-agent-mcp/commit/6d02fa97d9c9ba670d310ef22febcc7704634fb0)), closes [#2](https://github.com/mikomiel/unifi-agent-mcp/issues/2)


### Documentation

* link the UniFi Network API reference ([#1](https://github.com/mikomiel/unifi-agent-mcp/issues/1)) ([c517a79](https://github.com/mikomiel/unifi-agent-mcp/commit/c517a799c55e6be1658fd94d3b2b49e38401e885))
