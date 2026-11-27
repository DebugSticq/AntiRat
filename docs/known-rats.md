# Known Minecraft rats – published file hashes

Hashes of malicious Minecraft mods and their payloads, collected from public security research.
AntiRat reports every jar whose SHA-256 (or SHA-1, for older reports) is listed here as **KNOWN RAT** (+100 points).
The jar hashes are included in `src/main/rules/rules.txt` as `hash|` entries; non-jar payloads (`.exe`, `.vbs`, ...) are listed for reference only.

> Only hashes published by the linked sources are listed – no samples were downloaded. A rat changes its hash with every new build,
> so this list catches known copies; the bytecode scanner and the runtime protections catch the rest.
> To add a confirmed rat, report it via an issue (label `confirmed-rat`).

| Family | Count | Sources |
|---|---|---|
| Stargazers | 15 | [Check Point Research – Stargazers Ghost Network (2025-06-18)](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| fractureiser | 17 | [Bitdefender Labs – fractureiser](https://www.bitdefender.com/en-us/blog/labs/infected-minecraft-mods-lead-to-multi-stage-multi-platform-infostealer-malware), [fractureiser-investigation – docs/tech.md](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| Myth Stealer | 3 | [Cyber Security News – Myth Stealer IOC table](https://cybersecuritynews.com/fake-minecraft-mod/), [devmihaylov – Myth Stealer (Medium, 2026-09)](https://medium.com/@devmihaylov/myth-stealer-reversing-a-counterfeit-minecraft-mod-that-drops-a-commodity-java-rat-61dca36f07fd) |
| WeedHack | 45 | MalwareBazaar, [McAfee Labs – WeedHack MaaS (2026-06)](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/), [pog5 – weedhack-analysis (GitHub)](https://github.com/pog5/weedhack-analysis) |
| WeedHack / LoaderClient | 2 | [DarkAtlas – LoaderClient / WeedHack (2026-06)](https://darkatlas.io/blog/loaderclient-malware-analysis-how-weedhack-uses-ethereum-smart-contracts-for-resilient-c2-infrastructure) |
| SilentNET | 15 | MalwareBazaar, [Malwation – Inside SilentNET (2026-10/11)](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| Minecraft stealer | 1 | MalwareBazaar |
| agent77 | 1 | MalwareBazaar |

## Stargazers

| Hash | Type | File / stage | Source |
|---|---|---|---|
| `05b143fd7061bdd317bd42c373c5352bec351a44fa849ded58236013126d2963` | SHA-256 | stage 1 JAR (fake Forge mod, e.g. Oringo/Taunahi) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `9ca41431df9445535b96a45529fce9f9a8b7f26c08ac8989a57787462da3342f` | SHA-256 | stage 1 JAR (fake Forge mod, e.g. Oringo/Taunahi) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `c5936514e05e8b1327f0df393f4d311afd080e5467062151951e94bbd7519703` | SHA-256 | stage 1 JAR (fake Forge mod, e.g. Oringo/Taunahi) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `9a678140ce41bdd8c02065908ee85935e8d01e2530069df42856a1d6c902bae1` | SHA-256 | stage 1 JAR (fake Forge mod, e.g. Oringo/Taunahi) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `4c8a6ad89c4218507e27ad6ef4ddadb6b507020c74691d02b986a252fb5dc612` | SHA-256 | stage 2 JAR (Java stealer, MixinLoader) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `51e423e8ab1eb49691d8500983f601989286f0552f444f342245197b74bc6fcf` | SHA-256 | stage 2 JAR (Java stealer, MixinLoader) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `5d80105913e42efe58f4c325ac9b7c89857cc67e1dcab9d99f865a28ef084b37` | SHA-256 | stage 2 JAR (Java stealer, MixinLoader) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `97df45c790994bbe7ac1a2cf83d42791c9d832fa21b99c867f5b329e0cc63f64` | SHA-256 | stage 2 JAR (Java stealer, MixinLoader) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `4c944b07832d5c29e7b499d9dd17a3d71f0fd918ab68694d110cbb8523b8af49` | SHA-256 | stage 2 JAR (Java stealer, MixinLoader) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `5590eaa4f11a6ed4351bc983e47d9dfd91245b89f3108bfd8b7f86e40d00b9fa` | SHA-256 | stage 2 JAR (Java stealer, MixinLoader) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `7aefd6442b09e37aa287400825f81b2ff896b9733328814fb7233978b104127f` | SHA-256 (not a jar) | stage 3 (.NET stealer) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `886a694ee4be77242f501b20d37395e1a8a7a8f734f460cae269eb1309c5b196` | SHA-256 (not a jar) | stage 3 (.NET stealer) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `a1dc479898f0798e40f63b9c1a7ee4649357abdc757c53d4a81448a5eea9169f` | SHA-256 (not a jar) | stage 3 (.NET stealer) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `a427eeb8eed4585f2d51b62528b8b4920e72002ab62eb6fc19289ebc2fba5660` | SHA-256 (not a jar) | stage 3 (.NET stealer) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |
| `f08086257c74b1de394bf150ad8aacc99ca5de57b4baa0974bc1b59bb973d355` | SHA-256 (not a jar) | stage 3 (.NET stealer) | [Check Point Research](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) |

## fractureiser

| Hash | Type | File / stage | Source |
|---|---|---|---|
| `33677ca0e4c565b1f34baa74a79c09a3b690bf41` | SHA-1 | infected 'Skyblock Core' | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `2db855a7f40c015f8c9ca7cbab69e1f1aafa210b` | SHA-1 | infected 'Dungeonz' | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `284a4449e58868036b2bafdfb5a210fd0480ef4a` | SHA-1 | infected 'Haven Elytra' | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `0c6576bdc6d1b92d581c18f3a150905ad97fa080` | SHA-1 | infected 'Vault Integrations' | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `c55c3e9d6a4355f36b0710ab189d5131a290df26` | SHA-1 | infected 'AutoBroadcast' | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `32536577d5bb074abd493ad98dc12ccc86f30172` | SHA-1 | infected 'Museum Curator Advanced' | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `a4b6385d1140c111549d95eab25cb51922eefba2` | SHA-1 | infected 'Display Entity Editor' | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `1d1aaccdc13244e980c0c024610ecc77ea2674a33a52129edf1bb4ce3b2cc2fc` | SHA-256 | infected 'Floating Damage' | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `dc43c4685c3f47808ac207d1667cc1eb915b2d82` | SHA-1 | stage 1 dl.jar | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `52d08736543a240b0cbbbf2da03691ae525bb119` | SHA-1 | stage 2 lib.jar / libWebGL64.jar | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `6ec85c8112c25abe4a71998eb32480d266408863` | SHA-1 | stage 2 lib.jar (earlier upload) | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `c2d0c87a1fe99e3c44a52c48d8bcf65a67b3e9a5` | SHA-1 | stage 3 client.jar | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `e299bf5a025f5c3fff45d017c3c2f467fa599915` | SHA-1 | stage 3 client.jar | [fractureiser-investigation](https://github.com/fractureiser-investigation/fractureiser/blob/main/docs/tech.md) |
| `b0752dcf01d56f420cb084c84b641b9c132e8a73` | SHA-1 | infected jar (Trojan.Java.Fractureiser.D) | [Bitdefender Labs](https://www.bitdefender.com/en-us/blog/labs/infected-minecraft-mods-lead-to-multi-stage-multi-platform-infostealer-malware) |
| `282adb0edc52ce955932de48ef06df36e1050ada` | SHA-1 | infected jar (Trojan.Java.Fractureiser.L) | [Bitdefender Labs](https://www.bitdefender.com/en-us/blog/labs/infected-minecraft-mods-lead-to-multi-stage-multi-platform-infostealer-malware) |
| `e50eadd3293e35e60e89d1914bbc67ab597c8721` | SHA-1 | infected jar (Trojan.Java.Fractureiser.S) | [Bitdefender Labs](https://www.bitdefender.com/en-us/blog/labs/infected-minecraft-mods-lead-to-multi-stage-multi-platform-infostealer-malware) |
| `2de8f42871213f17771be2943e5f9da3b0a94ad2` | SHA-1 | infected jar (Trojan.Java.Fractureiser.A) | [Bitdefender Labs](https://www.bitdefender.com/en-us/blog/labs/infected-minecraft-mods-lead-to-multi-stage-multi-platform-infostealer-malware) |

## Myth Stealer

| Hash | Type | File / stage | Source |
|---|---|---|---|
| `2003869ed68eaa053f63bf6a5093050f52d520da877c017a4f62658000bba2a3` | SHA-256 | MythStealer.jar – fake 'Lithium Extras' mod (dropper) | [Cyber Security News](https://cybersecuritynews.com/fake-minecraft-mod/) |
| `bd4eb81a12526daa040ceccc14135006dfd9792e7c21ec5fab9c2cb0400f6718` | SHA-256 | client.jar – Myth Stealer 3.2-FIX payload | [devmihaylov](https://medium.com/@devmihaylov/myth-stealer-reversing-a-counterfeit-minecraft-mod-that-drops-a-commodity-java-rat-61dca36f07fd) |
| `38789d9ac5f8cad13f510bc9d0e47809777bef913f329a9f526a11d33aeca09d` | SHA-256 (not a jar) | DiscordNitroGenerator.exe – stage 2 | [devmihaylov](https://medium.com/@devmihaylov/myth-stealer-reversing-a-counterfeit-minecraft-mod-that-drops-a-commodity-java-rat-61dca36f07fd) |

## WeedHack

| Hash | Type | File / stage | Source |
|---|---|---|---|
| `2c35516cc63322142b89ec6dd3feab357005f4390b276880d5a61d4fd8e76242` | SHA-256 | Hide_Item_Frame-1.0.32.jar – trojanized Fabric mod | [pog5](https://github.com/pog5/weedhack-analysis) |
| `91b150fa49060acb1efd67cfe5e952580a36953d53c75491781cd8f0556e5508` | SHA-256 | Module.jar – stage 2 | [pog5](https://github.com/pog5/weedhack-analysis) |
| `f2100e1f73477bc565f8909e069942dac1f884654ed4ba213ca9a84b1e761ab8` | SHA-256 | Glazed_Addon-1.0.0.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `d3f2464ae0e48218e1d48bdfab8301ee5236f7624adcdba1720dc27058461076` | SHA-256 | paper-rig-mod-new.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `b982fbafa954a8dcf7cfcffe31bcf75a86b052b1f01cf535ffcafd2c48a56b60` | SHA-256 | RadiumClient.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `29546a03e07bfeb3025313b12671c758ced1c4921a4bc859a7ab40ec52584cdb` | SHA-256 | Radium-1.0.0 (1).jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `d81b98a69363d8d994ef553beeb5e15384ed32f0e343708b73c7e6b313b9aace` | SHA-256 | Bedrockfinder-1.0.0.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `f790346bece8e448313f701586cc7fd18291dfda721aae8d86ebfacf14055645` | SHA-256 | 4e client 1.21.11.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `5f7680feccc15814299df3c3c11e9b1c4f33069aac5a19c03b87e15f30c2312b` | SHA-256 | AutoRynek-1.21.4.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `256b5b5d0524c442261028767b94f7188b0b81663b50c63300fca7733a04ea7d` | SHA-256 | donutsmp-duper-1.0.0.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `e123d1f7cbea562237f7a5f50638d148fb58048c9ad095e0b0ad52e43bfedad0` | SHA-256 | GodMode-2.8.1.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `d468983f98ff100ad8fd613315af4c88d67bec76782b66b260c413c587987bf0` | SHA-256 | krypton-cracked-1.0.0.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `ef31bb219b84744e02f90947f31a25958b2b34524ed3795799ed6eff876e4bcd` | SHA-256 | krypton-cracked-1.0.01.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `5d537a058ec19e6ceea593738f122b777d866042ea0bad194539757de13c46f4` | SHA-256 | Example-1.0.0.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `697ee941abee202d8e84e5e3fed8b9f34eea8772ee56dc867fce017507a5eeaf` | SHA-256 | Krypton-1.0.0.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `f9a6911e8d9130c779db2e79f901d75d90f9e3ad08c36e7fb927959b7d988bae` | SHA-256 | Vapev4-1.21.11.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `86f8c0a92eb9aba3c3416667361652a9e11b6ddc1119bb5b3564bc107b950ddb` | SHA-256 | Example-1.0.0.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `790ff5cda1668e7aa390fbb1682a4d578195aa40542f64b7b6d56a6eccde12c9` | SHA-256 | Donutdupeworking-1.21.11.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `db533717da686f3b76b9de85ecd80d326a14572056a33d31f794bffbffd96c26` | SHA-256 | opticam-1.0.0.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `8b53f53f72b8fef755666b6f239c06a69a9940e1b9f5d19e022150750035fa80` | SHA-256 | Nightsoulv2-1.21.11.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `6b2218999ac27f6085cb02f693a3c99bd6abedfc20e00e22709e526015c89f4e` | SHA-256 | asdasd-1.21.111.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `9682adf40a3621ffe5e1b426c5b90d0ed70e663738857bb4d18d37d93bbd4e6c` | SHA-256 | dupe_bypass_1.21.11-1.21.11.jar – stage 1 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `3951533d56803cd5d708014b4eed7e30349b4c4ba43f7d843133b3a5e2992ce6` | SHA-256 | elevator.jar – stage 2 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `37bcec9ba357a2cb13a4f0f910e40f01e33973a5d637a3487c298105ae1ff22b` | SHA-256 | Module.jar – stage 2 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `08a64523d7a05defb6cc5c87df340d76f9ef7ccc9623a0d338981be4cd9cd6c7` | SHA-256 | module.jar – stage 2 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `36a89f65fe2d693a094b51495f3a84d0f4f2ae7276649952d6f78c85282e6f6d` | SHA-256 | Module.jar – stage 2 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `d4918dbf7ada4883d89a01dcf5332413b7773b12d0e479f2cf502e3245c93720` | SHA-256 | elevator.jar – stage 2 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `cf9bc0a3e01a7b466bc35dbf88563adf61c884ad5fb2b28afd1298a5f723f370` | SHA-256 | SecurityManager.jar – stage 3 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `d28bc760f0b80905ea199809ad7ebfc73ab12aeab0ad3ee2dd11990657d2d9eb` | SHA-256 | SecurityManager.jar – stage 3 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `7f69a67316872186fd440b4126a77c419f14b459542181c5e12feb49a223fd39` | SHA-256 | SecurityManager.jar – stage 3 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `902cb8bfa3863df299ac804dc77e3e9366658b2b3c2ec5d3a1bdaf2e52520ce5` | SHA-256 | SecurityManager.jar – stage 3 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `2a5baf86a3e982eb557dffffabb619c9e80581d41cdc4b85b06367b588647a7d` | SHA-256 | SecurityManager.jar – stage 3 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `ea595940815a11901bd99214b26d9528034f7182bd6c3bf2fe3179ac92e00afc` | SHA-256 | component.jar – stage 4 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `dba9908f63f5f32405f7a728f37979e743814532378cabc4f0e9f24c34197c60` | SHA-256 | component.jar – stage 4 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `77dd1dd9b12699c64ab31c0140b28c70339014a0969f3bb7a79068f5b8f3f34a` | SHA-256 | component.jar – stage 4 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `32e743d1e3957f35651a9d15a83bc128b82108c17b0fa64d63fa98b1d326fc9d` | SHA-256 | component.jar – stage 4 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `a81ba29e550beae21fff69bfe0478249eb7078b173f9cf2040d74df299fc9d5b` | SHA-256 | component.jar – stage 4 | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `14118a6070f89baafd5f2aeaf2df7535a8053f99944453584f0d1efeb6501ac3` | SHA-256 (not a jar) | Telemetry.exe – dropped component | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `b9f71ed4b08c93a7fc5468bee23660e3129e1cf9c84100d4d40ad70fb7c851fa` | SHA-256 (not a jar) | RuntimeBroker.exe – dropped component | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `88d8ac22ea323842cd760d645daea54043739d45a0fa61fd72fe5a5c9acb5e69` | SHA-256 (not a jar) | elv.vbs – dropped component | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `fdceafe4dcf9cf6d23b2033824275c08ec73d6b01adc644416e43ecca94c89c9` | SHA-256 (not a jar) | INF config – dropped component | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `226889380ca1695158cd42ba4b7d89352c4fa74010583669ac89ad69fdefd566` | SHA-256 (not a jar) | Updater.vbs – dropped component | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `1b5ca4d2b5eb23041da0f6effdc408d50768701d4140a21c9fbd244f9458d720` | SHA-256 (not a jar) | WinDefConfig.cmd – dropped component | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `c7691712d794d4ef582c591566bf5fda76a364b0bcdad315adbaaec8607ad0f3` | SHA-256 (not a jar) | chromedriver.dll – dropped component | [McAfee Labs](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/weedhack-minecraft-malware-as-a-service-campaign-research/) |
| `618cd001c2cf432346bc6beb98236cbfcf7feb50ceb2dfd43c6f0e58872dee67` | SHA-256 | Mod.jar – stage 1 (reporter 0xresetti) | [MalwareBazaar (abuse.ch) sample page](https://bazaar.abuse.ch/sample/618cd001c2cf432346bc6beb98236cbfcf7feb50ceb2dfd43c6f0e58872dee67/) |

## WeedHack / LoaderClient

| Hash | Type | File / stage | Source |
|---|---|---|---|
| `f91714f89616002c6c1411233470f58e74fad7cb5a7da6f77aa6082f5d2e8771` | SHA-256 | stage 1 Fabric mod (LoaderClient) | [DarkAtlas](https://darkatlas.io/blog/loaderclient-malware-analysis-how-weedhack-uses-ethereum-smart-contracts-for-resilient-c2-infrastructure) |
| `e7d1346153b49ce403687bbd0ddbf1db63de6808d64ea2812ea48ef0cfe7cf2a` | SHA-256 | stage 2 (JNIC-compiled Module.jar) | [DarkAtlas](https://darkatlas.io/blog/loaderclient-malware-analysis-how-weedhack-uses-ethereum-smart-contracts-for-resilient-c2-infrastructure) |

## SilentNET

| Hash | Type | File / stage | Source |
|---|---|---|---|
| `d707e48f44fb0580201b7878b0c3e707b6f0629b7d927cc9f03dd574c49556ef` | SHA-256 | xw3dj4.exe (actually a JAR) – Java loader | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `be181fda1892fb98a22967486f153b70b2435c01c88229070b1a830c7620d0c7` | SHA-256 | KrispyClient-1.21.11.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `6936dc93d7ff405bdb88e808f91330a18326de46da7a9bd1599c0666c0021fd8` | SHA-256 | 4eClient-1.21.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `2be8883b922700fb70e170b76a8892ff16df3cd98da1c157d41694699d9bfd7d` | SHA-256 | DqrkisClient-1.21.11.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `0b1ecf0c0fe1a9b12bb069648e1b3c758e7187c3bceb0097bcaea3f2ea61640f` | SHA-256 | GrimClient-1.21.11.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `6852a8d5b1f77d33c61f781227372f94e889bfc18b767519bc51341483857660` | SHA-256 | LarpClient-1.21.11.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `216280939f26f9860c0c1b0f426582bfa79dd2fe34bddac726b6e718b99f23b6` | SHA-256 | WaterClient-1.21.11.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `f8d4565070892bf89d86c72e0b5b6eed4ef1b3615e47df246f57db43e187b794` | SHA-256 | AnubisClient-1.21.11.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `64ae4dc18d3ff543bac7bb4eea180e2bcd438fd2cb573905d1fe3ad40bc6e6e9` | SHA-256 | 67client-1.21.11.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `29cea1720479b5e7e692d4e1021c863179f3b8cfea0a7133df0aa9dc7cb9570d` | SHA-256 | ClarityClient-26.1.2.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `b392cfe229033d34ac873353e6ccabfbe83f0fdc3d325dbeb61ffdb26576fdf7` | SHA-256 | GoobaaClient-1.21.11.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `a368f5dbaf842d673adcc1dee6805bdb415b30cf7301550fd84949f73f02c526` | SHA-256 | OrchardClient-1.21.11.jar – trojanized cheat client | [Malwation](https://www.malwation.com/blog/inside-silentnet-analysis-of-a-java-based-infostealer-with-blockchain-based-c2) |
| `e8744f1a3e8aa7449402ec2f4cbc3cc176d07424cb3535c1542dbeac6a65ee42` | SHA-256 | KrLoader.jar – Fabric mod (reporter wok) | [MalwareBazaar (abuse.ch) sample page](https://bazaar.abuse.ch/sample/e8744f1a3e8aa7449402ec2f4cbc3cc176d07424cb3535c1542dbeac6a65ee42/) |
| `f72cecb79c59fc50cde41400d9ca422d303cd444769e7ec9423889136a7a93aa` | SHA-256 | Minecraft mod with EtherHiding dead-drop (reporter GhostTypes) | [MalwareBazaar (abuse.ch) sample page](https://bazaar.abuse.ch/sample/f72cecb79c59fc50cde41400d9ca422d303cd444769e7ec9423889136a7a93aa/) |
| `fa9c0c3c5e3ceff3c5faa0db72a405d76cafa872417e4338d7d5873745614442` | SHA-256 | Krypton client RAT, qProtect (reporter 0xvuln0) | [MalwareBazaar (abuse.ch) sample page](https://bazaar.abuse.ch/sample/fa9c0c3c5e3ceff3c5faa0db72a405d76cafa872417e4338d7d5873745614442/) |

## Minecraft stealer

| Hash | Type | File / stage | Source |
|---|---|---|---|
| `fbb4c502125448d2cb622eca86918c91a480c5d194051c16b838a21c5806cd3f` | SHA-256 | jar tagged minecraft/stealer (reporter 0xresetti) | [MalwareBazaar (abuse.ch) sample page](https://bazaar.abuse.ch/sample/fbb4c502125448d2cb622eca86918c91a480c5d194051c16b838a21c5806cd3f/) |

## agent77

| Hash | Type | File / stage | Source |
|---|---|---|---|
| `cffee7c324a82364ee061e2d6db57c99c980be87232ea8a10a47d3956672fa1b` | SHA-256 | Fabric/Forge/NeoForge RAT dropper (reporter 0xvuln0) | [MalwareBazaar (abuse.ch) sample page](https://bazaar.abuse.ch/sample/cffee7c324a82364ee061e2d6db57c99c980be87232ea8a10a47d3956672fa1b/) |
