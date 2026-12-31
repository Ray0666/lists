# 分流规则自动构建报告

- **构建时间**：`2026-12-31 23:06:23 UTC`
- **规则总数**：`38`（正常写入 `38`，异常熔断保留旧版 `0`，含告警 `0`）

## 📊 全量规则构建明细

| 分类 | 规则集 | 类型 | 状态 | 旧条数 | 新条数 | 多源采样明细 |
| :--- | :--- | :---: | :--- | :---: | :---: | :--- |
| AI | `OpenAI` | `non_ip` | ✅ 正常 | 36 | 36 | `v2fly_openai`:29, `metacubex_openai`:29, `acl4ssr_openai`:17 |
| AI | `Anthropic` | `non_ip` | ✅ 正常 | 21 | 21 | `v2fly_anthropic`:21, `metacubex_anthropic`:21 |
| AI | `Gemini` | `non_ip` | ✅ 正常 | 64 | 64 | `v2fly_gemini`:64, `metacubex_gemini`:64 |
| AI | `MetaAI` | `non_ip` | ✅ 正常 | 11 | 11 | `v2fly_meta_ai`:8, `metacubex_meta_ai`:8, `+custom` |
| AI | `Copilot` | `non_ip` | ✅ 正常 | 13 | 13 | `v2fly_github_copilot`:7, `metacubex_github_copilot`:7, `+custom` |
| Media | `YouTube` | `non_ip` | ✅ 正常 | 193 | 193 | `v2fly_youtube`:194, `metacubex_youtube`:194 |
| Media | `Netflix` | `non_ip` | ✅ 正常 | 27 | 27 | `v2fly_netflix`:24, `metacubex_netflix`:24, `acl4ssr_netflix`:22 |
| Media | `Netflix_IP` | `ip` | ✅ 正常 | 122 | 122 | `metacubex_netflix_ip`:122, `loyalsoldier_netflix_ip`:122 |
| Media | `Spotify` | `non_ip` | ✅ 正常 | 27 | 27 | `v2fly_spotify`:28, `metacubex_spotify`:28, `acl4ssr_spotify`:8 |
| Media | `TikTok` | `non_ip` | ✅ 正常 | 44 | 44 | `v2fly_tiktok`:44, `metacubex_tiktok`:44, `+custom` |
| Social | `Telegram` | `non_ip` | ✅ 正常 | 23 | 23 | `v2fly_telegram`:22, `metacubex_telegram`:22, `sukka_telegram`:14, `acl4ssr_telegram`:6 |
| Social | `Telegram_IP` | `ip` | ✅ 正常 | 13 | 13 | `metacubex_telegram_ip`:12, `loyalsoldier_telegram_ip`:12, `sukka_telegram_ip`:13, `telegram_official_cidr`:14 |
| Social | `Instagram` | `non_ip` | ✅ 正常 | 72 | 72 | `v2fly_instagram`:74, `metacubex_instagram`:74 |
| Social | `Facebook` | `non_ip` | ✅ 正常 | 395 | 395 | `v2fly_facebook`:397, `metacubex_facebook`:397 |
| Social | `WhatsApp` | `non_ip` | ✅ 正常 | 11 | 11 | `v2fly_whatsapp`:11, `metacubex_whatsapp`:11 |
| Dev | `GitHub` | `non_ip` | ✅ 正常 | 40 | 40 | `v2fly_github`:46, `metacubex_github`:44 |
| Tech | `Google` | `non_ip` | ✅ 正常 | 869 | 869 | `v2fly_google`:1157, `metacubex_google`:986 |
| Tech | `GoogleFCM` | `non_ip` | ✅ 正常 | 23 | 23 | `v2fly_googlefcm`:12, `acl4ssr_googlefcm`:18, `+custom` |
| Tech | `GoogleFCM_IP` | `ip` | ✅ 正常 | 26 | 26 | `acl4ssr_googlefcm_ip`:26 |
| Tech | `Microsoft` | `non_ip` | ✅ 正常 | 644 | 644 | `v2fly_microsoft`:746, `metacubex_microsoft`:714 |
| Gaming | `Steam` | `non_ip` | ✅ 正常 | 60 | 60 | `v2fly_steam`:61, `metacubex_steam`:61 |
| Gaming | `SteamCN` | `non_ip` | ✅ 正常 | 21 | 21 | `v2fly_steam_cn`:17, `acl4ssr_steam_cn`:17 |
| Finance | `PayPal` | `non_ip` | ✅ 正常 | 245 | 245 | `v2fly_paypal`:245, `metacubex_paypal`:245 |
| Finance | `Binance` | `non_ip` | ✅ 正常 | 46 | 46 | `v2fly_binance`:46, `metacubex_binance`:46 |
| Apple | `Apple/AppStore` | `non_ip` | ✅ 正常 | 60 | 60 | `v2fly_itunes`:102, `metacubex_itunes`:102, `+custom` |
| Apple | `Apple/AppleMusic` | `non_ip` | ✅ 正常 | 17 | 17 | `v2fly_apple_music`:19, `metacubex_apple_music`:19, `+custom` |
| Apple | `Apple/iCloud` | `non_ip` | ✅ 正常 | 53 | 53 | `v2fly_icloud`:56, `metacubex_icloud`:53, `loyalsoldier_icloud`:53 |
| Apple | `Apple/iCloudPrivateRelay` | `non_ip` | ✅ 正常 | 5 | 5 | `v2fly_icloud_private_relay`:3, `metacubex_icloud_private_relay`:3, `+custom` |
| Apple | `Apple/AppleID` | `non_ip` | ✅ 正常 | 7 | 7 | `+custom` |
| Apple | `Apple/AppleIntelligence` | `non_ip` | ✅ 正常 | 6 | 6 | `v2fly_apple_ai`:5, `sukka_apple_ai`:5 |
| Apple | `Apple/AppleTV` | `non_ip` | ✅ 正常 | 8 | 8 | `v2fly_apple_tv`:8, `quixotic_apple_tv`:8 |
| Apple | `Apple/AppleCN` | `non_ip` | ✅ 正常 | 254 | 254 | `v2fly_apple_cn`:305, `metacubex_apple_cn`:165, `quixotic_apple_cn`:169 |
| Apple | `Apple/Apple` | `non_ip` | ✅ 正常 | 1426 | 1426 | `v2fly_apple`:1709, `metacubex_apple`:1669 |
| Direct | `Direct/ChinaDomain` | `non_ip` | ✅ 正常 | 108071 | 108118 | `loyalsoldier_direct`:108611, `quixotic_cn`:105983, `v2fly_cn`:8884 |
| Direct | `Direct/ChinaIP` | `ip` | ✅ 正常 | 5404 | 5407 | `loyalsoldier_cncidr`:5407, `metacubex_cn_ip`:5407, `sukka_china_ip`:3859 |
| Direct | `Direct/Private` | `non_ip` | ✅ 正常 | 132 | 132 | `loyalsoldier_private`:132, `v2fly_private`:132 |
| Direct | `Direct/PrivateIP` | `ip` | ✅ 正常 | 28 | 28 | `metacubex_private_ip`:28, `acl4ssr_lan_ip`:13 |
| Reject | `Reject/AdBlock` | `non_ip` | ✅ 正常 | 989 | 989 | `awavenue_ads`:1029, `anti_ad_surge`:107233 |
