# Free V2Ray subscriptions (auto-updated)

Built by GitHub Actions about every 45 minutes. After the first run, open **LINKS.md**:
it lists every subscription URL (`raw.githubusercontent.com/...`) with the number of configs.

* `protocols/` vless, trojan, ss
* `countries/NL.txt`, `FI`, `DE`, `US`, `NO` and `countries/NL/vless.txt` ...
* `top100.txt` fastest 100 overall, `all/all.txt` everything
* big lists are split: `NL.txt`, `NL_2.txt`, `NL_3.txt` (300 configs each)
* every file also exists as `*_base64.txt`

Sources: `sources.txt` (GitHub feeds) and `telegram_channels.txt` (public channels, `t.me/s/NAME`).
Each config is tested through Xray-core on the runner (2 rounds, all must pass); the country is the real
exit country seen by Cloudflare. "Healthy" = works from the GitHub runner, not necessarily from your ISP.

Setup: Settings -> Actions -> General -> Workflow permissions -> Read and write.
Then Actions -> update-subs -> Run workflow.
