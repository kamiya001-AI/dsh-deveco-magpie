[English](README.md) | **简体中文**

# dsh-deveco-magpie

Unwraps the DevEco Code OAuth token and pushes it into the [Magpie](https://github.com/yetone/magpie) gateway, so the
`deveco-llm` provider keeps answering instead of failing with 401 every 30 minutes.

```bash
dsh plugin add dsh-deveco-magpie
```

> ## ⚠️ Read before use
>
> **This project only moves a token that your own signed-in account produced on your own machine. It is
> not for account sharing, proxy billing, resale, or any kind of multi-account pool.**
>
> Use of DevEco Code is governed by Huawei's service terms. This plugin lets a third-party client reuse
> that account's model quota, and **whether that is permitted under your agreement with Huawei is
> something you have to determine yourself**. The author makes no guarantee and accepts no liability for
> account restrictions, service interruption, or other loss arising from its use.
>
> Please:
>
> - use it only on machines you own where DevEco Code is legitimately signed in;
> - never share the token, and never use it for bulk registration or account rotation;
> - stop immediately when upstream throttles or flags you, and do not try to work around it.
>
> If you disagree with any of the above, do not install this plugin.

## What it does

- **Syncs once on activation**, then re-checks every 5 minutes and pushes only when the token changed.
- **`deveco_token_status`** — read-only. Reports the lifetime the deveco proxy is actually serving,
  whether the sealed token in `auth.json` still unwraps, and whether Magpie answers.
- **`deveco_token_sync`** — unwrap now and push; `force: true` skips the "unchanged" check.

The plugin **does not sign in**. Sign-in and renewal belong to DevEco Code or to the proxy shipped with
[dsh-deveco-connect](https://github.com/liudengxing/dsh-deveco-connect).

## Requirements

- **DevEco Code** signed in, or its `opencode-deveco` proxy running (`127.0.0.1:17128` by default).
- **Magpie** on `PATH` or in a probed location (`~/.magpie`, `%LOCALAPPDATA%\magpie`, …), with a provider
  row for the token (default `deveco-llm`).

Neither is bundled. If you do not run this stack, the plugin has nothing to do.

## Paths

The shipped patch pins nothing, so the same package installs anywhere:

| Setting | Probe order |
|---|---|
| `devecoRoot` | config value → `DEVECO_HOME` → `DSH_DEVECO_ROOT` → the `dsh-deveco-connect` row in your profile patch → `~/.deveco` → `~/.config/deveco` → `%APPDATA%\deveco` → `%LOCALAPPDATA%\deveco` → `%APPDATA%\Huawei\DevEcoStudio` → `~/Library/Application Support/deveco` |
| `magpieBin` | config value → `MAGPIE_BIN` → `magpie.com`/`magpie` in `~/.magpie`, `%LOCALAPPDATA%\magpie`, `%APPDATA%\magpie`, `~/.local/bin`, `~/Library/Application Support/magpie`, `/opt/magpie`, `/usr/local/bin` |

A directory counts only when it holds `data/deveco`. Pin a path in the patch only when your install lives
somewhere unusual.

| Key | Default | Meaning |
|---|---|---|
| `devecoRoot` | `''` (probe) | DevEco Code user-data directory |
| `magpieBin` | `''` (probe) | Magpie launcher |
| `agentPort` | `17128` | deveco proxy port |
| `providerId` | `deveco-llm` | Magpie provider row whose key changes |
| `minTokenGapSeconds` | `300` | minimum gap between checks |
| `syncOnStart` | `true` | sync once at activation |

## Reading the numbers

`fileMinutesLeft` is often **negative and that is fine**. `auth.json` holds the token DevEco Code last
sealed, which lives 30 minutes; the deveco proxy renews through its own long-lived JWT and serves a token
sealed nowhere, so `proxyMinutesLeft` is the one that tells you whether requests will work.

## Scope

The token reaches Magpie over stdin and never appears on a command line, but it is still stored in clear
in Magpie's own provider data — that is the gateway's storage, outside this plugin. The plugin reads local
DevEco key material to unwrap the token and uploads nothing.

The plugin **does not renew**; it only moves. Once DevEco Code and the proxy are both gone and the
long-lived JWT has expired, only a fresh sign-in helps.

## License

MIT, see [LICENSE](LICENSE). Provided "as is", without warranty of any kind.
