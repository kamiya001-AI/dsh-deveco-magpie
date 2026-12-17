**简体中文** | [English](README.en.md)

# dsh-deveco-magpie

把 DevEco Code 的 OAuth token 解出来推进 [Magpie](https://github.com/yetone/magpie) 网关，让 `deveco-llm` 这一行不在
每 30 分钟过期后返回 401。

```bash
dsh plugin add dsh-deveco-magpie
```

> ## ⚠️ 使用前必读
>
> **本项目只搬运你自己已经登录的账号在本机产生的 token，不提供也不应被用于账号共享、代充、
> 转售或任何形式的多账号池。**
>
> DevEco Code 的使用受华为相应服务协议约束。本插件让第三方客户端复用该账号的模型额度，这一做法
> **是否符合你与华为之间的协议，需要你自己确认**。项目作者不对此作出任何保证，也不承担因使用本插件
> 导致的账号限制、服务中断或其他损失的责任。
>
> 请遵守：
>
> - 只在你本人拥有、且已正常登录 DevEco Code 的机器上使用；
> - 不把 token 分享给他人，不用于批量注册或轮换账号；
> - 收到来自上游的限流或告警时立即停止，不要试图绕过。
>
> 若你不接受以上任一条，请不要安装本插件。

## 它做什么

- **激活时同步一次**，之后每 5 分钟看一眼；token 没变就不重复推。
- **网关自己起**：激活时发现 3425 没应答，就在后台拉起 `magpie serve`（无控制台窗口），
  每 60 秒看一次，掉线自动重启。不需要再把 Magpie 塞进开机的启动项。
- **`deveco_token_status`**：只读。给出真正有效的剩余时间（取 deveco 代理的内存会话）、
  `auth.json` 里那颗还能不能解开、Magpie 端口通不通，以及网关的 PID 和模型数量。
- **`deveco_token_sync`**：立刻解封并推送，`force: true` 时跳过「没变就不推」的判断。
- **`magpie_gateway`**：看网关状态（`up`、PID、进程名、模型数、是谁起的），也能手动
  `start` / `stop`。

插件**不负责登录**。登录与 token 续签由 DevEco Code 或
[dsh-deveco-connect](https://github.com/liudengxing/dsh-deveco-connect) 的代理完成。

## 前置条件

- **DevEco Code** 已登录，或其 `opencode-deveco` 代理在跑（默认 `127.0.0.1:17128`）。
- **Magpie** 在 `PATH` 或探测得到的位置（`~/.magpie`、`%LOCALAPPDATA%\magpie` 等），
  且有一个供本插件写 key 的 provider 行（默认 `deveco-llm`）。

两者都不随包分发。没有这套环境的话，本插件没有可做的事。

## 路径

出厂 patch 不写死任何路径，包在哪台机器上都能装，靠下面的顺序探测：

| 设置 | 探测顺序 |
|---|---|
| `devecoRoot` | 配置值 → `DEVECO_HOME` → `DSH_DEVECO_ROOT` → profile patch 里 `dsh-deveco-connect` 行的路径 → `~/.deveco` → `~/.config/deveco` → `%APPDATA%\deveco` → `%LOCALAPPDATA%\deveco` → `%APPDATA%\Huawei\DevEcoStudio` → `~/Library/Application Support/deveco` |
| `magpieBin` | 配置值 → `MAGPIE_BIN` → `~/.magpie`、`%LOCALAPPDATA%\magpie`、`%APPDATA%\magpie`、`~/.local/bin`、`~/Library/Application Support/magpie`、`/opt/magpie`、`/usr/local/bin` 里的 `magpie.com`/`magpie` |

目录下能找到 `data/deveco` 才算命中。装在非常规位置时才需要在 patch 里写死路径。

| 键 | 默认 | 说明 |
|---|---|---|
| `devecoRoot` | `''`（探测） | DevEco Code 用户数据目录 |
| `magpieBin` | `''`（探测） | Magpie CLI 启动器 |
| `agentPort` | `17128` | deveco 代理端口 |
| `providerId` | `deveco-llm` | 要改 key 的 Magpie provider 行 |
| `minTokenGapSeconds` | `300` | 两次检查的最小间隔 |
| `syncOnStart` | `true` | 激活时是否先同步一次 |
| `autoStartGateway` | `true` | 网关没应答时是否由插件后台拉起 |
| `gatewayPort` | `3425` | Magpie 网关端口 |
| `gatewayStartTimeoutSeconds` | `20` | 拉起后等多久算失败 |

## 怎么读这两个数字

`fileMinutesLeft` 经常是**负数，这很正常**。`auth.json` 里存的是 DevEco Code 上次封存的副本，
寿命只有 30 分钟；真正在用的是代理通过自己的长效 JWT 续签出来的会话，所以判断能不能请求要看
`proxyMinutesLeft`。

## 边界

token 通过 stdin 传给 Magpie，不出现在命令行里；但它最终仍以明文存在 Magpie 自己的 provider 数据里，
那是网关的存储，不在本插件的控制范围内。本插件读取本机 DevEco 的密钥材料用于解封，不向外上传任何内容。

插件**不续签**，只搬运。DevEco Code 和代理都退出、长效 JWT 也失效之后，只能重新登录。

## 许可

MIT，见 [LICENSE](LICENSE)。软件按「现状」提供，不附带任何明示或默示担保。
