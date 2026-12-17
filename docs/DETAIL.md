# DevEco 令牌桥

Magpie 网关前面的 `deveco-llm` 行把 DevEco 的 access token 当作 API key。DevEco Code 把
token 用 AES-256-GCM 封在 `auth.json` 里，Magpie 读不到，token 一过期（签发后 30 分钟）
所有走这条线的请求就 401。这个插件负责把那颗被封住的 token 解出来，推进 Magpie。

## 它做什么

- **激活时同步一次**，之后每 5 分钟看一眼；token 没变就不重复推（`minTokenGapSeconds`）。
- **网关随需启动**：激活时先探 `127.0.0.1:3425/v1/models`，没应答就
  `spawn(magpie.com, ['serve'], { detached: true, windowsHide: true, stdio: 'ignore' })`
  在后台拉起，轮询到应答为止；此后每 60 秒复查一次，掉线自动重启。这套动作取代了把
  Magpie 写进 `HKCU\...\Run` 的做法——不再有开机时弹出来的那个黑窗口。
- **`deveco_token_status`**：只读。给出真正的剩余时间（取 deveco 常驻代理 `/v2/status`
  的内存会话）、`auth.json` 里那颗还能不能解开、Magpie 端口通不通，以及网关 PID、
  是谁起的、`/v1/models` 里有几个模型。
- **`deveco_token_sync`**：立刻解封并推送，`force: true` 时跳过「没变就不推」的判断。
- **`magpie_gateway`**：`status`（默认，只读）/ `start` / `stop`。`stop` 只在你显式要求时
  杀监听端口的进程，看门狗不会自己停它。

## 为什么存活时间看代理而不是看文件

`auth.json` 的 `expires` 是 DevEco Code 上次刷新时写下的，封存 token 的寿命只有 30 分钟，
文件常常早就过期了。真正的凭证在 deveco 常驻代理（`127.0.0.1:17128`）的内存会话里，它拿
盘上的长效 JWT 自己续签，所以 `deveco_token_status` 的 `proxyMinutesLeft` 才是可信的。
`fileMinutesLeft` 只是「文件里那颗还剩多久」，负数很正常。

## 解封路径

```
config/deveco/keys/<kekId>.bin        KEK（32 字节）
config/deveco/token.dek               encryptedDek/iv/authTag → DEK
data/deveco/auth.json  deveco.access  ciphertext/iv/authTag → access token
```

两段都是 AES-256-GCM，字段名不同：`token.dek` 的密文叫 `encryptedDek`，token 的密文叫
`ciphertext`。任何一段 tag 校验失败都会明确报「cannot authenticate the record with the
current key」。

## 配置

| 键 | 默认 | 说明 |
|---|---|---|
| `devecoRoot` | `''`（自动探测） | DevEco Code 的用户数据目录 |
| `magpieBin` | `''`（自动探测） | Magpie CLI 启动器 |
| `agentPort` | `17128` | deveco 代理端口 |
| `providerId` | `deveco-llm` | 要改 key 的 provider 行 |
| `autoStartGateway` | `true` | 网关没应答时是否由插件后台拉起 |
| `gatewayPort` | `3425` | Magpie 网关端口 |
| `gatewayStartTimeoutSeconds` | `20` | 拉起后等多久算失败 |
| `minTokenGapSeconds` | `300` | 两次检查的最小间隔 |
| `syncOnStart` | `true` | 激活时是否先同步一次 |

路径留空就按下面的顺序探测，所以同一个包在任何机器上都能装：

- `devecoRoot`：配置值 → 环境变量 `DEVECO_HOME` → 本插件自己的环境变量 `DSH_DEVECO_ROOT` →
  同机 `dsh-deveco-connect` 在 profile patch 里记的 `devecoRoot` → `~/.deveco` →
  `~/.config/deveco` → `%APPDATA%\deveco` → `%LOCALAPPDATA%\deveco` →
  `%APPDATA%\Huawei\DevEcoStudio` → `~/Library/Application Support/deveco`。
  目录下能找到 `data/deveco` 才算命中，探测不到就落到第一个候选并明确报 ENOENT。
- `magpieBin`：配置值 → 环境变量 `MAGPIE_BIN` → `~/.magpie`、`%LOCALAPPDATA%\magpie`、
  `%APPDATA%\magpie`、`~/.local/bin`、`~/Library/Application Support/magpie`、`/opt/magpie`、
  `/usr/local/bin` 里的 `magpie.com`（Windows）或 `magpie`。Windows 下先找 `.com` 而不是
  `.cmd`：`.com` 是原生控制台入口，参数原样透传。

装在非常规位置时才需要在 `cordis.patch.yml` 里写死路径。

## 合规边界

这一节不是法律意见，但下面每一条都值得在安装前想清楚。

**风险来自使用场景，不是代码。** 本插件本身只做两件本机动作：读你机器上 DevEco 的密钥材料解封
token、把它写进你机器上的 Magpie。它不联网、不收集、不上传。但两个动作合起来的效果是——让一个
非官方客户端复用华为账号的模型额度，这正好是下游服务条款通常限制的那类用法。

1. **华为用户协议与账号限制。** DevEco Code 的登录态受华为相应协议约束，把 token 搬到第三方客户端
   是否被允许，由该协议界定，本插件不做判断。实际影响主要是账号被限流或停用；代理代码里出现过
   `ModelServiceRateLimit` 这类错误，说明上游有识别非官方客户端的手段。
2. **不要做账号池。** 只搬运本人已登录账号的 token。多账号轮换、代充、把额度转供给他人，性质就变了，
   而且会让下面几条风险成倍放大。
3. **加密封装格式的公开。** 本文档与源码描述了 DevEco 本地 token 的封装格式（KEK → DEK →
   密文）。描述一个私有格式本身不侵权，但如果被认定为规避技术保护措施，性质会不一样。写清格式是
   为了可维护——不写，下一个人只能靠逆向重来一遍。
4. **开源许可。** 本插件与 DevEco 之间只有「读本地文件」这一层关系，不包含、不调用华为的任何代码，
   以 MIT 发布没有问题。上游若变更封装格式，插件会失效——这是预期内的，不做对抗。
5. **许可证不能替你开脱。** MIT 的免责条款覆盖的是软件缺陷造成的损失；若文档本身在鼓励违反协议，
   免责声明可能被判无效。所以本项目的立场写在 README 顶部：自己判断、自己承担。

如果你要二次分发或商用，建议先去读一遍你与华为之间的协议原文，而不是以本文为准。

## 限制

- token 通过 `magpie provider key <id> -` 走 stdin 传入，不落到命令行；但它最终还是明文存在
  Magpie 的 `data/providers.json` 里——那是网关自己的存储，不在本插件控制范围内。
- 插件只搬 token，**不负责续签**。DevEco Code 或 deveco 代理都退出、长效 JWT 也失效之后，
  只能重新登录；这时 `auth.json` 解出来的或是过期的、或是根本没有。
- 推送成功不等于能用。确认链路要跑一次真实的对话请求或 `magpie provider test <id>`。

## 自检

```bash
node selftest.mjs   # 只解封并打印元数据（长度、尾四位、过期时间），不打印 token 本身
```
