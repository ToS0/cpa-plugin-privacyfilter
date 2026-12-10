# 为什么有这个分支
[English](FORK.md) | 简体中文

本仓库是 [rheodev/cpa-plugin-privacyfilter](https://github.com/rheodev/cpa-plugin-privacyfilter) 的分支，后者是 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) 的隐私过滤插件。原版做的是脱敏：检测到的内容变成 `[EMAIL]`、`[SECRET]` 之类的标签，不再回来。这样值不会出现在线路上，但模型没法拿标签干活：它找不到一台只以 `[IP]` 出现的主机，围绕标签写出的工具调用也没法用。

本分支增加了第二种模式 `pseudonymize`。它在请求离开你的机器之前把机密值替换为同形状的稳定替身，并在客户端读到回答之前把原值放回去，流式与否都一样。模型拿着替身管理系统、改配置、写工具调用，就像拿着真实名称一样。`redact` 仍是默认值，行为与原版逐字节一致。

这些改动已作为 [pull request 7](https://github.com/rheodev/cpa-plugin-privacyfilter/pull/7) 提交给上游。合并之前，代码就在本分支。你现在看到的 `main` 分支就是该 pull request 的 `pseudonymize` 分支，外加本文件和 README 顶部的一句指引；其余一切见 [README](README.zh-CN.md)。

---


# 本分支新增了什么
本章所列全部属于 `mode: pseudonymize`。在 `mode: redact` 下，新增的键一个都不读取。


## 可还原的假名
- 假名出站，原值回来，完整回答和流式回答都一样。流按块还原：被拆在两个 delta 之间的假名会被暂扣，直到完整为止；暂扣的文本在块结束、消息结束和错误事件之前输出。
- 每种类型保持自己的形状：主机仍是主机名，域名以 `.invalid` 结尾，人名换成虚构的名字，地址仍是运营商级 NAT 段或固定 ULA 段里的地址，MAC 以 `02:` 开头，IBAN 能通过校验位。其他类型有邮箱、CIDR、UUID、十六进制 ID、SSH 指纹、序列号、路径段和不透明的密钥令牌。见[假名](README.zh-CN.md#假名)。
- 假名是推导出来的，不是随机的：对一个密钥文件和每个会话的盐做 HMAC，盐依次取自 Claude Code 的会话标识、`metadata.user_id` 和会话开头的哈希。同一个值在整个会话中得到同一个假名，因此提示缓存和 thinking 签名都不受影响。


## 检测
- 你自己的词条列表，写在 `terms` 或 `terms_file` 里，可以是字面值或正则表达式，优先于其他所有层。带引号、反斜杠或 shell 元字符的字面词条在加载时被拒绝。见[词条列表](README.zh-CN.md#词条列表)。
- `machine-ids.py` 用一台机器的标识填写列表。
- 不需要列表的结构模式：`ipv4`、`ipv6`、`cidr`、`mac`、`email`、`iban`、`uuid`、`hexid`、`fingerprint`、带标签的 `serial`，`url` 按需开启。每个都可以单独关闭，开关同样作用于原版检测。
- 路径层逐段替换目录：未知目录作为安全网一并替换，文件名只在其中命中词条时替换，无害的名称可以放进保留列表，另有针对扩展名、`%20` 和名称中空格的规则。见[路径与文件名](README.zh-CN.md#路径与文件名)。
- 原版检测作为最后一层运行。它的命中被扩展到完整的 token，跨多行的命中逐行替换，三条数字规则 `phone`、`id` 和 `bank_card` 可以逐一关闭。
- 可选的 betterleaks 层，需用构建标签编译。它的凭据验证会把找到的凭据发给其提供方，在所有构建中都被禁用。


## 覆盖范围
- 正向路径遍历请求体中的每个字符串，所用的排除列表按位置而不是按键名判断。与原版不同，它也覆盖工具调用的输入及其对象键，文件名和主机就写在那里。
- 只有发生变化的字符串会被重新编码；键的顺序和转义序列保持原样。
- thinking 块和工具名在两个方向上都不被触碰。


## 网络与地址
- 词条列表中的网络映射到前缀长度相同的假名网络，主机、网关和邻居之间的关系得以保留。
- 开启 `address_tags` 时，每个地址假名都带一个由波浪号和四位十六进制数组成的标记，只有带标记的写法才会被还原。列出的网络预留各自的假名网络，并在其中置换主机号，因此模型推算出的地址不会变成另一台主机，而是不对应任何主机；重建的映射表也会给每台主机原来的假名。
- 特殊地址，即回环、链路本地、组播和文档地址段，以及用 CIDR 完整写出的两个假名地址段，在每一层都保持不变。


## 暂停与重启之后的稳定性
- 人名词条按列表顺序预留各自的假名，因此映射表重建时两个人不会互换名字。
- 十六进制假名形状的 token 在正向路径上保持不变，因此会话从文件或抓包中引用的假名不会被第二次替换。
- 模型最先写出的内容在会话剩余部分保持明文。背后的记忆保存的是摘要而不是值，保留 30 天。


## 还原
- 假名在 token 边界处还原，也包括粘着后缀（如 `.bak`）的、全大写的、省掉了模型常丢的 `.invalid` 的，以及流式工具调用输入中位于 `\n` 之类 JSON 转义之后的。
- 在流中，紧挨着的假名、分布在多行 `data:` 上的事件，以及每个不是片段的事件，同样适用这些规则。
- 还原路径只查表，从不检测。它保证什么、排除什么，写在[还原契约](README.zh-CN.md#还原契约)里。


## 隔离与出错行为
- 盐和映射表绑定到调用方：宿主交出客户端凭据的哈希，因此另一个调用方发来的会话标识什么也还原不了。
- 认证之后的钩子在第一遍绑定到请求的映射表上再跑一遍，因此宿主或其他插件在两个钩子之间加入的文本得到同样的假名。
- `on_error: block` 或 `passthrough`。两个请求钩子从不向宿主报告错误，否则宿主会把请求体未经过滤地转发出去；插件尚未就绪时返回 503。
- 设置出错，例如缺少密钥文件或词条被拒，会让每个请求以状态 400 被拦下，而不是让代理在没有过滤器的情况下启动。
- 请求体上限 32 MiB；密钥文件必须只有属主可读。


## 可观测性
- 每个请求和每个回答各写一行日志，不含任何值：会话和请求以哈希前缀出现，另有按类型和按位置统计的替换数、保留不动的值，以及回答中没有映射行的假名形状 token，按插件对它们的了解分类。见[日志行](README.zh-CN.md#日志行)。
- 可选的明文审计日志，用于检查，以 0600 权限创建并轮转一次；已有文件若权限更宽，启动时会被收紧。
- [cpa-wiretap](https://github.com/ToS0/cpa-wiretap) 是一个独立的插件加应用，排在本过滤器之后，记录提供商实际收到的每个请求，按会话实时显示，并以颜色标出它能识别的假名。它在运行期间打开审计日志，并据此列出哪些原值被替换成了哪些假名。

![cpa-wiretap 显示提供商实际收到的请求，Bash 调用中的假名以颜色标出](https://raw.githubusercontent.com/ToS0/cpa-wiretap/main/docs/screenshot.png)


## 插件周边
- `build/build.sh` 在 Podman 下的 `golang:1.26-bookworm` 容器里构建，因此无论构建机的 glibc 版本如何，结果都能在 CLIProxyAPI 的 `debian:bookworm-slim` 镜像中加载。
- `internal/testlab` 下的测试实验室，包括危害测试，以及每个发现及其修复的记录。

---


# 保持不变的部分
- `mode: redact` 是默认值，行为与原版逐字节一致，使用同一个库 [rheodev/privacy-filter](https://github.com/rheodev/privacy-filter)、同样的 Gitleaks 规则以及同样的 `replacement` 和 `replacement_labels` 键。为原版写的配置无需修改即可使用。
- 插件名 `privacyfilter`、模块路径、配置块 `plugins.configs.privacyfilter`，以及原版的 `gitleaks_toml`、`skip_models` 和 `skip_formats` 键。
- 插件 schema 版本 3，基于 CLIProxyAPI SDK v7.2.149 构建。

---


# 切换之前
这些限制决定本分支是否适合你的环境；完整列表见[已知限制](README.zh-CN.md#已知限制)。

- 还原路径只处理 Anthropic Messages 格式，也就是 Claude Code 使用的格式。其他格式的回答会带着假名到达；可以把这些格式列入 `skip_formats`，那样它们完全不经过滤，或者接受回答里的假名。如果你的客户端大多不是 Claude Code，原版的 `redact` 更合适。
- 模型无法用假名计算。它推算出的地址、按同样形状编造的名字、被它缩短的假名都不在映射表里，会原样到达客户端。
- 路径层默认关闭。在你的环境里确认流式还原正常之后再开启。

---


# 状态
Pull request 7 处于打开状态。审查要求修改；修改已在分支中，下一轮审查尚未进行。是否合并、以何种形式合并，由维护者决定。本分支自 2026 年 10 月起在日常使用中运行，搭配 Claude Code 和 CLIProxyAPI，目前为 8.0.77 版。测试实验室和日常使用中的每个发现及其修复都记录在 [BEFUNDE.md](internal/testlab/BEFUNDE.md)（德语）中。

---


# 获取
本分支不发布二进制文件。请从本仓库构建共享库；README 中的构建说明克隆的是原版，而原版没有 `pseudonymize` 模式。需要 Go 1.26 或更高版本，并启用 CGO：

```bash
git clone https://github.com/ToS0/cpa-plugin-privacyfilter.git
cd cpa-plugin-privacyfilter
make build
```

如果 CLIProxyAPI 运行在 `debian:bookworm-slim` 镜像中，`build/build.sh <version>` 会在 Podman 下的匹配容器里构建，并把库和 `machine-ids.py` 写到 `dist/`。之后按[安装](README.zh-CN.md#安装)和[检查清单](README.zh-CN.md#检查清单)操作；[告诉模型](README.zh-CN.md#告诉模型)里有放进项目说明文件的那段话。
