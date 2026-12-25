<img src="docs/icon.svg" width="112" alt="闩上的窗">

# 窗闩 SunLatch

通行密钥、加密备份、网页防护。几个项目都要用，只写一份，各自装固定版本。

| 模块 | 做什么 |
| --- | --- |
| `passkey` | 通行密钥的登记、登录、重新验证，管着题的发放和回收 |
| `proof` | 只做核对：给输入，回结果，不存东西。已经有自己登录系统的站点用它 |
| `totp` | 6 位动态验证码 |
| `once` | 短时间有效、只能取一次的随机数 |
| `snapshots` | 加密快照库：切块去重、核对、恢复、清理，带离线命令 |
| `limits` | 限频、连错锁定、封禁时长、按来源归并 IPv6 |
| `web` | 安全响应头、攻击探测、请求大小、真实地址 |
| `redact` | 日志打码 |

它不连数据库、不带页面、不读环境变量。表、接口、配置和操作记录都由使用它的项目自己管。

## 不能改的

改了旧数据就打不开，测试里有旧程序生成的样本把关。

- 备份：`PA1` 格式头、`pa-backup-v1` 派生标记、4 MB 切块、清单里已有的字段。
- 通行密钥：每个项目的 `rp_id` 和 `user_id` 定了就不换。

`limits` 的状态放在内存里，只适合单进程。`passkey` 的题默认也放内存。

## 通行密钥的选项

都不写就是最严的，行为和 1.0.0 一样。

| 选项 | 什么时候用 |
| --- | --- |
| `Site(origin=[…])` | 要认多个来源，例如子域名、安卓应用的签名来源 |
| `Passkeys(keep=…)` | 重启不能丢题，或跑多个进程。自己写 `put` 和 `take`，`take` 只能成功一次。这时 `seconds` 不起作用，过期由自己的存储负责 |
| `Passkeys(unlock=False)` | 要收没设 PIN 的安全钥匙。改用 `check()`，`unlocked` 是假时必须再验一样别的 |

`unlock=False` 时，钥匙可能没把密钥存在自己身上。这种钥匙不能直接点登录，要先知道是谁，再把登记过的编号从 `known` 传给 `start_check`。编号会发给浏览器，所以要先验过密码之类的再传。没有用真的安全钥匙试过，用之前要先试。

从 1.2.0 起要 `webauthn` 3.1 以上：更早的版本能登记 ES384 的钥匙，却核对不了它的签名。

## 只要核对那一步

自己存题、存密钥、记失败次数的站点用 `proof`，四个函数都没有副作用：

| 函数 | 做什么 |
| --- | --- |
| `add_options`、`check_options` | 生成交给浏览器的内容，返回（内容，题），题由站点存 |
| `check_add` | 核对登记，返回编号、公钥、使用次数、有没有解锁 |
| `check_use` | 核对登录或重新验证，返回新的使用次数、有没有解锁、设备带回来的用户编号 |

`must_unlock` 每次单独给。不通过一律抛 `Bad`，`kind` 是 `format`、`challenge`、`origin`、`rp_id`、`unlock`、`count`、`algorithm`、`signature` 之一，里面不带题、公钥和签名。签名由 `webauthn` 库核对，这里没有自己写签名算法。

四件事 `proof` 管不到，站点必须自己做，少一件就能被绕过：

1. 每道题只用一次：核对**之前**先作废，核对不过也不能再用。
2. 用 `credential["id"]` 去查公钥，并确认这把钥匙属于正在登录的那个账号。
3. 登记时，编号已经在别的账号名下就拒绝。
4. 把新次数存回去时锁住那一行，免得两个请求同时用同一把钥匙。

题短于 16 字节会抛 `ValueError`，那是站点写错了。

6 位码用 `totp.match(密钥, 码, 上次的格子, 现在的时间, window=1)`，通过返回这次的格子，不通过返回空。密钥空着、短于 10 字节或不是 base32 时抛 `ValueError`，那是站点的数据坏了，不能当成“码不对”放着不管。

## 发版

```bash
pip install -e '.[test]' && pytest
pip wheel --no-deps -w dist .
```

改 `pyproject.toml` 的版本号，保留后面的 `+muyang`。把 `dist/` 里的文件放进使用它的项目，依赖写成：

```text
--find-links vendor
sunlatch==1.0.0+muyang
```

公开的包仓库不收带 `+` 的版本号，以后就算有人用了同一个名字也不会装错。

## 离线恢复备份

```bash
python -m sunlatch.snapshots verify  --repo 备份目录
python -m sunlatch.snapshots list    --repo 备份目录 --key-file 密钥文件
python -m sunlatch.snapshots restore --repo 备份目录 --key-file 密钥文件 --to 空目录
```
