<img src="docs/icon.svg" width="112" alt="闩上的窗">

# 窗闩 SunLatch

[![版本](https://img.shields.io/badge/%E7%89%88%E6%9C%AC-1.2.2-blue)](https://github.com/eavekit/sunlatch/releases/latest)
[![Python](https://img.shields.io/badge/Python-%E2%89%A5%203.12-blue)](https://www.python.org/downloads/)
[![cryptography](https://img.shields.io/badge/cryptography-%E2%89%A5%2043-blue)](https://pypi.org/project/cryptography/)
[![webauthn](https://img.shields.io/badge/webauthn-%E2%89%A5%203.1-blue)](https://pypi.org/project/webauthn/)

通行密钥、加密备份和网页防护的公共库，由多个项目共用，各项目安装固定版本。

## 做什么

| 模块 | 功能 |
| --- | --- |
| `passkey` | 通行密钥的登记、登录和重新验证，管理质询的生成和作废 |
| `proof` | 只进行验证：根据输入返回结果，不保存数据，供已有登录系统的站点使用 |
| `totp` | 6 位动态验证码 |
| `once` | 短时间有效、只能取用一次的随机数 |
| `snapshots` | 加密快照库：分块去重、核对、恢复、清理，包含离线命令 |
| `limits` | 限频、连续失败锁定、封禁时长、按来源合并 IPv6 |
| `web` | 安全响应头、攻击探测识别、请求大小限制、真实地址 |
| `redact` | 日志脱敏 |

不连接数据库，不包含页面，不读取环境变量。数据表、接口、配置和操作日志由使用它的项目管理。

## 安装

将安装包放入项目的 `vendor/`，依赖写成：

```text
--find-links vendor
sunlatch==1.2.2+muyang
```

公开的包仓库不接受带有 `+` 的版本号，因此不会误装同名的包。

1.2.0 起需要 `webauthn` 3.1 以上：更早的版本可以登记 ES384 密钥，但无法验证其签名。

## 兼容性要求

以下内容修改后无法读取旧数据，测试使用旧程序生成的样本进行检查：

- 备份：`PA1` 格式头、`pa-backup-v1` 派生标记、4 MB 分块、清单中已有的字段。
- 通行密钥：每个项目的 `rp_id` 和 `user_id` 确定后不能更换。

`limits` 的状态保存在内存中，只适合单进程。`passkey` 的质询默认也保存在内存中。

## 通行密钥选项

不设置任何选项时最严格，行为与 1.0.0 相同。

| 选项 | 使用场景 |
| --- | --- |
| `Site(origin=[…])` | 需要接受多个来源，例如子域名和安卓应用的签名来源 |
| `Passkeys(keep=…)` | 重启后需要保留质询，或运行多个进程。自行实现 `put` 和 `take`，`take` 只能成功一次。此时 `seconds` 不生效，由自己的存储处理过期 |
| `Passkeys(unlock=False)` | 需要接受没有设置 PIN 的安全密钥。改用 `check()`，`unlocked` 为假时必须再验证另一种方式 |

`unlock=False` 时，安全密钥可能没有在设备上保存密钥，因此不能直接登录，需要先确定用户，再将已登记的编号通过 `known` 传给 `start_check`。编号会发送给浏览器，需要先验证密码等信息再传入。该选项没有使用真实的安全密钥测试过，使用前需要先测试。

## 只使用验证功能

自行保存质询、密钥和失败次数的站点使用 `proof`，四个函数都没有副作用：

| 函数 | 作用 |
| --- | --- |
| `add_options`、`check_options` | 生成发送给浏览器的内容，返回（内容，质询），质询由站点保存 |
| `check_add` | 验证登记，返回编号、公钥、使用次数和是否已解锁 |
| `check_use` | 验证登录或重新验证，返回新的使用次数、是否已解锁和设备返回的用户编号 |

`must_unlock` 每次单独传入。验证失败时一律抛出 `Bad`，`kind` 为 `format`、`challenge`、`origin`、`rp_id`、`unlock`、`count`、`algorithm`、`signature` 之一，不包含质询、公钥和签名。签名由 `webauthn` 库验证，本库没有自行实现签名算法。

以下四项 `proof` 无法处理，必须由站点完成，缺少任何一项都可能被绕过：

1. 每个质询只使用一次：在验证**之前**作废，验证失败后也不能再次使用。
2. 使用 `credential["id"]` 查询公钥，并确认该密钥属于正在登录的账号。
3. 登记时，编号已属于其他账号的，拒绝登记。
4. 保存新的使用次数时锁定该行，避免两个请求同时使用同一个密钥。

质询短于 16 字节时抛出 `ValueError`，表示站点代码有误。

6 位动态验证码使用 `totp.match(密钥, 码, 上次的格子, 现在的时间, window=1)`，通过时返回本次的时间格，不通过时返回空。密钥为空、短于 10 字节或不是 base32 时抛出 `ValueError`，表示站点的数据已损坏，不能视为验证码错误。

## 离线恢复备份

```bash
python -m sunlatch.snapshots verify  --repo 备份目录
python -m sunlatch.snapshots list    --repo 备份目录 --key-file 密钥文件
python -m sunlatch.snapshots restore --repo 备份目录 --key-file 密钥文件 --to 空目录
```

## 升级记录

各版本的更新内容、升级方法和能否回退，见 [CHANGELOG.md](CHANGELOG.md)。

## 开发

```bash
pip install -e '.[test]' && pytest
pip wheel --no-deps -w dist .
```

发版时修改 `pyproject.toml` 中的版本号，保留末尾的 `+muyang`，并在 `CHANGELOG.md` 中添加该版本。将 `dist/` 中的安装包放入使用它的项目。

## 许可证

[Apache-2.0](LICENSE)
