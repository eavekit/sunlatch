# guardkit

通行密钥、加密备份、网页防护。几个项目都要用，只写一份，各自装固定版本。

| 模块 | 做什么 |
| --- | --- |
| `passkey` | 通行密钥的登记、登录、重新验证 |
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

`passkey` 和 `limits` 的状态放在内存里，只适合单进程。

## 发版

```bash
pip install -e '.[test]' && pytest
pip wheel --no-deps -w dist .
```

改 `pyproject.toml` 的版本号，保留后面的 `+muyang`。把 `dist/` 里的文件放进使用它的项目，依赖写成：

```text
--find-links vendor
muyangplus-guardkit==1.0.0+muyang
```

公开的包仓库不收带 `+` 的版本号，所以装不到别人的同名包。

## 离线恢复备份

```bash
python -m guardkit.snapshots verify  --repo 备份目录
python -m guardkit.snapshots list    --repo 备份目录 --key-file 密钥文件
python -m guardkit.snapshots restore --repo 备份目录 --key-file 密钥文件 --to 空目录
```
