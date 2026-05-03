# WeChat Contact PDF Export 方法说明

这份文档记录本次导出联系人 `lik`，微信号 `wxid_9hgyvziqrycb12`，聊天记录中 PDF 文件的方法。配套脚本是：

```text
Z:\xwechat_files\wechat_contact_pdf_export.py
```

## 原理

新版微信 4.x 的聊天数据库位于账号目录下的 `db_storage`，例如：

```text
Z:\xwechat_files\Teddy_Hsiung80_3bec\db_storage
```

这些 `.db` 不是普通 SQLite，需要 SQLCipher raw key 才能读取。新版微信不是一个全局 key，而是每个数据库对应一段 raw key：

```text
x'<64位hex key><32位hex salt>'
```

脚本的 `scan-keys` 会从正在运行的 `Weixin.exe` 内存里扫描这种 raw key 字符串，再用数据库文件头前 16 字节 salt 匹配到具体 `.db`，保存为本地 JSON。导出时脚本用 `sqlcipher3` 直接打开加密库，不需要生成明文数据库。

目标联系人聊天表名按下面规则定位：

```text
Msg_<md5(wxid)>
```

本次联系人：

```text
wxid_9hgyvziqrycb12
md5 = d3d4175352cb721afeb0fb7e6b7a4480
```

脚本会读取 `message/message_0.db` 到 `message/message_9.db` 中的 `Msg_d3d4175352cb721afeb0fb7e6b7a4480` 表，解析 `message_content` 和 `compress_content`。部分消息内容是 zstd 压缩 XML，脚本会先解压，再筛选 `<type>6</type>` 且扩展名为 PDF 的文件消息。

本地文件定位来源有三类：

```text
1. 当前账号按联系人 md5 存放的附件目录：
   Z:\xwechat_files\Teddy_Hsiung80_3bec\msg\attach\d3d4175352cb721afeb0fb7e6b7a4480

2. 当前账号按月份存放的文件目录：
   Z:\xwechat_files\Teddy_Hsiung80_3bec\msg\file

3. 既有扫描缓存中的旧版/其他微信文件目录：
   Z:\xwechat_files\.wechat_scan_cache.json
```

脚本按“文件消息标题 + 消息月份前后一个月”匹配本地 PDF。对于非通用文件名，允许少量同名 fallback；`合同.pdf` 这种通用名只按月份匹配，避免误拷。

## 环境依赖

建议使用已有的 Python 3.10，因为当前机器的 `sqlcipher3`、`Cryptodome`、`pymem` 等依赖在这套环境里：

```powershell
& "C:\Program Files\Python310\python.exe" -c "import sys; print(sys.executable)"
```

需要的模块：

```powershell
& "C:\Program Files\Python310\python.exe" -m pip install psutil zstandard sqlcipher3-binary
```

本次机器上已经能导入 `sqlcipher3` 和 `zstandard`。

## 使用方法

### 1. 扫描数据库 raw keys

保持微信正在运行，然后执行：

```powershell
& "C:\Program Files\Python310\python.exe" Z:\xwechat_files\wechat_contact_pdf_export.py scan-keys `
  --base Z:\xwechat_files `
  --accounts Teddy_Hsiung80_3bec teddy_hsiung_7bd9 `
  --output all_weixin4_raw_keys.json
```

输出文件：

```text
Z:\xwechat_files\all_weixin4_raw_keys.json
```

说明：

- 这个 JSON 只保存在本机。
- 不要把 key JSON 发给别人。
- 如果微信关闭或重启后 key 扫不到，先打开目标账号的微信窗口，再重新运行。
- 扫描可能需要几分钟。

### 2. 导出目标联系人 PDF

```powershell
& "C:\Program Files\Python310\python.exe" Z:\xwechat_files\wechat_contact_pdf_export.py export `
  --base Z:\xwechat_files `
  --account Teddy_Hsiung80_3bec `
  --target-wxid wxid_9hgyvziqrycb12 `
  --contact lik `
  --key-json all_weixin4_raw_keys.json `
  --cache-json .wechat_scan_cache.json `
  --output lik_wxid_9hgyvziqrycb12_PDF_export_complete `
  --overwrite
```

输出目录：

```text
Z:\xwechat_files\lik_wxid_9hgyvziqrycb12_PDF_export_complete
```

主要文件：

```text
pdf_files\                 按月份分目录保存导出的 PDF
manifest.csv               成功导出的文件清单
missing_pdf_messages.csv   消息里提到 PDF、但本地未定位到文件的审计清单
summary.json               导出统计摘要
```

### 3. 校验导出结果

```powershell
& "C:\Program Files\Python310\python.exe" Z:\xwechat_files\wechat_contact_pdf_export.py verify `
  --output Z:\xwechat_files\lik_wxid_9hgyvziqrycb12_PDF_export_complete
```

本次导出结果：

```text
导出 PDF：548 个
manifest.csv：548 行
PDF 文件头异常：0 个
```

## 本次导出的统计

本次最终目录是：

```text
Z:\xwechat_files\lik_wxid_9hgyvziqrycb12_PDF_export_complete
```

统计如下：

```text
聊天 PDF 文件消息行数：744
唯一 PDF 标题数：508
成功定位并导出 PDF：548
未定位本地文件的消息行：191
```

来源分布：

```text
msg_file           413
scan_cache_match    65
msg_file_fallback   18
attach              52
```

## 为什么会有 missing_pdf_messages.csv

`missing_pdf_messages.csv` 不代表脚本失败，它记录的是数据库消息里确实出现过 PDF 文件消息，但当前本地目录中没有找到可复制的 PDF 文件。常见原因：

```text
1. 微信消息中只是引用了以前的文件，当前本地缓存已不存在。
2. 文件从未下载到本机。
3. 旧版微信迁移后文件目录丢失。
4. 文件名太通用，例如 合同.pdf，脚本为避免误匹配没有跨月份乱拷。
```

如果要继续补齐这些文件，可以打开微信对应聊天记录，手动点开/下载缺失文件，再重新运行导出命令。

## 换联系人导出

替换 `--target-wxid` 和 `--contact` 即可：

```powershell
& "C:\Program Files\Python310\python.exe" Z:\xwechat_files\wechat_contact_pdf_export.py export `
  --base Z:\xwechat_files `
  --account Teddy_Hsiung80_3bec `
  --target-wxid 目标wxid `
  --contact 联系人备注 `
  --key-json all_weixin4_raw_keys.json `
  --output 联系人_PDF_export `
  --overwrite
```

如果 key JSON 已经过期或缺少目标账号数据库，先重新执行 `scan-keys`。
