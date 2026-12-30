# Round 2 实证核验与变更记录（pkg-08e82c8d）

本文档记录二轮复核（联合 GPT-6.3-Astra 独立只读审计 + 官方静态语法与外部材料实证核验）中确认的客观依据、实际改动与边界说明。

## 一、从 `fofa.info` 生产前端提取的官方语法实证

以下规则直接提取自 `fofa.info` 生产静态资源（`_nuxt/Czklgy84.js` 语法定义表与 `_nuxt/CwmVh9Vg.js` 中文官方词条），而非依赖二手博客推断：

1. **空值与非空运算符官方定义**（覆盖 `M037`、`M076`、`M081`、`M086`）：
   - `equal`：`匹配，=""时，可查询不存在字段或者值为空的情况。`
   - `fullEqual`：`完全匹配，==""时，可查询存在且值为空的情况。`
   - `notEqual`：`不匹配，!=""时，可查询值不为空的情况。`
   - `fuzzy`：`模糊匹配，使用*或者?进行搜索。`
2. **资产类型与字段分组定义**（覆盖 `M005`、`M028`、`M046`、`M027`、`M029`、`M055`）：
   - `type="subdomain"`：`筛选资产类型，subdomain(网站）和service（协议）资产`，页面分组显式标注 `网站类（type=subdomain）`。
   - `header` 归属网站类（`从http头中搜索资产`）；`banner` 归属协议类（`协议数据原始响应`）。
3. **证书布尔字段与序列号格式**（覆盖 `M033`、`M043`、`M047`、`M048`、`M064`、`M074`、`M082`、`M100`）：
   - `cert.is_equal`：`筛选证书颁发者和持有者是否匹配`（`M047` 为 `cert.is_equal=false`）。
   - `cert.is_match`：`证书和域名是否匹配；true匹配、false不匹配`（`M048` 为 `cert.is_match=false`，`M082` 为 `cert.is_match=true`）。
   - `cert.is_expired`：`证书是否过期；true过期、false未过期`（`M033`/`M043` 为 `cert.is_expired=false`）。
   - `cert.is_valid`：`验证证书是否有效，true有效，false无效`。
   - `cert.sn`：官方示例 `cert.sn="356078156165546797850343536942784588840297"` 为**十进制**字符串（`M100` 十六进制 `63:BD:83:71:62:14:83:6E:F8:00:75:35:61:61:EB:06` 对应十进制 `132577581667764526475870473477991557894`）。
   - `tls.version`：官方示例 `tls.version="TLS 1.3"`。
4. **官方产品规则与 166 项官方目录分类核验**（对照 2026-12-26 官方 `fofa.info/library` 快照与官方产品名）：
   - 官方分类确认：`邮件系统`（ID `10545`）、`WAF`（ID `10529`）、`Web中间件`（ID `10609`，注：`M025` 题干描述为广义中间层软件，保留 `category="中间件"`）。
   - 官方规则名确认：`app="APACHE-HTTP_Server"`、`app="HIKVISION-视频监控"`、`app="WordPress"`、`app="Grafana"`、`app="HFS"`（题库 `M089` 自身亦使用 `app="HFS"`）。

## 二、外部材料实测提取记录（`M096` / `M097` / `M100`）

- **`M096-S001`**：直接抓取 `https://www.jenkins.io/doc/book/security/services/` 的 `TCP Agent Listener Port` 一节，示例诊断响应为：
  ```text
  Jenkins-Agent-Protocols: JNLP4-connect, Ping
  Jenkins-Version: 2.289
  Jenkins-Session: b4783dfa
  Client: 172.17.0.1
  Server: 172.17.0.3
  Remoting-Minimum-Version: 3.14
  ```
  以产品名称（`Jenkins`）或 `Remoting` 开头的 4 个字段名：`Jenkins-Agent-Protocols`、`Jenkins-Version`、`Jenkins-Session`、`Remoting-Minimum-Version`。
- **`M097-S001`**：直接抓取 `https://octodex.github.com/` 页面，定位 `<link rel="icon" type="image/x-icon" href="/favicon.ico">`，下载 `https://octodex.github.com/favicon.ico`（6,518 字节），按 FOFA 标准 `mmh3_32(base64.encodebytes(raw))` 计算得 `icon_hash="-1493334710"`。
- **`M100-S001`**：`int("63BD83716214836EF80075356161EB06", 16) == 132577581667764526475870473477991557894`。

## 三、二轮实际修改清单（4 题）

| 题号 | 一轮答卷 | 二轮答卷 | 修改依据 |
|---|---|---|---|
| `M042-S003` | `cert.subject.cn*="*example.com*" \|\| cert.domain="example.com"` | `cert.subject.cn*="*example.com" \|\| cert.domain="example.com"` | 去掉末尾通配符 `*`，避免误命中 `example.com.evil.org`（注：`*example.com` 仍属前缀通配，无法按点号边界排除 `badexample.com`，保留为已知 P1 边界）。 |
| `M052-S002` | `host=".io" && app="WordPress"` | `domain*="*.io" && app="WordPress"` | 改为根域后缀锚定匹配，消除 `host=".io"` 包含匹配误命中 `.io.cn` 等问题，并兼容 HTTPS/非标端口（与 `M076` `domain*="*.cn"` 保持一致）。 |
| `M072-S008` | `host=".edu.ar" && (port="80" \|\| port="443") && server!="nginx" && product!="NGINX" && category!="WAF"` | `domain*="*.edu.ar" && (port="80" \|\| port="443") && server!="nginx" && category!="WAF"` | 改为根域后缀锚定匹配；移除与 `server!="nginx"` 叠放的冗余 `product!="NGINX"`，保留 `server!="nginx"` 与官方分类 `category!="WAF"` 并同步分片备注。 |
| `M099-S001` | `server="Apache/2.4.49"` | `app="APACHE-HTTP_Server"` | 原题明确询问“CVE-2021-41773 对应的产品”而非单一响应头版本；采用 FOFA/Goby 官方产品规则名 `APACHE-HTTP_Server`。 |

## 四、经复核决定保留原答案的关键项

- `M037` / `M076` / `M081` / `M086`：已通过 `fofa.info` 生产词条确认 `==""` / `!=""` 均为官方标准空值与非空语法，保持不变。
- `M046` / `M055` / `M067` / `M069` / `M071` / `M088`：全题库大陆排除港澳台（`region!="HK" && region!="MO" && region!="TW"`）与 `region="HK"`/`region="TW"` 口径一致，保持不变。
- `M082-S001`：原题精确至秒（`18:17:49`），保留完整时间区间与 `cert.is_match=true && cert.is_valid=true`。

## 五、客观边界

本仓库内所有校验均为离线结构校验与基于 FOFA 官方语法定义的静态审计，**未连接真实 FOFA 在线查询引擎执行实网结果集比对**；诸如真实生产库中的个别云厂商/地区/分类枚举别名，仍需以真实 FOFA 环境或官方评测反馈为准。
