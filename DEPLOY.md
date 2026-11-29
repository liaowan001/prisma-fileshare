# 文件分享 · Prisma 版 v2.1.4（v2.1.3 + SigV4 签名修复：host 与 content-type 纳入签名）

参照 byqf-cs/prisma-fileshare 的思路重写，v1 功能全部保留并新增：

**保留（v1）**
- 分享链接 `/s/<token>`、有效期、下载密码、最多下载次数

**新增（v2）**
- 文件本体存 Prisma 桶存储（S3），单文件上限 **1 GB**（浏览器直传桶，不经过服务器）
- 在线预览：图片/视频/音频/PDF/文本，视频支持拖进度（Range）
- 首页文件列表：复制链接、打开、设/改下载密码、删除
- 网站登录密码：设置后没登录的人打不开首页、不能上传/删除；分享链接不受影响

## 升级部署（在你自己的 Windows 上跑，令牌不经过聊天）

和 v1 同一个项目、同一个网址，覆盖升级：

1. 解压本包到一个**新文件夹**（不要覆盖 v1 的文件夹）。
2. 在解压出的 `fileshare` 文件夹里打开 PowerShell，先补临时 PATH（重装系统后 PATH 不全）：

   ```powershell
   $env:Path += ";$env:SystemRoot\System32;C:\Program Files\nodejs;$env:APPDATA\npm"
   ```

3. 运行：

   ```powershell
   .\deploy.ps1
   ```

   按提示输入 **Workspace ID**（还是 `eothr5qpdn56uphn8dpug9z8`）和记事本里存的 **service token**（名为 muse.ai 的那个）。
   脚本依次执行 `npm install`、`npm run build`、`npx prisma deploy`，只在本机内存里用这两个值，不写文件。
4. 成功后网址不变：https://w6ss9ryhgr3t4zobihc4pfdn.sin.prisma.build

## 注意
- 本次升级会执行一条迁移：删除 Share 表的 `data` 列（v1 的文件本体列）、新建 SiteConfig 表。
  v1 里只有测试文件，删了不可惜；v2 的文件都存桶里，不受影响。
- 若 `npm install` 报 `ECONNRESET`（网络被掐），直接重跑 `.\deploy.ps1` 即可，有缓存第二次通常能过。
- 免费版额度：Compute 100 万请求/月、10 GB 出站流量/月（以官网为准），超了当月暂停、下月恢复，不扣费。
