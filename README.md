# 文件分享站（Prisma Compute 免费版）· GitHub 部署版

一个跑在 Prisma Compute 免费档上的文件分享站：上传文件生成分享链接，别人点开就能下载。
文件存在 Prisma 桶存储（S3）里，文件名等信息存在自带的 Postgres 里，不用自己买服务器，不用绑卡。

功能：拖拽上传（直传桶，单文件上限 1GB）、在线预览、每个文件可设下载密码（明文存储，卡片上可查看）、
有效期与最多下载次数（可随时修改，管理员不受限）、用户系统（默认管理员 admin/admin，
他人可申请注册，管理员批准后成为会员，会员有独立存储配额，管理员可控）。

免费档额度（每月重置）：100 万次请求、10GB 出站流量；额度用完应用暂停到下月，不会扣费。

## 部署步骤（全程点鼠标，和 KJGX66F/prisma-fileshare 的方式相同）

1. 把本仓库上传到你自己的 GitHub 账号（新建仓库后上传全部文件，或 Fork 同结构仓库后替换文件）。
2. 打开 https://www.prisma.io/compute ，点 Get Started，用 GitHub 或 Google 账号注册（免费，不用绑卡）。
3. 进控制台后点 New Project，选手动方式（不要选模板），给项目起个名字。
4. 选地区：离你近的就行，国内用户选 Singapore（新加坡）或 Tokyo（东京）。
5. 点 Install Prisma on GitHub，授权并选择你刚建好的这个仓库。
6. 点 Create project and continue 开始构建；出现黄色提醒时点 Finish setup，把 Prisma 发来的合并请求合并掉。
7. 等状态变成 Live，点开访问链接，就是你的文件分享站。
8. 首次打开用默认管理员账号 admin / admin 登录，进首页后点「改我的密码」改掉。

## 本地运行（开发者）

```bash
npm install
npm run build
npx prisma dev
```
