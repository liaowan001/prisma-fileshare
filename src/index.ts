import { createHash, randomBytes } from "node:crypto";

import { serve } from "@hono/node-server";
import { Hono } from "hono";

import service from "../service.ts";
import { db } from "./prisma/db.ts";
import { S3, type S3Config } from "./s3.ts";
import { sendMail, type SmtpConfig } from "./smtp.ts";

// v3: UI fully follows the KJGX66F terminal style (grid bg, glow, type tags,
// usage bar, striped progress, preview modal, toast), plus our own features:
// optional expiry, max downloads (admin-editable, admin exempt), plaintext
// file passwords with view-original, and a user system (admin/member,
// registration approval, per-member quota / max file size / allowed types).
const MAX_BYTES = 1024 * 1024 * 1024; // 1 GB hard cap

function loadStoreConfig(): S3Config {
  try {
    const s: any = (service as any).load().store;
    if (s?.url && s?.bucket) return { url: s.url, bucket: s.bucket, accessKeyId: s.accessKeyId, secretAccessKey: s.secretAccessKey };
  } catch {}
  return {
    url: process.env.S3_ENDPOINT ?? "",
    bucket: process.env.S3_BUCKET ?? "",
    accessKeyId: process.env.S3_ACCESS_KEY_ID ?? "",
    secretAccessKey: process.env.S3_SECRET_ACCESS_KEY ?? "",
  };
}
const s3 = new S3(loadStoreConfig());

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const newToken = () => randomBytes(9).toString("base64url");
const esc = (s: string) => s.replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[m]!);
const fmtSize = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(2)} GB`);
const previewable = (mime: string) => /^(image|video|audio)\//.test(mime) || mime === "application/pdf" || mime.startsWith("text/");

function fileKind(name: string): { tag: string; cls: string } {
  const ext = name.split(".").pop()?.toLowerCase() ?? "";
  if (["png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico"].includes(ext)) return { tag: "IMG", cls: "img" };
  if (["mp4", "mov", "mkv", "webm", "avi"].includes(ext)) return { tag: "VID", cls: "vid" };
  if (["mp3", "wav", "flac", "ogg", "m4a"].includes(ext)) return { tag: "AUD", cls: "aud" };
  if (["zip", "rar", "7z", "tar", "gz"].includes(ext)) return { tag: "ZIP", cls: "zip" };
  if (["pdf"].includes(ext)) return { tag: "PDF", cls: "pdf" };
  if (["doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "md"].includes(ext)) return { tag: "DOC", cls: "doc" };
  if (["exe", "msi", "dmg", "apk"].includes(ext)) return { tag: "APP", cls: "app" };
  return { tag: "BIN", cls: "gen" };
}
const canPreviewFile = (f: { filename: string; mime: string }) => ["IMG", "VID", "AUD", "PDF"].includes(fileKind(f.filename).tag) || f.mime.startsWith("text/");

type ShareRow = {
  id: number; token: string; filename: string; mime: string; size: number;
  passwordHash: string | null; password: string | null; owner: string | null;
  downloads: number; maxDownloads: number | null;
  expiresAt: Date | null; createdAt: Date;
};
// A user-chosen slug that looks like a filename (contains a dot — random
// tokens never do) doubles as the file's display + download name.
const serveName = (s: ShareRow) => (s.token.includes(".") ? s.token : s.filename);

type UserRow = {
  id: number; username: string; password: string; email: string | null; role: string; status: string;
  quotaMB: number; maxFileMB: number; allowedTypes: string; fetchAccess: string; createdAt: Date;
};
const canUseFetch = (u: UserRow | null) => !!u && (u.role === "admin" || u.fetchAccess === "approved");

async function findShare(token: string): Promise<ShareRow | null> {
  return ((await db.orm.public.Share.where({ token }).first()) as ShareRow | null) ?? null;
}
async function listShares(limit = 500): Promise<ShareRow[]> {
  try {
    return (await db.orm.public.Share.select("id", "token", "filename", "mime", "size", "passwordHash", "password", "owner", "downloads", "maxDownloads", "expiresAt", "createdAt")
      .orderBy((s: any) => s.createdAt.desc()).limit(limit).all()) as unknown as ShareRow[];
  } catch { return []; }
}
function expiryFromHours(raw: unknown): Date | null {
  const h = Number(raw ?? 0);
  if (!(h > 0)) return null;
  return new Date(Date.now() + Math.min(8760, Math.floor(h)) * 3600_000);
}
function shareState(s: ShareRow): "ok" | "expired" | "exhausted" {
  if (s.expiresAt && s.expiresAt.getTime() <= Date.now()) return "expired";
  if (s.maxDownloads != null && s.downloads >= s.maxDownloads) return "exhausted";
  return "ok";
}
const shareSecret = (s: ShareRow) => s.password ?? s.passwordHash;

// ---------- users & sessions ----------
async function findUser(username: string): Promise<UserRow | null> {
  try { return ((await db.orm.public.AppUser.where({ username }).first()) as UserRow | null) ?? null; } catch { return null; }
}
async function listUsers(): Promise<UserRow[]> {
  try {
    return (await db.orm.public.AppUser.select("id", "username", "password", "email", "role", "status", "quotaMB", "maxFileMB", "allowedTypes", "fetchAccess", "createdAt")
      .orderBy((u: any) => u.createdAt.asc()).limit(500).all()) as unknown as UserRow[];
  } catch { return []; }
}
let adminEnsured = false;
async function ensureAdmin() {
  if (adminEnsured) return;
  try {
    const all = await listUsers();
    if (!all.some((u) => u.role === "admin")) {
      await db.orm.public.AppUser.create({ username: "admin", password: "admin", role: "admin", status: "approved", quotaMB: 0, maxFileMB: 0, allowedTypes: "", fetchAccess: "approved" });
    }
    adminEnsured = true;
  } catch {}
}
const sessionToken = (u: UserRow) => sha256(`${u.username}:${u.password}:fs3session`);
function sessionCookie(u: UserRow) {
  return `fs_session=${encodeURIComponent(u.username)}.${sessionToken(u)}; Path=/; HttpOnly; Max-Age=2592000; SameSite=Lax`;
}
async function getSessionUser(c: any): Promise<UserRow | null> {
  const cookie = c.req.header("cookie") ?? "";
  const m = cookie.match(/(?:^|;\s*)fs_session=([^;]+)/);
  if (!m) return null;
  const raw = decodeURIComponent(m[1]!);
  const dot = raw.lastIndexOf(".");
  if (dot < 1) return null;
  const username = raw.slice(0, dot);
  const token = raw.slice(dot + 1);
  const user = await findUser(username);
  if (!user || user.status !== "approved") return null;
  return token === sessionToken(user) ? user : null;
}
const isAdmin = (u: UserRow | null) => !!u && u.role === "admin";
async function requireUser(c: any): Promise<UserRow | Response> {
  const u = await getSessionUser(c);
  if (!u) return c.json({ error: "需要先登录" }, 401);
  return u;
}
function canManage(user: UserRow, s: ShareRow): boolean {
  return isAdmin(user) || s.owner === user.username;
}
function unlocked(c: any, s: ShareRow, user: UserRow | null): boolean {
  const secret = shareSecret(s);
  if (!secret) return true;
  if (user && (isAdmin(user) || s.owner === user.username)) return true;
  const cookie = c.req.header("cookie") ?? "";
  return new RegExp(`(?:^|;\\s*)fs_unlock_${s.token}=([a-f0-9]+)`).exec(cookie)?.[1] === sha256(`${s.token}:${secret}`);
}
function passwordMatches(input: string, s: ShareRow): boolean {
  if (s.password != null) return input === s.password;
  if (s.passwordHash) return sha256(input) === s.passwordHash;
  return false;
}

// ---------- site config KV ----------
async function getCfg(key: string): Promise<string | null> {
  try {
    const row: any = await db.orm.public.SiteConfig.where({ key }).first();
    return row?.value ?? null;
  } catch { return null; }
}
async function setCfg(key: string, value: string | null) {
  try {
    const existing: any = await db.orm.public.SiteConfig.where({ key }).first().catch(() => null);
    if (value === null) {
      if (existing) await db.orm.public.SiteConfig.where({ key }).delete();
    } else if (existing) {
      await db.orm.public.SiteConfig.where({ key }).update({ value });
    } else {
      await db.orm.public.SiteConfig.create({ key, value });
    }
  } catch {}
}

// ---------- email (SMTP settings + verification codes) ----------
async function loadSmtp(): Promise<SmtpConfig | null> {
  const host = await getCfg("smtp_host");
  const user = await getCfg("smtp_user");
  const pass = await getCfg("smtp_pass");
  if (!host || !user || !pass) return null;
  return { host, port: Number((await getCfg("smtp_port")) || 465), secure: (await getCfg("smtp_secure")) !== "0", user, pass };
}
async function createVerifyCode(email: string, purpose: string): Promise<string> {
  const code = String(Math.floor(100000 + Math.random() * 900000));
  await db.orm.public.VerifyCode.create({
    email, purpose, codeHash: sha256(`${email}:${purpose}:${code}`),
    expiresAt: new Date(Date.now() + 10 * 60_000),
  });
  return code;
}
async function checkVerifyCode(email: string, purpose: string, code: string): Promise<boolean> {
  try {
    const rows: any[] = await db.orm.public.VerifyCode.select("id", "email", "purpose", "codeHash", "expiresAt")
      .orderBy((v: any) => v.createdAt.desc()).limit(100).all();
    const row = rows.find((r) => r.email === email && r.purpose === purpose && r.codeHash === sha256(`${email}:${purpose}:${code}`) && new Date(r.expiresAt).getTime() > Date.now());
    if (!row) return false;
    await db.orm.public.VerifyCode.where({ id: row.id }).delete().catch(() => {});
    return true;
  } catch { return false; }
}
async function sendCodeMail(email: string, purpose: string): Promise<string | null> {
  const smtp = await loadSmtp();
  if (!smtp) return "管理员还没配置发信邮箱，暂时不能发送验证码";
  const code = await createVerifyCode(email, purpose);
  const label = purpose === "register" ? "注册" : "找回密码";
  try {
    await sendMail(smtp, email, `文件分享站${label}验证码：${code}`, `你的${label}验证码是 ${code}，10 分钟内有效。\n如果不是你本人操作，忽略这封邮件即可。`);
    return null;
  } catch (e) {
    return `验证码发送失败：${String((e as Error)?.message || e)}`;
  }
}

// ---------- guestbook ----------
type GuestRow = { id: number; name: string; content: string; createdAt: Date };
async function listGuestMessages(limit = 100): Promise<GuestRow[]> {
  try {
    return (await db.orm.public.GuestMessage.select("id", "name", "content", "createdAt")
      .orderBy((g: any) => g.createdAt.desc()).limit(limit).all()) as unknown as GuestRow[];
  } catch { return []; }
}
async function guestNewCount(): Promise<number> {
  const seen = Number((await getCfg("gb_last_seen")) || 0);
  const msgs = await listGuestMessages(500);
  return msgs.filter((m) => m.id > seen).length;
}

// ---------- remote fetch watches ----------
type WatchRow = {
  id: number; url: string; owner: string; slug: string | null; shareToken: string | null;
  mode: string; saveMode: string; intervalMin: number | null; dailyTime: string | null; enabled: boolean;
  retryEveryMin: number | null; retryForHours: number | null; retryStartedAt: Date | null;
  lastFetchedAt: Date | null; lastStatus: string | null; createdAt: Date;
};
async function listWatches(): Promise<WatchRow[]> {
  try {
    return (await db.orm.public.WatchUrl.select("id", "url", "owner", "slug", "shareToken", "mode", "saveMode", "intervalMin", "dailyTime", "enabled", "retryEveryMin", "retryForHours", "retryStartedAt", "lastFetchedAt", "lastStatus", "createdAt")
      .orderBy((w: any) => w.createdAt.desc()).limit(500).all()) as unknown as WatchRow[];
  } catch { return []; }
}

// Plan A archive: copy the share's current object + row under a timestamped
// token so the fixed link can move on to the newest version.
async function archiveShare(share: ShareRow): Promise<void> {
  const stamp = new Date().toLocaleString("sv-SE", { timeZone: "Asia/Singapore" }).replace(/[-: ]/g, "").slice(0, 14);
  // Insert the version stamp before the extension: 美国.txt -> 美国-v<stamp>.txt
  const tdot = share.token.lastIndexOf(".");
  const tbase = tdot > 0 ? share.token.slice(0, tdot) : share.token;
  const text = tdot > 0 ? share.token.slice(tdot) : "";
  let token = `${tbase}-v${stamp}${text}`;
  let n = 1;
  while (await findShare(token)) { n += 1; token = `${tbase}-v${stamp}-${n}${text}`; }
  const res = await s3.get(share.token);
  if (!res.body) throw new Error("存档失败：读不到旧文件");
  await s3.putStream(token, res.body, share.size, share.mime);
  const stampName = `${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 8)}_${stamp.slice(8, 12)}`;
  const dot = share.filename.lastIndexOf(".");
  const archName = dot > 0 ? `${share.filename.slice(0, dot)}_${stampName}${share.filename.slice(dot)}` : `${share.filename}_${stampName}`;
  await db.orm.public.Share.create({
    token, filename: archName, mime: share.mime, size: share.size, owner: share.owner ?? undefined,
    ...(share.password ? { password: share.password } : {}),
    ...(share.passwordHash ? { passwordHash: share.passwordHash } : {}),
  });
}
const validSlug = (s: string) => s.length >= 3 && s.length <= 40 && /^[\p{L}\p{N}_-]+(\.[\p{L}\p{N}_-]+)*$/u.test(s);

function filenameFromResponse(res: Response, url: string): string {
  const cd = res.headers.get("content-disposition") ?? "";
  const star = /filename\*=UTF-8''([^;]+)/i.exec(cd);
  if (star) { try { return decodeURIComponent(star[1]!).replace(/[/\\]/g, "_"); } catch {} }
  const plain = /filename="?([^";]+)"?/i.exec(cd);
  if (plain) return plain[1]!.replace(/[/\\]/g, "_");
  try {
    const base = new URL(url).pathname.split("/").filter(Boolean).pop();
    if (base) return decodeURIComponent(base).replace(/[/\\]/g, "_");
  } catch {}
  return "download";
}

// Downloads `url` into the bucket under `token`; returns metadata or throws.
async function fetchRemoteToBucket(token: string, url: string): Promise<{ filename: string; mime: string; size: number }> {
  const res = await fetch(url, { redirect: "follow", headers: { "user-agent": "Mozilla/5.0 (fileshare fetcher)" } });
  if (!res.ok) throw new Error(`源站返回 ${res.status}`);
  if (!res.body) throw new Error("源站没有返回内容");
  const filename = filenameFromResponse(res, url);
  const mime = (res.headers.get("content-type") ?? "application/octet-stream").split(";")[0]!.trim();
  const declared = Number(res.headers.get("content-length") ?? 0);
  if (declared > MAX_BYTES) throw new Error("文件超过 1 GB 上限");
  if (declared > 0) {
    await s3.putStream(token, res.body, declared, mime);
    return { filename, mime, size: declared };
  }
  // No content-length: buffer (cap 200 MB) so we can sign a fixed length.
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > 200 * 1024 * 1024) throw new Error("源站未提供文件大小且文件超过 200 MB，无法抓取");
  await s3.putStream(token, buf, buf.byteLength, mime);
  return { filename, mime, size: buf.byteLength };
}

async function runWatch(w: WatchRow, source: "cron" | "manual" = "manual"): Promise<string> {
  const owner = (await findUser(w.owner)) ?? ({ username: w.owner, role: w.owner === "admin" ? "admin" : "member", quotaMB: 500, maxFileMB: 100, allowedTypes: "" } as UserRow);
  const token = w.shareToken ?? w.slug ?? newToken();
  const tmpToken = `${token}.fetching-${newToken().slice(0, 8)}`;
  try {
    // Fetch into a temp key first: a failed fetch never clobbers the good copy.
    const meta = await fetchRemoteToBucket(tmpToken, w.url);
    const err = await checkUploadAllowed(owner, meta.filename, meta.size);
    if (err && !w.shareToken) throw new Error(err);
    const existing = w.shareToken ? await findShare(w.shareToken) : null;
    if (w.saveMode === "keep" && existing && existing.size > 0) await archiveShare(existing);
    const res = await s3.get(tmpToken);
    if (!res.body) throw new Error("抓取内容丢失");
    await s3.putStream(token, res.body, meta.size, meta.mime);
    await s3.delete(tmpToken).catch(() => {});
    if (existing) {
      await db.orm.public.Share.where({ token: existing.token }).update({ filename: meta.filename, mime: meta.mime, size: meta.size });
    } else {
      await db.orm.public.Share.create({ token, filename: meta.filename, mime: meta.mime, size: meta.size, owner: w.owner });
    }
    const status = `成功 · ${fmtSize(meta.size)} · ${new Date().toLocaleString("zh-CN", { hour12: false })}`;
    await db.orm.public.WatchUrl.where({ id: w.id }).update({ shareToken: token, lastFetchedAt: new Date(), lastStatus: status, retryStartedAt: null });
    return status;
  } catch (e) {
    await s3.delete(tmpToken).catch(() => {});
    const retryOn = source === "cron" && !!w.retryEveryMin && !!w.retryForHours;
    const status = `失败：${String((e as Error)?.message || e).slice(0, 120)}${retryOn ? `（失败重试中：每 ${w.retryEveryMin} 分钟，最多 ${w.retryForHours} 小时）` : ""}`;
    const upd: Record<string, unknown> = { lastFetchedAt: new Date(), lastStatus: status };
    if (retryOn && !w.retryStartedAt) upd.retryStartedAt = new Date();
    await db.orm.public.WatchUrl.where({ id: w.id }).update(upd).catch(() => {});
    return status;
  }
}

// In a failure-retry episode: retry every retryEveryMin minutes until
// retryForHours hours have passed since the first failure.
function watchRetryDue(w: WatchRow, now = new Date()): boolean {
  if (!w.enabled || w.mode === "manual") return false;
  if (!w.retryStartedAt || !w.retryEveryMin || !w.retryForHours) return false;
  const start = new Date(w.retryStartedAt).getTime();
  if (now.getTime() - start > w.retryForHours * 3600_000) return false;
  if (!w.lastFetchedAt) return true;
  return now.getTime() - new Date(w.lastFetchedAt).getTime() >= w.retryEveryMin * 60_000;
}

function watchDue(w: WatchRow, now = new Date()): boolean {
  if (!w.enabled || w.mode === "manual") return false;
  if (w.mode === "interval") {
    const mins = w.intervalMin ?? 0;
    if (!(mins > 0)) return false;
    if (!w.lastFetchedAt) return true;
    return now.getTime() - new Date(w.lastFetchedAt).getTime() >= mins * 60_000;
  }
  if (w.mode === "daily") {
    if (!w.dailyTime) return false;
    const parts = new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Singapore", hour: "2-digit", minute: "2-digit", hour12: false, year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(now);
    const get = (t: string) => parts.find((p) => p.type === t)?.value ?? "";
    const today = `${get("year")}-${get("month")}-${get("day")}`;
    const cur = `${get("hour")}:${get("minute")}`;
    if (cur < w.dailyTime) return false;
    if (!w.lastFetchedAt) return true;
    const lastParts = new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Singapore", year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(new Date(w.lastFetchedAt));
    const lastDay = `${lastParts.find((p) => p.type === "year")?.value}-${lastParts.find((p) => p.type === "month")?.value}-${lastParts.find((p) => p.type === "day")?.value}`;
    return lastDay !== today;
  }
  return false;
}

// member upload restrictions; returns an error string or null
async function checkUploadAllowed(user: UserRow, filename: string, size: number): Promise<string | null> {
  if (size > MAX_BYTES) return "文件超过 1 GB 上限";
  if (isAdmin(user)) return null;
  if (size > user.maxFileMB * 1024 * 1024) return `文件超过你的单文件上限 ${user.maxFileMB} MB`;
  const allowed = user.allowedTypes.split(",").map((t) => t.trim().toLowerCase().replace(/^\./, "")).filter(Boolean);
  if (allowed.length > 0) {
    const ext = filename.split(".").pop()?.toLowerCase() ?? "";
    if (!allowed.includes(ext)) return `你的账号只允许上传这些类型：${allowed.join(", ")}`;
  }
  const mine = (await listShares(1000)).filter((f) => f.owner === user.username);
  const used = mine.reduce((sum, f) => sum + f.size, 0);
  if (used + size > user.quotaMB * 1024 * 1024) return `你的存储空间不够了（已用 ${fmtSize(used)} / 共 ${user.quotaMB} MB）`;
  return null;
}

// ---------- pages (KJGX66F terminal style, widened to 1080px) ----------
const CSS = `
  * { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --bg: #05080d; --panel: #0a0f16; --panel2: #0d141f; --line: #1c2b3a;
    --green: #00ff9d; --cyan: #00d4ff; --dim: #5f7a8c; --text: #c9e7d4; --red: #ff3860;
  }
  body {
    font-family: ui-monospace, "JetBrains Mono", "Cascadia Mono", Consolas, "PingFang SC", "Microsoft YaHei", monospace;
    background:
      linear-gradient(rgba(0,255,157,.035) 1px, transparent 1px),
      linear-gradient(90deg, rgba(0,255,157,.035) 1px, transparent 1px),
      radial-gradient(900px 500px at 50% -10%, rgba(0,212,255,.10), transparent 60%),
      var(--bg);
    background-size: 36px 36px, 36px 36px, 100% 100%, 100% 100%;
    color: var(--text); min-height: 100vh;
  }
  body::after {
    content: ""; position: fixed; inset: 0; pointer-events: none; z-index: 50;
    background: repeating-linear-gradient(0deg, rgba(0,0,0,.14) 0 1px, transparent 1px 3px);
    mix-blend-mode: overlay;
  }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 32px 16px 56px; position: relative; z-index: 1; }
  .term { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; box-shadow: 0 0 0 1px rgba(0,255,157,.06), 0 18px 50px rgba(0,0,0,.55); }
  .term-bar { display: flex; align-items: center; gap: 8px; padding: 10px 14px; background: var(--panel2); border-bottom: 1px solid var(--line); }
  .dot { width: 11px; height: 11px; border-radius: 50%; }
  .dot.r { background: #ff5f57; } .dot.y { background: #febc2e; } .dot.g { background: #28c840; }
  .term-title { margin-left: 8px; font-size: 12.5px; color: var(--dim); letter-spacing: .5px; }
  .term-body { padding: 22px 22px 8px; }
  .prompt { font-size: 13px; color: var(--dim); margin-bottom: 6px; }
  .prompt .user { color: var(--green); } .prompt .path { color: var(--cyan); }
  h1 { font-size: 30px; color: var(--green); text-shadow: 0 0 18px rgba(0,255,157,.45); letter-spacing: 1px; margin-bottom: 6px; }
  h1 .en { color: var(--cyan); font-size: 15px; letter-spacing: 3px; margin-left: 10px; text-shadow: 0 0 12px rgba(0,212,255,.5); }
  .tagline { color: var(--dim); font-size: 13.5px; margin-bottom: 18px; }
  .cursor { display: inline-block; width: 9px; height: 17px; background: var(--green); vertical-align: -3px; margin-left: 6px; animation: blink 1s steps(1) infinite; box-shadow: 0 0 8px rgba(0,255,157,.7); }
  @keyframes blink { 50% { opacity: 0; } }
  .usage { border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; margin-bottom: 16px; background: rgba(0,255,157,.03); font-size: 13px; }
  .usage-top { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 6px; color: var(--dim); margin-bottom: 8px; }
  .usage-top b { color: var(--green); }
  .ascii { color: var(--green); letter-spacing: 1px; font-size: 13px; text-shadow: 0 0 8px rgba(0,255,157,.5); white-space: nowrap; overflow: hidden; }
  #drop { border: 1.5px dashed rgba(0,255,157,.45); border-radius: 10px; background: rgba(0,255,157,.03); padding: 38px 20px 32px; text-align: center; cursor: pointer; transition: all .15s; margin-bottom: 14px; }
  #drop:hover, #drop.over { border-color: var(--green); background: rgba(0,255,157,.08); box-shadow: 0 0 24px rgba(0,255,157,.18) inset, 0 0 18px rgba(0,255,157,.12); }
  #drop .icon { width: 58px; height: 58px; margin: 0 auto 12px; border: 1px solid rgba(0,255,157,.4); border-radius: 12px; display: flex; align-items: center; justify-content: center; background: rgba(0,255,157,.06); }
  #drop .icon svg { width: 30px; height: 30px; }
  #drop .big { font-size: 17px; font-weight: 700; color: var(--green); margin-bottom: 6px; text-shadow: 0 0 10px rgba(0,255,157,.35); }
  #drop .small { color: var(--dim); font-size: 12.5px; }
  .optgrid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 18px; }
  .optgrid label { display: block; font-size: 12px; color: var(--dim); margin-bottom: 5px; }
  .optgrid input { width: 100%; background: #04070b; border: 1px solid var(--line); border-radius: 6px; color: var(--text); padding: 8px 10px; font: inherit; font-size: 13px; outline: none; }
  .optgrid input:focus { border-color: var(--green); }
  #progress { display: none; border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; margin-bottom: 18px; background: rgba(0,212,255,.04); font-size: 13px; }
  #progress .pname { color: var(--cyan); margin-bottom: 8px; word-break: break-all; }
  #pfill-wrap { height: 10px; background: #0d1a24; border: 1px solid var(--line); border-radius: 4px; overflow: hidden; }
  #pfill { height: 100%; width: 0%; background: repeating-linear-gradient(45deg, var(--green) 0 10px, #00cc7d 10px 20px); transition: width .2s; }
  .list-title { font-size: 13px; color: var(--cyan); letter-spacing: 1px; margin: 16px 2px 12px; }
  .list-title::before { content: "> "; color: var(--green); }
  .card { display: flex; align-items: center; gap: 14px; background: var(--panel2); border: 1px solid var(--line); border-left: 3px solid var(--green); border-radius: 8px; padding: 13px 16px; margin-bottom: 10px; transition: border-color .15s, box-shadow .15s; }
  .card:hover { border-color: rgba(0,255,157,.5); box-shadow: 0 0 16px rgba(0,255,157,.10); }
  .card.dead { opacity: .55; border-left-color: var(--red); }
  .tag { flex-shrink: 0; font-size: 12px; font-weight: 700; letter-spacing: 1px; padding: 7px 9px; border: 1px solid; border-radius: 6px; }
  .tag.img { color: #ffb86b; border-color: rgba(255,184,107,.5); background: rgba(255,184,107,.07); }
  .tag.vid { color: #ff7edb; border-color: rgba(255,126,219,.5); background: rgba(255,126,219,.07); }
  .tag.aud { color: #7dd3fc; border-color: rgba(125,211,252,.5); background: rgba(125,211,252,.07); }
  .tag.zip { color: #cbd5e1; border-color: rgba(203,213,225,.4); background: rgba(203,213,225,.06); }
  .tag.pdf { color: #ff6b81; border-color: rgba(255,107,129,.5); background: rgba(255,107,129,.07); }
  .tag.doc { color: #6ea8ff; border-color: rgba(110,168,255,.5); background: rgba(110,168,255,.07); }
  .tag.app { color: #4ade80; border-color: rgba(74,222,128,.5); background: rgba(74,222,128,.07); }
  .tag.gen { color: #94a3b8; border-color: rgba(148,163,184,.4); background: rgba(148,163,184,.06); }
  .meta { flex: 1; min-width: 0; }
  .fname { font-size: 14.5px; font-weight: 600; color: #e6f5ec; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .fsub { font-size: 12px; color: var(--dim); margin-top: 3px; }
  .actions { display: flex; gap: 8px; flex-shrink: 0; flex-wrap: wrap; justify-content: flex-end; }
  .btn { font-family: inherit; border: 1px solid var(--line); background: transparent; border-radius: 6px; padding: 6px 12px; font-size: 12.5px; cursor: pointer; color: var(--text); transition: all .15s; text-decoration: none; display: inline-block; }
  .btn:hover { border-color: var(--cyan); color: var(--cyan); box-shadow: 0 0 10px rgba(0,212,255,.25); }
  .btn.primary { border-color: rgba(0,255,157,.6); color: var(--green); background: rgba(0,255,157,.08); }
  .btn.primary:hover { background: rgba(0,255,157,.16); box-shadow: 0 0 12px rgba(0,255,157,.35); color: var(--green); }
  .btn.danger { color: #ff7b93; }
  .btn.danger:hover { border-color: var(--red); color: var(--red); box-shadow: 0 0 10px rgba(255,56,96,.3); }
  .empty { text-align: center; color: var(--dim); padding: 34px 0 16px; font-size: 13.5px; }
  .empty .big { color: var(--green); font-size: 15px; margin-bottom: 6px; }
  footer { text-align: center; color: #3f5a6b; font-size: 12px; margin-top: 20px; line-height: 1.9; padding-bottom: 14px; }
  #toast { position: fixed; left: 50%; bottom: 28px; transform: translateX(-50%) translateY(20px); background: #04140b; color: var(--green); border: 1px solid rgba(0,255,157,.55); padding: 10px 18px; border-radius: 6px; font-size: 13.5px; opacity: 0; pointer-events: none; transition: all .25s; max-width: 90vw; text-align: center; box-shadow: 0 0 20px rgba(0,255,157,.25); z-index: 60; }
  #toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
  .pv-overlay { position: fixed; inset: 0; background: rgba(2,6,10,.82); backdrop-filter: blur(3px); z-index: 70; display: flex; align-items: center; justify-content: center; padding: 18px; }
  .pv-win { width: min(880px, 100%); max-height: 92vh; display: flex; flex-direction: column; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; box-shadow: 0 0 0 1px rgba(0,255,157,.08), 0 24px 60px rgba(0,0,0,.6); }
  .pv-close { margin-left: auto; background: transparent; border: 1px solid var(--line); color: var(--text); width: 26px; height: 26px; border-radius: 6px; cursor: pointer; font-size: 15px; line-height: 1; }
  .pv-close:hover { border-color: var(--red); color: var(--red); }
  .pv-body { overflow: auto; display: flex; align-items: center; justify-content: center; background: #04070b; min-height: 200px; }
  .pv-body img { max-width: 100%; max-height: 78vh; display: block; }
  .pv-body video { width: 100%; max-height: 78vh; display: block; background: #000; }
  .pv-body audio { width: 92%; margin: 28px 0; }
  .pv-body iframe { width: 100%; height: 76vh; border: 0; background: #fff; }
  .pv-body pre { width: 100%; max-height: 76vh; overflow: auto; padding: 16px 18px; font-size: 12.5px; line-height: 1.6; color: var(--text); white-space: pre-wrap; word-break: break-word; text-align: left; }
  .pwrow { display: flex; align-items: center; gap: 10px; margin-top: 12px; padding: 10px 14px; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; font-size: 12.5px; color: var(--dim); flex-wrap: wrap; }
  .pwshow { color: var(--green); }
  .pwrow input { background: #04070b; border: 1px solid var(--line); border-radius: 6px; color: var(--text); padding: 7px 10px; font: inherit; outline: none; min-width: 0; }
  .pwrow input:focus { border-color: var(--green); }
  .pv-lock { padding: 28px 20px; text-align: center; width: 100%; }
  .pv-lock .big { color: var(--green); font-size: 16px; margin-bottom: 6px; }
  .pv-lock .small { color: var(--dim); font-size: 12px; margin-bottom: 16px; }
  .pv-lock input { background: #04070b; border: 1px solid var(--line); border-radius: 6px; color: var(--text); padding: 9px 12px; font: inherit; outline: none; width: min(280px, 80%); text-align: center; }
  .pv-lock input:focus { border-color: var(--green); }
  .pv-lock .err { color: var(--red); font-size: 12px; min-height: 18px; margin-top: 10px; }
  .notice { border: 1px solid rgba(0,212,255,.4); color: var(--cyan); border-radius: 8px; padding: 10px 14px; font-size: 12.5px; margin-bottom: 14px; background: rgba(0,212,255,.04); }
  .notice.err { border-color: rgba(255,56,96,.5); color: #ff7b93; background: rgba(255,56,96,.05); }
  .sharebox { text-align: center; padding: 10px 0 18px; }
  .sharebox .pvframe { border: 1px solid var(--line); border-radius: 8px; overflow: hidden; background: #04070b; margin: 14px 0; }
  .sharebox img, .sharebox video { max-width: 100%; max-height: 60vh; }
  .sharebox audio { width: 92%; margin: 20px 0; }
  .sharebox iframe { width: 100%; height: 60vh; border: 0; background: #fff; }
  .sharebox pre { text-align: left; padding: 14px 16px; font-size: 12.5px; line-height: 1.6; white-space: pre-wrap; word-break: break-word; max-height: 60vh; overflow: auto; }
  .dl { display: inline-block; background: var(--green); color: #04140c; font-weight: 700; border-radius: 6px; padding: 12px 34px; font-size: 15px; text-decoration: none; box-shadow: 0 0 18px rgba(0,255,157,.35); }
  .bar-track { height: 12px; background: #0d1a24; border: 1px solid var(--line); border-radius: 5px; overflow: hidden; }
  .bar-fill { height: 100%; background: repeating-linear-gradient(45deg, var(--green) 0 10px, #00cc7d 10px 20px); box-shadow: 0 0 10px rgba(0,255,157,.5); }
  .navrow { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
  .barnav { display: inline-flex; gap: 6px; flex-wrap: wrap; margin-left: 10px; }
  .term-bar .btn { color: var(--cyan); border-color: rgba(0,212,255,.35); }
  .term-bar .btn:hover { color: var(--cyan); border-color: var(--cyan); }
  .m-overlay { position: fixed; inset: 0; background: rgba(2,6,10,.82); backdrop-filter: blur(3px); z-index: 80; display: none; align-items: center; justify-content: center; padding: 18px; }
  .m-overlay.open { display: flex; }
  .m-win { width: min(430px, 100%); background: var(--panel); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; box-shadow: 0 0 0 1px rgba(0,255,157,.08), 0 24px 60px rgba(0,0,0,.6); }
  .m-body { padding: 16px 18px 4px; }
  .m-body label { display: block; font-size: 12px; color: var(--dim); margin: 10px 0 5px; }
  .m-body input { width: 100%; background: #04070b; border: 1px solid var(--line); border-radius: 6px; color: var(--text); padding: 8px 10px; font: inherit; font-size: 13px; outline: none; }
  .m-body input:focus { border-color: var(--green); }
  .m-actions { display: flex; gap: 8px; justify-content: flex-end; padding: 14px 18px 16px; }
  .msg { border: 1px solid var(--line); border-left: 3px solid var(--cyan); border-radius: 8px; padding: 11px 14px; margin-bottom: 10px; background: var(--panel2); }
  .msg .mname { color: var(--green); font-weight: 700; font-size: 13px; }
  .msg .mtime { color: var(--dim); font-size: 11px; margin-left: 8px; }
  .msg .mtext { margin-top: 5px; font-size: 13px; white-space: pre-wrap; word-break: break-word; }
  .formgrid label { display: block; font-size: 12px; color: var(--dim); margin-bottom: 5px; }
  .formgrid input, .formgrid select, .formgrid textarea { width: 100%; background: #04070b; border: 1px solid var(--line); border-radius: 6px; color: var(--text); padding: 8px 10px; font: inherit; font-size: 13px; outline: none; }
  .formgrid input:focus, .formgrid select:focus, .formgrid textarea:focus { border-color: var(--green); }
  .formgrid textarea { resize: vertical; }
  @media (max-width: 640px) {
    .card { flex-wrap: wrap; } .actions { width: 100%; } .actions .btn { flex: 1; }
    h1 { font-size: 24px; } .term-body { padding: 18px 14px 6px; } .optgrid { grid-template-columns: 1fr; }
  }
`;

const MODAL_JS = `
var _mOk = null;
function openModal(title, fields, okText, onOk) {
  document.getElementById('m-title').textContent = title;
  var b = document.getElementById('m-fields'); b.innerHTML = '';
  fields.forEach(function (f) {
    var lab = document.createElement('label'); lab.textContent = f.label; b.appendChild(lab);
    var inp = document.createElement('input'); inp.id = 'mf-' + f.id; inp.type = f.type || 'text';
    if (f.value != null) inp.value = f.value;
    if (f.placeholder) inp.placeholder = f.placeholder;
    b.appendChild(inp);
  });
  document.getElementById('m-ok').textContent = okText || '保存';
  document.getElementById('m-cancel').style.display = '';
  _mOk = onOk;
  document.getElementById('modal').classList.add('open');
  var first = b.querySelector('input'); if (first) first.focus();
}
function closeModal() { document.getElementById('modal').classList.remove('open'); _mOk = null; }
function submitModal() {
  var vals = {};
  document.querySelectorAll('#m-fields input').forEach(function (i) { vals[i.id.slice(3)] = i.value; });
  var cb = _mOk; closeModal(); if (cb) cb(vals);
}
function confirmModal(title, text, onYes) {
  document.getElementById('m-title').textContent = title;
  var b = document.getElementById('m-fields');
  b.innerHTML = '';
  var d = document.createElement('div');
  d.style.cssText = 'font-size:13px;color:var(--text);padding-top:8px';
  d.textContent = text; b.appendChild(d);
  document.getElementById('m-ok').textContent = '确认';
  document.getElementById('m-cancel').style.display = '';
  _mOk = function () { onYes(); };
  document.getElementById('modal').classList.add('open');
}
function alertModal(title, text) {
  document.getElementById('m-title').textContent = title;
  var b = document.getElementById('m-fields');
  b.innerHTML = '';
  var d = document.createElement('div');
  d.style.cssText = 'font-size:13px;color:var(--text);padding-top:8px';
  d.textContent = text; b.appendChild(d);
  document.getElementById('m-ok').textContent = '知道了';
  document.getElementById('m-cancel').style.display = 'none';
  _mOk = function () {};
  document.getElementById('modal').classList.add('open');
}
document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeModal(); });
function flashToast(msg) { try { sessionStorage.setItem('fs_flash', msg); } catch (_) {} }
function showShellToast(msg) { var t = document.getElementById('toast'); if (!t) return; t.textContent = msg; t.classList.add('show'); setTimeout(function () { t.classList.remove('show'); }, 2600); }
window.addEventListener('pageshow', function () { try { var m = sessionStorage.getItem('fs_flash'); if (m) { sessionStorage.removeItem('fs_flash'); setTimeout(function () { showShellToast(m); }, 80); } } catch (_) {} });
function clearPwds() { document.querySelectorAll('input[type="password"]').forEach(function (i) { i.value = ''; i.setAttribute('autocomplete', 'off'); }); }
window.addEventListener('pageshow', clearPwds);
document.addEventListener('DOMContentLoaded', function () { clearPwds(); setTimeout(clearPwds, 500); });
`;
const MODAL_HTML = `<div class="m-overlay" id="modal"><div class="m-win">
  <div class="term-bar"><span class="dot r"></span><span class="dot y"></span><span class="dot g"></span><span class="term-title" id="m-title"></span></div>
  <div class="m-body"><div id="m-fields"></div></div>
  <div class="m-actions"><button class="btn" type="button" id="m-cancel" onclick="closeModal()">取消</button><button class="btn primary" type="button" id="m-ok" onclick="submitModal()">保存</button></div>
</div></div>`;

function navRow(user: UserRow | null): string {
  if (!user) return `<span class="barnav"><a class="btn" href="/guestbook">留言板</a></span>`;
  const admin = isAdmin(user) ? `<a class="btn" href="/users">用户管理</a><a class="btn" href="/settings">设置</a>` : "";
  return `<span class="barnav"><a class="btn" href="/">主页</a><a class="btn" href="/guestbook">留言板</a><a class="btn" href="/fetch">远程抓取</a>${admin}</span>`;
}
const logoutForm = `<form method="post" action="/logout" style="margin-left:auto"><button class="btn" type="submit">退出登录</button></form>`;
function topBar(user: UserRow | null): string {
  return navRow(user) + (user ? logoutForm : "");
}

function shell(title: string, body: string, barRight = ""): string {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>${CSS}</style>
</head>
<body>
<div class="wrap">
  <div class="term">
    <div class="term-bar">
      <span class="dot r"></span><span class="dot y"></span><span class="dot g"></span>
      ${barRight}
    </div>
    <div class="term-body">${body}</div>
  </div>
</div>
<div id="toast"></div>
${MODAL_HTML}
<script>${MODAL_JS}</script>
</body>
</html>`;
}

function loginPage(flags: { err?: boolean; pending?: boolean; regok?: boolean; regerr?: string }): string {
  const notices = [
    flags.err ? `<div class="notice err">[ERROR] 账号或密码不对，再试一次</div>` : "",
    flags.pending ? `<div class="notice err">[WAIT] 这个账号还在等管理员批准，批准后才能登录</div>` : "",
    flags.regok ? `<div class="notice">[OK] 注册申请已提交，等管理员批准后就能登录</div>` : "",
    flags.regerr ? `<div class="notice err">[ERROR] ${esc(flags.regerr)}</div>` : "",
  ].join("");
  const body = `
      <h1>文件分享站<span class="en">FILESHARE</span></h1>
      <div class="tagline">// 登录后才能管理文件，分享链接不需要登录</div>
      ${notices}
      <form method="post" action="/login" id="loginForm">
        <div class="optgrid" style="grid-template-columns:1fr 1fr">
          <div><label>账号</label><input name="username" autocomplete="username" autofocus></div>
          <div><label>密码</label><input name="password" type="password" autocomplete="off"></div>
        </div>
        <button class="btn primary" type="submit" style="width:100%;padding:11px;font-size:14px">登录</button>
      </form>
      <div class="pwrow">
        <span>忘记密码？用注册邮箱找回：</span>
        <input id="rstUser" placeholder="账号" style="flex:1;min-width:110px">
        <input id="rstEmail" placeholder="注册邮箱" style="flex:1;min-width:150px">
        <button class="btn" type="button" id="rstSend" onclick="sendResetCode()">发送验证码</button>
        <input id="rstCode" placeholder="验证码" style="width:100px">
        <input id="rstPw" type="password" placeholder="新密码（至少 4 位）" style="flex:1;min-width:130px">
        <input id="rstPw2" type="password" placeholder="再输一次新密码" style="flex:1;min-width:130px">
        <button class="btn primary" type="button" onclick="doReset()">重置密码</button>
      </div>
      <div class="list-title">没有账号？申请注册（邮箱验证 + 管理员批准后生效）</div>
      <form method="post" action="/register" id="regForm">
        <div class="optgrid" style="grid-template-columns:1fr 1fr">
          <div><label>想用的账号（3-20 位字母/数字/下划线）</label><input name="username" autocomplete="off"></div>
          <div><label>设置密码（至少 4 位）</label><input name="password" id="regPw" type="password" autocomplete="off"></div>
          <div><label>再输一次密码</label><input id="regPw2" type="password" autocomplete="off"></div>
          <div><label>邮箱（用来收验证码、找回密码）</label><input name="email" id="regEmail" type="email" autocomplete="email"></div>
          <div><label>邮箱验证码</label><div style="display:flex;gap:8px"><input name="code" placeholder="6 位数字" style="flex:1"><button class="btn" type="button" id="regSend" onclick="sendRegCode()">发送验证码</button></div></div>
        </div>
        <button class="btn" type="submit" style="width:100%;padding:10px">提交注册申请</button>
      </form>
      <footer>// 默认管理员账号 admin（首次登录后请尽快改密码）<br><a href="/guestbook" style="color:var(--cyan)">去留言板看看 →</a></footer>
<script>
  var toastEl = document.getElementById('toast');
  function showToast(t) { toastEl.textContent = t; toastEl.classList.add('show'); setTimeout(function () { toastEl.classList.remove('show'); }, 2800); }
  function cooldown(btn, sec) { var old = btn.textContent; btn.disabled = true; var left = sec; btn.textContent = left + ' 秒后重发'; var iv = setInterval(function () { left--; if (left <= 0) { clearInterval(iv); btn.disabled = false; btn.textContent = old; } else btn.textContent = left + ' 秒后重发'; }, 1000); }
  async function postCode(email, purpose, btn, username) {
    if (!email || email.indexOf('@') < 1) { alertModal('邮箱不对', '先把邮箱填对，再发送验证码。'); return; }
    var r = await fetch('/api/send-code', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: email, purpose: purpose, username: username || '' }) });
    var j = {}; try { j = await r.json(); } catch (_) {}
    if (r.ok) { showToast('[OK] 验证码已发送，去邮箱看看'); cooldown(btn, 60); } else alertModal('验证码发送失败', j.error || '发送失败，请重试');
  }
  function sendRegCode() { postCode(document.getElementById('regEmail').value.trim(), 'register', document.getElementById('regSend')); }
  function sendResetCode() { postCode(document.getElementById('rstEmail').value.trim(), 'reset', document.getElementById('rstSend'), document.getElementById('rstUser').value.trim()); }
  async function doReset() {
    var pw = document.getElementById('rstPw').value;
    if (pw !== document.getElementById('rstPw2').value) { alertModal('两次输入不一致', '两次输入的新密码不一样，请重新输入。'); return; }
    var body = { username: document.getElementById('rstUser').value.trim(), email: document.getElementById('rstEmail').value.trim(), code: document.getElementById('rstCode').value.trim(), newPassword: pw };
    var r = await fetch('/api/reset-password', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    var j = {}; try { j = await r.json(); } catch (_) {}
    if (r.ok) showToast('[OK] 密码已重置，用新密码登录'); else alertModal('重置失败', j.error || '请重试');
  }
  document.getElementById('regForm').addEventListener('submit', function (e) {
    if (document.getElementById('regPw').value !== document.getElementById('regPw2').value) {
      e.preventDefault();
      alertModal('两次输入不一致', '两次输入的密码不一样，请重新输入。');
    }
  });
</script>`;
  return shell("登录 · 文件分享站", body, topBar(null));
}

function smallPage(title: string, inner: string): string {
  return shell(title, inner);
}

// ---------- home ----------
function fileCard(f: ShareRow, viewer: UserRow, c: any): string {
  const k = fileKind(f.filename);
  const state = shareState(f);
  const hasPw = !!shareSecret(f);
  const legacyPw = !f.password && !!f.passwordHash;
  const pwText = f.password ?? (legacyPw ? "（旧版加密存储，看不到原文，改一次密码就能看了）" : "");
  const ownerNote = isAdmin(viewer) && f.owner && f.owner !== viewer.username ? ` · 上传者 ${esc(f.owner)}` : "";
  const expNote = f.expiresAt ? `过期：${f.expiresAt.toLocaleString("zh-CN", { hour12: false })}` : "过期：不限";
  const dlNote = `已下载 ${f.downloads} 次${f.maxDownloads != null ? ` / 上限 ${f.maxDownloads}` : ""}`;
  const stateNote = state === "ok" ? "" : state === "expired" ? ` · <span style="color:#ff7b93">已过期</span>` : ` · <span style="color:#ff7b93">次数已用完</span>`;
  return `<div class="card${state !== "ok" ? " dead" : ""}" data-token="${f.token}" data-locked="${hasPw && !unlocked(c, f, viewer) ? "1" : "0"}">
        <div class="tag ${k.cls}">[${k.tag}]</div>
        <div class="meta">
          <div class="fname" title="${esc(serveName(f))}">${esc(serveName(f))}</div>
          <div class="fsub">${fmtSize(f.size)} · ${f.createdAt.toLocaleString("zh-CN", { hour12: false })}${ownerNote} · ${expNote} · ${dlNote}${hasPw ? " · 🔒 密码保护" : ""}${stateNote} <span class="pwshow" id="pw-${f.token}" style="display:none">密码：${esc(pwText)}</span></div>
        </div>
        <div class="actions">
          ${canPreviewFile(f) ? `<button class="btn" onclick="preview('${f.token}','${k.tag}')">预览</button>` : ""}
          <button class="btn primary" onclick="copyLink('${f.token}')">复制链接</button>
          <button class="btn" onclick="editExpiry('${f.token}')">有效期</button>
          <button class="btn" onclick="editMax('${f.token}')">次数</button>
          <a class="btn" href="/d/${f.token}">下载</a>
          ${hasPw
            ? `<button class="btn" onclick="togglePw('${f.token}')" title="查看密码">👁</button><button class="btn" onclick="setFilePassword('${f.token}', true)">改密码</button>`
            : `<button class="btn" onclick="setFilePassword('${f.token}', false)">设密码</button>`}
          <button class="btn danger" onclick="del('${f.token}')">删除</button>
        </div>
      </div>`;
}

function homePage(user: UserRow, shares: ShareRow[], users: UserRow[], c: any, gbNew = 0): string {
  const admin = isAdmin(user);
  const visible = admin ? shares : shares.filter((f) => f.owner === user.username);
  const total = visible.reduce((s, f) => s + f.size, 0);
  let usageTop: string, pct: number;
  if (admin) {
    usageTop = `<span>[STORAGE] 桶存储（全部文件）</span><span>已用 <b>${fmtSize(total)}</b> · 共 ${visible.length} 个文件</span>`;
    pct = Math.min(100, Math.round((total / (10 * 1024 * 1024 * 1024)) * 100));
  } else {
    const quotaBytes = user.quotaMB * 1024 * 1024;
    usageTop = `<span>[STORAGE] 我的存储空间</span><span>已用 <b>${fmtSize(total)}</b> / 配额 ${user.quotaMB} MB · 共 ${visible.length} 个文件 · 单文件上限 ${user.maxFileMB} MB${user.allowedTypes ? ` · 允许类型 ${esc(user.allowedTypes)}` : ""}</span>`;
    pct = quotaBytes > 0 ? Math.min(100, Math.round((total / quotaBytes) * 100)) : 0;
  }
  const cards = visible.map((f) => fileCard(f, user, c)).join("");
  const pendingCount = admin ? users.filter((u) => u.status === "pending").length : 0;
  const fetchReqCount = admin ? users.filter((u) => u.fetchAccess === "requested").length : 0;
  const notices = [
    admin && gbNew > 0 ? `<div class="notice">[留言板] 有 <b>${gbNew}</b> 条新留言，<a href="/guestbook" style="color:var(--cyan)">点这里去看</a></div>` : "",
    admin && pendingCount > 0 ? `<div class="notice">[用户管理] 有 <b>${pendingCount}</b> 个注册申请待批准，<a href="/users" style="color:var(--cyan)">点这里去处理</a></div>` : "",
    admin && fetchReqCount > 0 ? `<div class="notice">[远程抓取] 有 <b>${fetchReqCount}</b> 个使用申请待批准，<a href="/users" style="color:var(--cyan)">点这里去处理</a></div>` : "",
  ].join("");

  const body = `
      <h1>文件分享站<span class="en">FILESHARE</span></h1>
      <div class="tagline">// 上传文件生成分享链接，别人点开就能下载</div>
      ${notices}
      <div class="usage">
        <div class="usage-top">${usageTop}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
      </div>
      <div id="drop">
        <div class="icon"><svg viewBox="0 0 24 24" fill="none" stroke="#00ff9d" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 14.899A7 7 0 1 1 15.71 8h1.79a4.5 4.5 0 0 1 2.5 8.242"/><path d="M12 12v9"/><path d="m16 16-4-4-4 4"/></svg></div>
        <div class="big">[+] 把文件拖到这里，或点击选择文件</div>
        <div class="small">单个文件上限 ${admin ? "1GB" : user.maxFileMB + " MB（你的账号限制）"} · 上传后自动生成分享链接 · 密码、有效期、次数在文件卡片上随时改</div>
        <input id="file" type="file" style="display:none">
      </div>
      <div id="progress"><div class="pname" id="pname"></div><div id="pfill-wrap"><div id="pfill"></div></div></div>
      <div class="pwrow">
        <span>[ACCOUNT] 当前账号 <b style="color:var(--green)">${esc(user.username)}</b>（${admin ? "管理员" : "注册会员"}）${user.email ? ` · 邮箱 ${esc(user.email)}` : ""}</span>
        <span style="margin-left:auto;display:flex;gap:8px">
          <button class="btn" onclick="myUsername()">改账号名</button>
          <button class="btn" onclick="myPassword()">改我的密码</button>
        </span>
      </div>
      ${visible.length === 0 ? `<div class="empty"><div class="big">[ EMPTY ]</div><div>还没有文件，先上传一个试试</div></div>` : `<div class="list-title">共 ${visible.length} 个文件</div>${cards}`}
      <footer>// 知道链接的人都能下载，别把网址到处公开<br>// 免费档每月下载流量 10GB，超了当月暂停、下月恢复</footer>`;
  const barRight = topBar(user);
  return shell("文件分享站 // FILESHARE", body + `
<div id="preview" class="pv-overlay" style="display:none">
  <div class="pv-win">
    <div class="term-bar"><span class="dot r"></span><span class="dot y"></span><span class="dot g"></span><span class="term-title" id="pv-title">preview</span><button class="pv-close" onclick="closePreview()" title="关闭">×</button></div>
    <div class="pv-body" id="pv-body"></div>
  </div>
</div>
<script>
  const drop = document.getElementById('drop');
  const input = document.getElementById('file');
  const toast = document.getElementById('toast');
  const progress = document.getElementById('progress');
  const pname = document.getElementById('pname');
  const pfill = document.getElementById('pfill');
  let toastTimer;
  function showToast(text) { toast.textContent = text; toast.classList.add('show'); clearTimeout(toastTimer); toastTimer = setTimeout(() => toast.classList.remove('show'), 2600); }
  async function pj(r) { const t = await r.text(); try { return JSON.parse(t); } catch (_) { return { error: 'HTTP ' + r.status + ' ' + t.slice(0, 120) }; } }
  drop.addEventListener('click', () => input.click());
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); if (e.dataTransfer.files[0]) upload(e.dataTransfer.files[0]); });
  input.addEventListener('change', () => { if (input.files[0]) upload(input.files[0]); });
  function uploadMeta() { return { expiresHours: 0, password: '', maxDownloads: 0 }; }
  async function upload(file) {
    if (file.size > 1024 * 1024 * 1024) { showToast('[ERROR] 文件超过 1GB 上限'); return; }
    const meta = Object.assign({ name: file.name, type: file.type || 'application/octet-stream', size: file.size }, uploadMeta());
    progress.style.display = 'block';
    pname.textContent = '> uploading ' + file.name + ' …';
    pfill.style.width = '0%';
    try {
      const r = await fetch('/api/upload-url', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(meta) });
      const j = await pj(r); if (!r.ok) throw new Error(j.error || 'upload-url failed');
      await putDirect(j.putUrl, file, meta.type);
      const r2 = await fetch('/api/complete', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(Object.assign({ token: j.token }, meta)) });
      const j2 = await pj(r2); if (!r2.ok) throw new Error(j2.error || 'complete failed');
      progress.style.display = 'none';
      flashToast('上传成功');
      location.reload();
    } catch (e) {
      if (e && e.message && !/put/i.test(e.message)) { progress.style.display = 'none'; showToast('[ERROR] ' + e.message); return; }
      uploadViaServer(file, meta);
    }
  }
  function putDirect(url, file, type) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('PUT', url);
      xhr.setRequestHeader('content-type', type);
      xhr.upload.onprogress = (e) => { if (e.lengthComputable) pfill.style.width = Math.round(e.loaded / e.total * 100) + '%'; };
      xhr.onload = () => { if (xhr.status >= 200 && xhr.status < 300) resolve(); else reject(new Error('put ' + xhr.status)); };
      xhr.onerror = () => reject(new Error('put network'));
      xhr.send(file);
    });
  }
  function uploadViaServer(file, meta) {
    pfill.style.width = '0%';
    const q = new URLSearchParams({ expiresHours: String(meta.expiresHours), password: meta.password, maxDownloads: String(meta.maxDownloads) });
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/upload?' + q);
    xhr.setRequestHeader('x-file-name', encodeURIComponent(file.name));
    xhr.setRequestHeader('x-file-type', file.type || 'application/octet-stream');
    xhr.upload.onprogress = (e) => { if (e.lengthComputable) pfill.style.width = Math.round(e.loaded / e.total * 100) + '%'; };
    xhr.onload = () => {
      progress.style.display = 'none';
      if (xhr.status === 200) { flashToast('上传成功'); location.reload(); }
      else { let msg = '上传失败'; try { msg = JSON.parse(xhr.responseText).error || msg; } catch (_) {} showToast('[ERROR] ' + msg); }
    };
    xhr.onerror = () => { progress.style.display = 'none'; showToast('[ERROR] 上传失败，检查网络后重试'); };
    xhr.send(file);
  }
  function copyLink(token) { navigator.clipboard.writeText(location.origin + '/s/' + token).then(() => showToast('已复制')); }
  function togglePw(token) { const el = document.getElementById('pw-' + token); el.style.display = el.style.display === 'none' ? 'inline' : 'none'; }
  function setFilePassword(token, has) {
    openModal(has ? '修改下载密码' : '设置下载密码', [{ id: 'pw', label: has ? '新密码（留空 = 取消密码）' : '下载密码', type: 'text', placeholder: '输入密码' }], '保存', async function (v) {
      const r = await fetch('/api/file-password/' + token, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: v.pw }) });
      if (r.ok) { flashToast('密码已更新'); location.reload(); } else showToast('[ERROR] 设置失败');
    });
  }
  function editExpiry(token) {
    openModal('设置有效期', [{ id: 'hours', label: '从现在起的小时数（留空 = 永不过期）', type: 'number', placeholder: '如 24' }], '保存', async function (v) {
      const hours = v.hours.trim() === '' ? null : Number(v.hours);
      if (hours !== null && !(hours > 0)) { showToast('[ERROR] 小时数要大于 0'); return; }
      const r = await fetch('/api/file-limits/' + token, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ expiresHours: hours }) });
      if (r.ok) { flashToast('有效期已更新'); location.reload(); } else showToast('[ERROR] 更新失败');
    });
  }
  function editMax(token) {
    openModal('设置下载次数上限', [{ id: 'n', label: '最多下载次数（留空 = 不限）', type: 'number', placeholder: '如 5' }], '保存', async function (v) {
      const n = v.n.trim() === '' ? null : Math.floor(Number(v.n));
      if (n !== null && !(n > 0)) { showToast('[ERROR] 次数要大于 0'); return; }
      const r = await fetch('/api/file-limits/' + token, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ maxDownloads: n }) });
      if (r.ok) { flashToast('下载次数上限已更新'); location.reload(); } else showToast('[ERROR] 更新失败');
    });
  }
  function del(token) {
    confirmModal('删除文件', '确定要删除这个文件吗？删了就找不回来了。', async function () {
      const r = await fetch('/api/delete/' + token, { method: 'POST' });
      if (r.ok) { flashToast('已删除'); location.reload(); } else showToast('[ERROR] 删除失败');
    });
  }
  function myPassword() {
    openModal('修改我的密码', [
      { id: 'old', label: '当前密码', type: 'password' },
      { id: 'nw', label: '新密码（至少 4 位）', type: 'password' },
      { id: 'nw2', label: '再输一次新密码', type: 'password' },
    ], '保存', async function (v) {
      if (v.nw !== v.nw2) { alertModal('两次输入不一致', '两次输入的新密码不一样，请重新修改。'); return; }
      const r = await fetch('/api/my-password', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ oldPassword: v.old, newPassword: v.nw }) });
      const j = await pj(r);
      if (r.ok) { flashToast('密码已修改'); location.reload(); } else showToast('[ERROR] ' + (j.error || '修改失败'));
    });
  }
  function myUsername() {
    openModal('修改账号名', [
      { id: 'n1', label: '新账号名（3-20 位字母/数字/下划线）', type: 'text' },
      { id: 'n2', label: '再输一次新账号名', type: 'text' },
    ], '保存', async function (v) {
      if (v.n1 !== v.n2) { alertModal('两次输入不一致', '两次输入的新账号名不一样，请重新修改。'); return; }
      const r = await fetch('/api/my-username', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ newUsername: v.n1.trim() }) });
      const j = await pj(r);
      if (r.ok) { flashToast('账号名已修改'); location.reload(); } else alertModal('修改失败', j.error || '请重试');
    });
  }
  function preview(token, tag) {
    const card = document.querySelector('[data-token="' + token + '"]');
    document.getElementById('pv-title').textContent = card ? card.querySelector('.fname').textContent : 'preview';
    document.getElementById('preview').style.display = 'flex';
    if (card && card.dataset.locked === '1') {
      const body = document.getElementById('pv-body');
      body.innerHTML = '<div class="pv-lock"><div class="big">[LOCKED] 这个文件有密码</div><div class="small">输入下载密码后按回车</div><input id="pv-pw" type="password" placeholder="下载密码"><div class="err" id="pv-err"></div></div>';
      const input = document.getElementById('pv-pw');
      input.focus();
      input.addEventListener('keydown', async (e) => {
        if (e.key !== 'Enter') return;
        const r = await fetch('/unlock/' + token, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: input.value }) });
        if (r.ok) loadPreview(token, tag); else document.getElementById('pv-err').textContent = '[ERROR] 密码不对，再试一次';
      });
      return;
    }
    loadPreview(token, tag);
  }
  function loadPreview(token, tag) {
    const body = document.getElementById('pv-body');
    const url = '/view/' + token;
    if (tag === 'IMG') body.innerHTML = '<img src="' + url + '">';
    else if (tag === 'VID') body.innerHTML = '<video src="' + url + '" controls></video>';
    else if (tag === 'AUD') body.innerHTML = '<audio src="' + url + '" controls></audio>';
    else if (tag === 'PDF') body.innerHTML = '<iframe src="' + url + '"></iframe>';
    else {
      body.innerHTML = '<pre>加载中…</pre>';
      fetch(url).then(r => r.text()).then(t => {
        body.innerHTML = '';
        const pre = document.createElement('pre');
        pre.textContent = t.slice(0, 100000) + (t.length > 100000 ? '\\n…（太长，只显示前 100KB）' : '');
        body.appendChild(pre);
      }).catch(() => { body.innerHTML = '<pre>[ERROR] 预览加载失败</pre>'; });
    }
  }
  function closePreview() { document.getElementById('preview').style.display = 'none'; document.getElementById('pv-body').innerHTML = ''; }
  document.getElementById('preview').addEventListener('click', (e) => { if (e.target.id === 'preview') closePreview(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closePreview(); });
</script>`, barRight);
}

// ---------- users page (admin) ----------
function usersPage(admin: UserRow, users: UserRow[], shares: ShareRow[]): string {
  const usedBy = new Map<string, number>();
  for (const f of shares) usedBy.set(f.owner ?? "admin", (usedBy.get(f.owner ?? "admin") ?? 0) + f.size);
  const pending = users.filter((u) => u.status === "pending");
  const members = users.filter((u) => u.status === "approved" && u.role !== "admin");
  const pendingHtml = pending.length === 0
    ? `<div class="empty"><div class="big">[ NONE ]</div><div>暂时没有待批准的申请</div></div>`
    : pending.map((u) => `
      <div class="pwrow"><span>[申请] <b style="color:var(--green)">${esc(u.username)}</b>${u.email ? ` · ${esc(u.email)}` : ""} · ${u.createdAt.toLocaleString("zh-CN", { hour12: false })}</span>
      <span style="margin-left:auto;display:flex;gap:8px"><button class="btn primary" onclick="approveUser(${u.id})">批准</button><button class="btn danger" onclick="rejectUser(${u.id},'${esc(u.username)}')">拒绝</button></span></div>`).join("");
  const memberCards = members.map((u) => `
      <div class="card">
        <div class="tag doc">[USR]</div>
        <div class="meta">
          <div class="fname">${esc(u.username)}</div>
          <div class="fsub">已用 ${fmtSize(usedBy.get(u.username) ?? 0)} / 配额 ${u.quotaMB} MB · 单文件上限 ${u.maxFileMB} MB · 允许类型 ${u.allowedTypes ? esc(u.allowedTypes) : "不限"}${u.email ? ` · 邮箱 ${esc(u.email)}` : ""} · 远程抓取：${u.fetchAccess === "approved" ? "已开通" : u.fetchAccess === "requested" ? "<span style=\"color:#febc2e\">申请中</span>" : "未开通"} <span class="pwshow" id="upw-${u.id}" style="display:none">密码：${esc(u.password)}</span></div>
        </div>
        <div class="actions">
          <button class="btn" onclick="toggleUserPw(${u.id})" title="查看密码">👁</button>
          ${u.fetchAccess === "requested" ? `<button class="btn primary" onclick="fetchAccess(${u.id},'approved')">批准抓取</button><button class="btn" onclick="fetchAccess(${u.id},'none')">拒绝</button>` : u.fetchAccess === "approved" ? `<button class="btn" onclick="fetchAccess(${u.id},'none')">收回抓取</button>` : `<button class="btn" onclick="fetchAccess(${u.id},'approved')">开通抓取</button>`}
          <button class="btn" onclick="userPassword(${u.id},'${esc(u.username)}')">改密码</button>
          <button class="btn" onclick="userLimits(${u.id},'${esc(u.username)}',${u.quotaMB},${u.maxFileMB},'${esc(u.allowedTypes)}')">配额</button>
          <button class="btn danger" onclick="deleteUser(${u.id},'${esc(u.username)}')">删除</button>
        </div>
      </div>`).join("");
  const body = `
      <h1 style="font-size:24px">用户管理<span class="en">USERS</span></h1>
      <div class="tagline">// 批准注册申请、管理会员的密码和配额</div>
      <div class="list-title">待批准的注册申请 — ${pending.length} 个</div>
      ${pendingHtml}
      <div class="list-title">注册会员 — ${members.length} 人</div>
      ${memberCards || `<div class="empty"><div class="big">[ EMPTY ]</div><div>还没有注册会员</div></div>`}
<script>
  var toastEl = document.getElementById('toast');
  function showToast(t) { toastEl.textContent = t; toastEl.classList.add('show'); setTimeout(function () { toastEl.classList.remove('show'); }, 2600); }
  async function approveUser(id) { var r = await fetch('/api/users/' + id + '/approve', { method: 'POST' }); if (r.ok) { flashToast('已批准'); location.reload(); } else showToast('[ERROR] 操作失败'); }
  async function fetchAccess(id, access) { var r = await fetch('/api/users/' + id + '/fetch-access', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ access: access }) }); if (r.ok) { flashToast('已处理'); location.reload(); } else showToast('[ERROR] 操作失败'); }
  function toggleUserPw(id) { var el = document.getElementById('upw-' + id); el.style.display = el.style.display === 'none' ? 'inline' : 'none'; }
  function rejectUser(id, name) { confirmModal('拒绝申请', '拒绝并删除 ' + name + ' 的注册申请？', async function () { var r = await fetch('/api/users/' + id + '/reject', { method: 'POST' }); if (r.ok) { flashToast('已拒绝'); location.reload(); } else showToast('[ERROR] 操作失败'); }); }
  function userPassword(id, name) {
    openModal('给会员改密码', [
      { id: 'pw', label: '给 ' + name + ' 设置新密码（至少 4 位）', type: 'text' },
      { id: 'pw2', label: '再输一次新密码', type: 'text' },
    ], '保存', async function (v) {
      if (!v.pw) return;
      if (v.pw !== v.pw2) { alertModal('两次输入不一致', '两次输入的新密码不一样，请重新修改。'); return; }
      var r = await fetch('/api/users/' + id + '/password', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: v.pw }) });
      if (r.ok) { flashToast('密码已修改'); location.reload(); } else showToast('[ERROR] 改密失败');
    });
  }
  function userLimits(id, name, quotaMB, maxFileMB, allowedTypes) {
    openModal('会员配额 · ' + name, [
      { id: 'q', label: '总空间（MB）', type: 'number', value: String(quotaMB) },
      { id: 'm', label: '单文件上限（MB）', type: 'number', value: String(maxFileMB) },
      { id: 't', label: '允许类型（扩展名逗号分隔，留空 = 不限），如 zip,mp4,pdf', type: 'text', value: allowedTypes },
    ], '保存', async function (v) {
      var r = await fetch('/api/users/' + id + '/limits', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ quotaMB: Number(v.q) || 0, maxFileMB: Number(v.m) || 0, allowedTypes: v.t }) });
      if (r.ok) { flashToast('配额已更新'); location.reload(); } else showToast('[ERROR] 更新失败');
    });
  }
  function deleteUser(id, name) {
    confirmModal('删除会员', '删除会员 ' + name + '？他上传的文件也会一起删除！', async function () {
      var r = await fetch('/api/users/' + id + '/delete', { method: 'POST' });
      if (r.ok) { flashToast('已删除'); location.reload(); } else showToast('[ERROR] 删除失败');
    });
  }
</script>`;
  const barRight = topBar(admin);
  return shell("用户管理 · 文件分享站", body, barRight);
}

// ---------- settings page (admin) ----------
async function settingsPage(admin: UserRow, reqOrigin: string): Promise<string> {
  const host = (await getCfg("smtp_host")) ?? "";
  const port = (await getCfg("smtp_port")) ?? "465";
  const secure = (await getCfg("smtp_secure")) !== "0";
  const user = (await getCfg("smtp_user")) ?? "";
  const hasPass = !!(await getCfg("smtp_pass"));
  let cronKey = await getCfg("cron_key");
  if (!cronKey) { cronKey = randomBytes(12).toString("hex"); await setCfg("cron_key", cronKey); }
  const cronUrl = `${reqOrigin}/api/cron?key=${cronKey}`;
  const body = `
      <h1 style="font-size:24px">设置<span class="en">SETTINGS</span></h1>
      <div class="tagline">// 发信邮箱（注册验证码 / 找回密码）和定时抓取的触发设置</div>
      <div class="list-title">发信邮箱（SMTP）</div>
      <form method="post" action="/settings/smtp" class="formgrid" onsubmit="flashToast('邮箱设置已保存')">
        <div class="optgrid" style="grid-template-columns:1fr 1fr 1fr">
          <div><label>邮箱服务商（选了自动填服务器）</label>
            <select id="smtpPreset">
              <option value="">自定义</option>
              <option value="smtp.qq.com|465|1">QQ 邮箱</option>
              <option value="smtp.163.com|465|1">163 邮箱</option>
              <option value="smtp.gmail.com|465|1">Gmail</option>
              <option value="smtp.office365.com|587|0">Outlook / Office365</option>
            </select></div>
          <div><label>服务器地址</label><input name="host" id="smtpHost" value="${esc(host)}" placeholder="smtp.qq.com"></div>
          <div><label>端口</label><input name="port" id="smtpPort" type="number" value="${esc(port)}"></div>
          <div><label>加密方式</label>
            <select name="secure" id="smtpSecure">
              <option value="1" ${secure ? "selected" : ""}>SSL（465 端口常用）</option>
              <option value="0" ${secure ? "" : "selected"}>STARTTLS（587 端口常用）</option>
            </select></div>
          <div><label>发信邮箱账号</label><input name="user" value="${esc(user)}" placeholder="你的邮箱地址"></div>
          <div><label>授权码 / 密码${hasPass ? "（已保存，留空 = 不改）" : ""}</label><input name="pass" type="password" placeholder="${hasPass ? "留空表示不修改" : "邮箱的 SMTP 授权码"}"></div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="btn primary" type="submit" style="padding:10px 22px">保存邮箱设置</button>
          <button class="btn" type="button" onclick="testSmtp()">发送测试邮件</button>
        </div>
        <div class="tagline" style="margin-top:10px">// QQ/163 邮箱要先在邮箱设置里开启 SMTP，再生成授权码填进来（不是登录密码）</div>
      </form>
      <div class="list-title">定时抓取触发（给 cron-job.org 用）</div>
      <div class="pwrow" style="align-items:flex-start">
        <span style="flex:1;min-width:260px">触发网址（每小时访问一次这个网址，到期的抓取任务就会自动跑）：<br><span class="pwshow" style="word-break:break-all">${esc(cronUrl)}</span></span>
        <span style="display:flex;gap:8px"><button class="btn" type="button" onclick="copyCron()">复制</button><button class="btn danger" type="button" onclick="regenCron()">重新生成密钥</button></span>
      </div>
      <div class="tagline">// 用法：去 cron-job.org 免费注册 → Create cronjob → 网址填上面这个 → 每 1 小时执行一次。密钥泄露了就点重新生成，旧的立即失效（记得把 cron-job.org 里的网址也换成新的）</div>
<script>
  var toastEl = document.getElementById('toast');
  function showToast(t) { toastEl.textContent = t; toastEl.classList.add('show'); setTimeout(function () { toastEl.classList.remove('show'); }, 3000); }
  document.getElementById('smtpPreset').addEventListener('change', function () {
    if (!this.value) return;
    var p = this.value.split('|');
    document.getElementById('smtpHost').value = p[0];
    document.getElementById('smtpPort').value = p[1];
    document.getElementById('smtpSecure').value = p[2];
  });
  async function testSmtp() {
    showToast('正在发送测试邮件…');
    var r = await fetch('/api/settings/smtp-test', { method: 'POST' });
    var j = {}; try { j = await r.json(); } catch (_) {}
    if (r.ok) showToast('[OK] 测试邮件已发出，去发信邮箱的收件箱/已发送看看'); else showToast('[ERROR] ' + (j.error || '发送失败'));
  }
  function copyCron() { navigator.clipboard.writeText(${JSON.stringify(cronUrl)}).then(function () { showToast('已复制'); }); }
  function regenCron() {
    confirmModal('重新生成密钥', '旧的触发网址会立即失效，cron-job.org 里的也要换成新的，确定吗？', async function () {
      var r = await fetch('/api/settings/cron-key', { method: 'POST' });
      if (r.ok) { flashToast('新密钥已生成，记得更新 cron-job.org 里的网址'); location.reload(); } else showToast('[ERROR] 操作失败');
    });
  }
</script>`;
  const barRight = topBar(admin);
  return shell("设置 · 文件分享站", body, barRight);
}

// ---------- guestbook page ----------
function guestbookPage(viewer: UserRow | null, msgs: GuestRow[]): string {
  const admin = isAdmin(viewer);
  const items = msgs.map((m) => `
      <div class="msg">
        <span class="mname">${esc(m.name)}</span><span class="mtime">${m.createdAt.toLocaleString("zh-CN", { hour12: false })}</span>
        ${admin ? `<form method="post" action="/guestbook/delete/${m.id}" style="float:right" onsubmit="return false"><button class="btn danger" type="button" onclick="delMsg(${m.id})">删除</button></form>` : ""}
        <div class="mtext">${esc(m.content)}</div>
      </div>`).join("");
  const body = `
      <h1 style="font-size:24px">留言板<span class="en">GUESTBOOK</span></h1>
      <div class="tagline">// 不用登录也能留言，说点什么吧</div>
      <form method="post" action="/guestbook" class="formgrid" style="margin-bottom:18px">
        <div class="optgrid" style="grid-template-columns:220px 1fr">
          <div><label>你的昵称</label><input name="name" maxlength="20" value="${viewer ? esc(viewer.username) : ""}" placeholder="游客"></div>
          <div><label>留言内容（最多 500 字）</label><input name="content" maxlength="500" placeholder="写点什么…"></div>
        </div>
        <button class="btn primary" type="submit" style="padding:10px 26px">发表留言</button>
      </form>
      ${msgs.length === 0 ? `<div class="empty"><div class="big">[ EMPTY ]</div><div>还没有留言，来抢沙发</div></div>` : items}
<script>
  function delMsg(id) {
    confirmModal('删除留言', '确定删除这条留言吗？', function () {
      flashToast('留言已删除'); var f = document.createElement('form'); f.method = 'post'; f.action = '/guestbook/delete/' + id; document.body.appendChild(f); f.submit();
    });
  }
</script>`;
  const barRight = topBar(viewer);
  return shell("留言板 · 文件分享站", body, barRight);
}

// ---------- remote fetch apply page (member without access) ----------
function fetchApplyPage(user: UserRow): string {
  const requested = user.fetchAccess === "requested";
  const body = `
      <h1 style="font-size:24px">远程抓取<span class="en">FETCH</span></h1>
      <div class="tagline">// 这个功能要管理员批准后才能用</div>
      <div class="empty">
        <div class="big">[ ${requested ? "WAIT" : "LOCKED"} ]</div>
        <div>${requested ? "申请已经提交了，等管理员批准后就能用，批准后刷新这个页面" : "你还没有远程抓取的使用权限，点下面按钮向管理员申请"}</div>
        ${requested ? "" : `<div style="margin-top:16px"><button class="btn primary" style="padding:10px 26px" onclick="applyFetch()">申请使用远程抓取</button></div>`}
      </div>
<script>
  var toastEl = document.getElementById('toast');
  function showToast(t) { toastEl.textContent = t; toastEl.classList.add('show'); setTimeout(function () { toastEl.classList.remove('show'); }, 2600); }
  async function applyFetch() {
    var r = await fetch('/api/fetch-access/request', { method: 'POST' });
    if (r.ok) { flashToast('您的申请已提交成功'); location.reload(); } else showToast('[ERROR] 提交失败');
  }
</script>`;
  return shell("远程抓取 · 文件分享站", body, topBar(user));
}

// ---------- remote fetch page ----------
function fetchPage(user: UserRow, watches: WatchRow[]): string {
  const admin = isAdmin(user);
  const mine = admin ? watches : watches.filter((w) => w.owner === user.username);
  const modeText = (w: WatchRow) => w.mode === "interval" ? `每 ${w.intervalMin ?? "?"} 分钟` : w.mode === "daily" ? `每天 ${esc(w.dailyTime ?? "")}` : "仅手动";
  const cards = mine.map((w) => `
      <div class="card">
        <div class="tag aud">[URL]</div>
        <div class="meta">
          <div class="fname" title="${esc(w.url)}">${esc(w.url)}</div>
          <div class="fsub">${admin && w.owner !== user.username ? `所属 ${esc(w.owner)} · ` : ""}定时：${modeText(w)} · 保存：${w.saveMode === "keep" ? "保留每次" : "覆盖"}${w.retryEveryMin && w.retryForHours ? ` · 失败重试：每 ${w.retryEveryMin} 分钟/最多 ${w.retryForHours} 小时` : ""}${w.retryStartedAt ? ` · <span style="color:#e8b13c">重试中</span>` : ""} · 状态：${w.enabled ? "启用" : "停用"}${w.shareToken ? ` · <a href="/s/${esc(w.shareToken)}" style="color:var(--cyan)">分享页 /s/${esc(w.shareToken)}</a>` : " · 还没抓取过"}${w.lastStatus ? `<br>上次：${esc(w.lastStatus)}` : ""}</div>
        </div>
        <div class="actions">
          <button class="btn primary" onclick="runWatch(${w.id}, this)">立即抓取</button>
          ${w.shareToken ? `<button class="btn" onclick="copyShare('${esc(w.shareToken)}')">复制链接</button>` : ""}
          <button class="btn" onclick="renameWatch(${w.id}, '${esc(w.slug ?? w.shareToken ?? "")}')">固定短名</button>
          <button class="btn" onclick="watchSettings(${w.id}, '${w.mode}', ${w.intervalMin ?? 0}, '${esc(w.dailyTime ?? "")}', '${w.saveMode === "keep" ? "keep" : "overwrite"}', ${w.retryEveryMin ?? 0}, ${w.retryForHours ?? 0})">设置</button>
          <button class="btn" onclick="toggleWatch(${w.id})">${w.enabled ? "停用" : "启用"}</button>
          <button class="btn danger" onclick="deleteWatch(${w.id})">删除</button>
        </div>
      </div>`).join("");
  const body = `
      <h1 style="font-size:24px">远程抓取<span class="en">FETCH</span></h1>
      <div class="tagline">// 把文件网址存进来，手动或定时自动把文件抓回来生成分享链接，链接可以固定不变</div>
      <form id="watchForm" class="formgrid" style="margin-bottom:18px">
        <div class="optgrid" style="grid-template-columns:1fr 1fr">
          <div><label>文件网址（http/https 直链）</label><input id="wUrl" placeholder="https://example.com/file.zip"></div>
          <div><label>固定短名（可选，分享网址就是 /s/短名）</label><input id="wSlug" placeholder="如 abc.txt、美国.txt、3xui"><div class="hint">3-40 个字，可用中英文、数字、横杠、下划线和点号</div></div>
        </div>
        <button class="btn primary" type="button" id="addWatchBtn" onclick="addWatch()" style="padding:10px 26px">添加到抓取列表</button>
        <div class="hint" style="margin-top:8px">添加后在下面列表里操作：点「立即抓取」手动抓一次，点「设置」给每个网址单独配定时（间隔/每天定点）</div>
      </form>
      ${mine.length === 0 ? `<div class="empty"><div class="big">[ EMPTY ]</div><div>还没有抓取任务，先在上面添加一个网址</div></div>` : `<div class="list-title">抓取任务 — 共 ${mine.length} 个</div>${cards}`}
<script>
  var toastEl = document.getElementById('toast');
  function showToast(t) { toastEl.textContent = t; toastEl.classList.add('show'); setTimeout(function () { toastEl.classList.remove('show'); }, 3000); }
  async function pj(r) { var t = await r.text(); try { return JSON.parse(t); } catch (_) { return { error: 'HTTP ' + r.status }; } }
  async function addWatch() {
    var btn = document.getElementById('addWatchBtn');
    var body = { url: document.getElementById('wUrl').value.trim(), slug: document.getElementById('wSlug').value.trim() };
    if (!body.url) { showToast('[ERROR] 先填网址'); return; }
    btn.disabled = true; btn.textContent = '添加中…';
    var r = await fetch('/api/watches', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    var j = await pj(r);
    if (!r.ok) { btn.disabled = false; btn.textContent = '添加到抓取列表'; alertModal('添加失败', j.error || '添加失败，请重试'); return; }
    flashToast('已添加到抓取列表');
    location.reload();
  }
  function watchSettings(id, mode, intervalMin, dailyTime, saveMode, retryEveryMin, retryForHours) {
    document.getElementById('m-title').textContent = '抓取设置';
    var b = document.getElementById('m-fields');
    var selStyle = 'width:100%;background:var(--panel2);border:1px solid var(--border);border-radius:4px;color:var(--text);padding:9px 10px;font-family:inherit;font-size:13px;margin:5px 0 10px';
    b.innerHTML = '<label>抓取方式</label>' +
      '<select id="mf-wmode" style="' + selStyle + '">' +
      '<option value="manual">仅手动</option><option value="interval">间隔抓取</option><option value="daily">每天定点抓取</option></select>' +
      '<label>间隔分钟数（间隔抓取时用，至少 5）</label><input id="mf-winterval" type="number" min="5" placeholder="如 60">' +
      '<label>每天几点几分（定点抓取时用，新加坡时间）</label><input id="mf-wdaily" type="time">' +
      '<label>保存方式</label>' +
      '<select id="mf-wsave" style="' + selStyle + '">' +
      '<option value="overwrite">覆盖更新（链接不变，只留最新）</option><option value="keep">保留每次（旧版自动存档到文件列表）</option></select>' +
      '<label>失败重试：间隔分钟数（自动抓取失败后多久重试一次）</label><input id="mf-wretryevery" type="number" min="1" placeholder="如 10，留空 = 不重试">' +
      '<label>失败重试：最多持续小时数（超过就放弃）</label><input id="mf-wretryhours" type="number" min="0" step="0.5" placeholder="如 3，留空 = 不重试">';
    document.getElementById('mf-wmode').value = mode;
    if (intervalMin) document.getElementById('mf-winterval').value = intervalMin;
    if (dailyTime) document.getElementById('mf-wdaily').value = dailyTime;
    document.getElementById('mf-wsave').value = saveMode || 'overwrite';
    if (retryEveryMin) document.getElementById('mf-wretryevery').value = retryEveryMin;
    if (retryForHours) document.getElementById('mf-wretryhours').value = retryForHours;
    document.getElementById('m-ok').textContent = '保存';
    document.getElementById('m-cancel').style.display = '';
    _mOk = async function () {
      var body = { mode: document.getElementById('mf-wmode').value, intervalMin: Number(document.getElementById('mf-winterval').value || 0), dailyTime: document.getElementById('mf-wdaily').value, saveMode: document.getElementById('mf-wsave').value, retryEveryMin: Number(document.getElementById('mf-wretryevery').value || 0), retryForHours: Number(document.getElementById('mf-wretryhours').value || 0) };
      var r = await fetch('/api/watches/' + id + '/settings', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
      var j = await pj(r);
      if (r.ok) { flashToast('设置已保存'); location.reload(); } else alertModal('保存失败', j.error || '请重试');
    };
    document.getElementById('modal').classList.add('open');
  }
  async function runWatch(id, btn) {
    btn.disabled = true; btn.textContent = '抓取中…';
    var r = await fetch('/api/watches/' + id + '/run', { method: 'POST' });
    var j = await pj(r);
    if (r.ok) flashToast('抓取完成'); else showToast('[ERROR] ' + (j.status || j.error || ''));
    location.reload();
  }
  function copyShare(token) { navigator.clipboard.writeText(location.origin + '/s/' + token).then(function () { showToast('已复制'); }); }
  function renameWatch(id, cur) {
    openModal('设置固定短名', [{ id: 'slug', label: '分享网址 /s/短名（3-40 个字，中英文/数字/-/_/.，如 abc.txt）', type: 'text', value: cur, placeholder: '如 abc.txt' }], '保存', async function (v) {
      var r = await fetch('/api/watches/' + id + '/rename', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ slug: v.slug.trim() }) });
      var j = await pj(r);
      if (r.ok) { flashToast('固定短名已更新'); location.reload(); } else showToast('[ERROR] ' + (j.error || '改名失败'));
    });
  }
  async function toggleWatch(id) { var r = await fetch('/api/watches/' + id + '/toggle', { method: 'POST' }); if (r.ok) { flashToast('已更新'); location.reload(); } else showToast('[ERROR] 操作失败'); }
  function deleteWatch(id) {
    confirmModal('删除抓取任务', '只删除这个抓取任务，已经抓到的文件会保留在文件列表里，不受影响。确定删除？', async function () {
      var r = await fetch('/api/watches/' + id + '/delete', { method: 'POST' });
      if (r.ok) { flashToast('已删除'); location.reload(); } else showToast('[ERROR] 删除失败');
    });
  }
</script>`;
  const barRight = topBar(user);
  return shell("远程抓取 · 文件分享站", body, barRight);
}

// ---------- app & routes ----------
const app = new Hono();
app.onError((err, c) => {
  console.error(err);
  return c.json({ error: String((err as Error)?.message || err) }, 500);
});

app.get("/health", (c) => c.json({ ok: true }));

app.get("/", async (c) => {
  await ensureAdmin();
  const user = await getSessionUser(c);
  if (!user) {
    return c.html(loginPage({
      err: c.req.query("err") === "1",
      pending: c.req.query("pending") === "1",
      regok: c.req.query("regok") === "1",
      regerr: c.req.query("regerr"),
    }));
  }
  const shares = await listShares();
  const users = isAdmin(user) ? await listUsers() : [];
  const gbNew = isAdmin(user) ? await guestNewCount() : 0;
  return c.html(homePage(user, shares, users, c, gbNew));
});

app.post("/login", async (c) => {
  await ensureAdmin();
  const body = await c.req.parseBody();
  const username = String(body["username"] ?? "").trim();
  const password = String(body["password"] ?? "");
  const user = await findUser(username);
  if (!user || user.password !== password) return c.redirect("/?err=1");
  if (user.status !== "approved") return c.redirect("/?pending=1");
  c.header("set-cookie", sessionCookie(user));
  return c.redirect("/");
});

app.post("/register", async (c) => {
  await ensureAdmin();
  const body = await c.req.parseBody();
  const username = String(body["username"] ?? "").trim();
  const password = String(body["password"] ?? "");
  const email = String(body["email"] ?? "").trim().toLowerCase();
  const code = String(body["code"] ?? "").trim();
  const fail = (msg: string) => c.redirect(`/?regerr=${encodeURIComponent(msg)}`);
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) return fail("账号要用 3-20 位字母、数字或下划线");
  if (password.length < 4) return fail("密码至少 4 位");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail("邮箱格式不对");
  if (await findUser(username)) return fail("这个账号已经被注册或正在申请中");
  if (!(await checkVerifyCode(email, "register", code))) return fail("邮箱验证码不对或已过期，先点发送验证码");
  await db.orm.public.AppUser.create({ username, password, email, role: "member", status: "pending", quotaMB: 500, maxFileMB: 100, allowedTypes: "" });
  return c.redirect("/?regok=1");
});

// ---------- email codes & password reset ----------
app.post("/api/send-code", async (c) => {
  const { email = "", purpose = "", username = "" } = await c.req.json().catch(() => ({}));
  const em = String(email).trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em)) return c.json({ error: "邮箱格式不对" }, 400);
  if (purpose !== "register" && purpose !== "reset") return c.json({ error: "参数不对" }, 400);
  if (purpose === "reset") {
    const uname = String(username).trim();
    const u = uname ? await findUser(uname) : (await listUsers()).find((x) => x.email === em) ?? null;
    if (!u || u.status !== "approved" || !u.email || u.email !== em) {
      return c.json({ error: "该账号未注册或邮箱不匹配，不能发送验证码" }, 400);
    }
  }
  // 60s rate limit per email+purpose
  try {
    const rows: any[] = await db.orm.public.VerifyCode.select("email", "purpose", "createdAt")
      .orderBy((v: any) => v.createdAt.desc()).limit(200).all();
    const last = rows.find((r) => r.email === em && r.purpose === purpose);
    if (last && Date.now() - new Date(last.createdAt).getTime() < 60_000) return c.json({ error: "发得太频繁了，等 1 分钟再试" }, 429);
  } catch {}
  if (purpose === "register") {
    const taken = (await listUsers()).some((u) => u.email === em);
    if (taken) return c.json({ error: "这个邮箱已经注册过了" }, 400);
  }
  const err = await sendCodeMail(em, purpose);
  if (err) return c.json({ error: err }, 400);
  return c.json({ ok: true });
});

app.post("/api/reset-password", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const username = String(body.username ?? "").trim();
  const email = String(body.email ?? "").trim().toLowerCase();
  const code = String(body.code ?? "").trim();
  const newPassword = String(body.newPassword ?? "");
  const user = await findUser(username);
  if (!user) return c.json({ error: "账号不存在" }, 404);
  if (!user.email || user.email !== email) return c.json({ error: "邮箱和这个账号对不上" }, 400);
  if (newPassword.length < 4) return c.json({ error: "新密码至少 4 位" }, 400);
  if (!(await checkVerifyCode(email, "reset", code))) return c.json({ error: "验证码不对或已过期" }, 400);
  await db.orm.public.AppUser.where({ username }).update({ password: newPassword });
  return c.json({ ok: true });
});

// ---------- separate pages ----------
app.get("/users", async (c) => {
  const user = await getSessionUser(c);
  if (!user) return c.redirect("/");
  if (!isAdmin(user)) return c.redirect("/");
  return c.html(usersPage(user, await listUsers(), await listShares(1000)));
});

app.get("/settings", async (c) => {
  const user = await getSessionUser(c);
  if (!user || !isAdmin(user)) return c.redirect("/");
  const origin = new URL(c.req.url).origin;
  return c.html(await settingsPage(user, origin));
});

app.post("/settings/smtp", async (c) => {
  const admin = await requireAdmin(c);
  if (admin instanceof Response) return admin;
  const body = await c.req.parseBody();
  await setCfg("smtp_host", String(body["host"] ?? "").trim());
  await setCfg("smtp_port", String(Number(body["port"] ?? 465) || 465));
  await setCfg("smtp_secure", String(body["secure"] ?? "1") === "0" ? "0" : "1");
  await setCfg("smtp_user", String(body["user"] ?? "").trim());
  const pass = String(body["pass"] ?? "");
  if (pass) await setCfg("smtp_pass", pass);
  return c.redirect("/settings");
});

app.post("/api/settings/smtp-test", async (c) => {
  const admin = await requireAdmin(c);
  if (admin instanceof Response) return admin;
  const smtp = await loadSmtp();
  if (!smtp) return c.json({ error: "先把邮箱设置填完整并保存" }, 400);
  try {
    await sendMail(smtp, smtp.user, "文件分享站 · 测试邮件", "这是一封测试邮件，收到说明发信邮箱配置没问题。");
    return c.json({ ok: true });
  } catch (e) {
    return c.json({ error: `发送失败：${String((e as Error)?.message || e)}` }, 400);
  }
});

app.post("/api/settings/cron-key", async (c) => {
  const admin = await requireAdmin(c);
  if (admin instanceof Response) return admin;
  await setCfg("cron_key", randomBytes(12).toString("hex"));
  return c.json({ ok: true });
});

app.get("/guestbook", async (c) => {
  const user = await getSessionUser(c);
  const msgs = await listGuestMessages(100);
  if (isAdmin(user) && msgs.length > 0) await setCfg("gb_last_seen", String(msgs[0]!.id));
  return c.html(guestbookPage(user, msgs));
});

app.post("/guestbook", async (c) => {
  const body = await c.req.parseBody();
  const name = String(body["name"] ?? "").trim().slice(0, 20) || "游客";
  const content = String(body["content"] ?? "").trim().slice(0, 500);
  if (content) {
    await db.orm.public.GuestMessage.create({ name, content }).catch(() => {});
  }
  return c.redirect("/guestbook");
});

app.post("/guestbook/delete/:id", async (c) => {
  const admin = await requireAdmin(c);
  if (admin instanceof Response) return c.redirect("/guestbook");
  const id = Number(c.req.param("id"));
  try { await db.orm.public.GuestMessage.where({ id }).delete(); } catch {}
  return c.redirect("/guestbook");
});

app.get("/fetch", async (c) => {
  const user = await getSessionUser(c);
  if (!user) return c.redirect("/");
  if (!canUseFetch(user)) return c.html(fetchApplyPage(user));
  return c.html(fetchPage(user, await listWatches()));
});

app.post("/api/fetch-access/request", async (c) => {
  const user = await requireUser(c);
  if (user instanceof Response) return user;
  if (isAdmin(user)) return c.json({ ok: true });
  if (user.fetchAccess === "none") {
    await db.orm.public.AppUser.where({ username: user.username }).update({ fetchAccess: "requested" });
  }
  return c.json({ ok: true });
});

// ---------- watches API ----------
async function loadWatch(c: any): Promise<{ user: UserRow; watch: WatchRow } | Response> {
  const user = await requireUser(c);
  if (user instanceof Response) return user;
  if (!canUseFetch(user)) return c.json({ error: "远程抓取需要管理员批准后才能使用" }, 403);
  const id = Number(c.req.param("id"));
  const w = (await listWatches()).find((x) => x.id === id);
  if (!w) return c.json({ error: "任务不存在" }, 404);
  if (!isAdmin(user) && w.owner !== user.username) return c.json({ error: "只能管理自己的抓取任务" }, 403);
  return { user, watch: w };
}

app.post("/api/watches", async (c) => {
  const user = await requireUser(c);
  if (user instanceof Response) return user;
  if (!canUseFetch(user)) return c.json({ error: "远程抓取需要管理员批准后才能使用" }, 403);
  const body = await c.req.json().catch(() => ({}));
  const url = String(body.url ?? "").trim();
  if (!/^https?:\/\//i.test(url)) return c.json({ error: "网址要以 http:// 或 https:// 开头" }, 400);
  const slug = String(body.slug ?? "").trim();
  if (slug) {
    if (!validSlug(slug)) return c.json({ error: "短名要用 3-40 个字，可用中英文、数字、横杠、下划线和点号，如 abc.txt" }, 400);
    if (await findShare(slug)) return c.json({ error: "这个短名已经被占用了，换一个" }, 400);
    const dup = (await listWatches()).some((w) => w.slug === slug);
    if (dup) return c.json({ error: "这个短名已经被别的任务用了" }, 400);
  }
  const mode = ["manual", "interval", "daily"].includes(String(body.mode)) ? String(body.mode) : "manual";
  const row: any = await db.orm.public.WatchUrl.create({
    url, owner: user.username, slug: slug || null, mode,
    intervalMin: mode === "interval" ? Math.max(5, Math.floor(Number(body.intervalMin) || 0)) || null : null,
    dailyTime: mode === "daily" ? String(body.dailyTime || "") || null : null,
    enabled: true,
  });
  return c.json({ ok: true, id: row?.id });
});

app.post("/api/watches/:id/run", async (c) => {
  const r = await loadWatch(c);
  if (r instanceof Response) return r;
  const status = await runWatch(r.watch);
  return c.json({ ok: !status.startsWith("失败"), status });
});

app.post("/api/watches/:id/settings", async (c) => {
  const r = await loadWatch(c);
  if (r instanceof Response) return r;
  const body = await c.req.json().catch(() => ({}));
  const mode = ["manual", "interval", "daily"].includes(String(body.mode)) ? String(body.mode) : "manual";
  const rawInterval = Math.floor(Number(body.intervalMin) || 0);
  if (mode === "interval" && rawInterval < 5) return c.json({ error: "间隔抓取要填间隔分钟数，至少 5 分钟" }, 400);
  const dailyTime = mode === "daily" ? String(body.dailyTime || "") : "";
  if (mode === "daily" && !/^\d{2}:\d{2}$/.test(dailyTime)) return c.json({ error: "定点抓取要选每天几点几分" }, 400);
  const saveMode = body.saveMode === "keep" ? "keep" : "overwrite";
  const retryEvery = Math.floor(Number(body.retryEveryMin) || 0);
  const retryHours = Number(body.retryForHours) || 0;
  if ((retryEvery > 0) !== (retryHours > 0)) return c.json({ error: "失败重试的「间隔分钟」和「持续小时」要一起填，或都留空关闭" }, 400);
  if (retryEvery > 0 && retryEvery < 1) return c.json({ error: "重试间隔至少 1 分钟" }, 400);
  if (retryHours > 24 * 7) return c.json({ error: "重试持续时间最多 168 小时（7 天）" }, 400);
  await db.orm.public.WatchUrl.where({ id: r.watch.id }).update({
    mode, saveMode,
    intervalMin: mode === "interval" ? rawInterval : null,
    dailyTime: mode === "daily" ? dailyTime : null,
    retryEveryMin: retryEvery > 0 ? retryEvery : null,
    retryForHours: retryHours > 0 ? retryHours : null,
    ...(retryEvery <= 0 ? { retryStartedAt: null } : {}),
  });
  return c.json({ ok: true });
});

app.post("/api/watches/:id/toggle", async (c) => {
  const r = await loadWatch(c);
  if (r instanceof Response) return r;
  await db.orm.public.WatchUrl.where({ id: r.watch.id }).update({ enabled: !r.watch.enabled });
  return c.json({ ok: true });
});

app.post("/api/watches/:id/rename", async (c) => {
  const r = await loadWatch(c);
  if (r instanceof Response) return r;
  const { slug = "" } = await c.req.json().catch(() => ({}));
  const s = String(slug).trim();
  if (!validSlug(s)) return c.json({ error: "短名要用 3-40 个字，可用中英文、数字、横杠、下划线和点号，如 abc.txt" }, 400);
  const w = r.watch;
  if (w.shareToken === s) { await db.orm.public.WatchUrl.where({ id: w.id }).update({ slug: s }); return c.json({ ok: true }); }
  if (await findShare(s)) return c.json({ error: "这个短名已经被占用了，换一个" }, 400);
  if ((await listWatches()).some((x) => x.id !== w.id && x.slug === s)) return c.json({ error: "这个短名已经被别的任务用了" }, 400);
  if (w.shareToken) {
    // move bucket object to the new token
    const res = await s3.get(w.shareToken, null).catch(() => null);
    if (!res || !res.body) return c.json({ error: "原文件读取失败，改名取消" }, 500);
    const len = Number(res.headers.get("content-length") ?? 0);
    const share = await findShare(w.shareToken);
    await s3.putStream(s, res.body, len, share?.mime ?? "application/octet-stream");
    await s3.delete(w.shareToken).catch(() => {});
    await db.orm.public.Share.where({ token: w.shareToken }).update({ token: s });
  }
  await db.orm.public.WatchUrl.where({ id: w.id }).update({ slug: s, shareToken: w.shareToken ? s : w.shareToken });
  return c.json({ ok: true });
});

app.post("/api/watches/:id/delete", async (c) => {
  const r = await loadWatch(c);
  if (r instanceof Response) return r;
  const w = r.watch;
  // Deleting a watch removes only the task. Files it already fetched stay
  // in the file list as normal shares (the user manages those separately).
  void w;
  try { await db.orm.public.WatchUrl.where({ id: r.watch.id }).delete(); } catch {}
  return c.json({ ok: true });
});

// External scheduler entry (cron-job.org): GET or POST with ?key=
app.all("/api/cron", async (c) => {
  const key = c.req.query("key") ?? "";
  const saved = await getCfg("cron_key");
  if (!saved || key !== saved) return c.json({ error: "密钥不对" }, 403);
  const watches = await listWatches();
  const now = new Date();
  // Close out retry episodes whose window has expired.
  for (const w of watches) {
    if (w.retryStartedAt && w.retryForHours && now.getTime() - new Date(w.retryStartedAt).getTime() > w.retryForHours * 3600_000) {
      await db.orm.public.WatchUrl.where({ id: w.id }).update({
        retryStartedAt: null,
        lastStatus: `${w.lastStatus ?? ""} · 重试超时，已停止`.slice(0, 200),
      }).catch(() => {});
      w.retryStartedAt = null;
    }
  }
  const due = watches.filter((w) => watchDue(w, now) || watchRetryDue(w, now));
  const results: string[] = [];
  let ran = 0;
  for (const w of due) {
    const owner = await findUser(w.owner);
    if (owner && !canUseFetch(owner)) { results.push(`${w.url} → 跳过（所属会员没有抓取权限）`); continue; }
    const fresh = (await listWatches()).find((x) => x.id === w.id) ?? w;
    results.push(`${w.url} → ${await runWatch(fresh, "cron")}`);
    ran++;
  }
  return c.json({ ok: true, ran, results });
});

app.post("/logout", (c) => {
  c.header("set-cookie", "fs_session=; Path=/; HttpOnly; Max-Age=0; SameSite=Lax");
  return c.redirect("/");
});

// ---------- upload ----------
app.get("/api/diag", async (c) => {
  const user = await getSessionUser(c);
  if (!isAdmin(user)) return c.json({ error: "需要管理员登录" }, 401);
  let store: any = null;
  let loadErr = "";
  try { store = (service as any).load().store; } catch (e) { loadErr = String((e as Error)?.message || e); }
  const info = store
    ? { keys: Object.keys(store), hasUrl: !!store.url, host: store.url ? new URL(store.url).host : null, bucket: store.bucket ?? null, hasKey: !!store.accessKeyId, hasSecret: !!store.secretAccessKey }
    : null;
  const composerKeys = Object.keys(process.env).filter((k) => k.startsWith("COMPOSER"));
  return c.json({ info, loadErr, composerKeys });
});

app.post("/api/upload-url", async (c) => {
  const user = await requireUser(c);
  if (user instanceof Response) return user;
  const body = await c.req.json().catch(() => ({}));
  const name = String(body.name ?? "");
  const size = Number(body.size ?? 0);
  if (!name || !(size > 0)) return c.json({ error: "缺少文件信息" }, 400);
  const err = await checkUploadAllowed(user, name, size);
  if (err) return c.json({ error: err }, 400);
  const token = newToken();
  return c.json({ token, putUrl: s3.presignPut(token, String(body.type || "application/octet-stream")) });
});

app.post("/api/complete", async (c) => {
  const user = await requireUser(c);
  if (user instanceof Response) return user;
  const body = await c.req.json().catch(() => ({}));
  const token = String(body.token ?? "");
  if (!token) return c.json({ error: "缺少 token" }, 400);
  const head = await s3.head(token).catch(() => null);
  if (!head) return c.json({ error: "文件还没传到存储，请重试" }, 400);
  const name = String(body.name || "file");
  const err = await checkUploadAllowed(user, name, head.size);
  if (err) { await s3.delete(token).catch(() => {}); return c.json({ error: err }, 400); }
  const maxRaw = Number(body.maxDownloads ?? 0);
  await db.orm.public.Share.create({
    token,
    filename: name,
    mime: String(body.type || head.type || "application/octet-stream"),
    size: head.size,
    password: body.password ? String(body.password) : null,
    owner: user.username,
    maxDownloads: maxRaw > 0 ? Math.floor(maxRaw) : null,
    expiresAt: expiryFromHours(body.expiresHours),
  });
  return c.json({ url: `/s/${token}`, token });
});

app.post("/api/upload", async (c) => {
  const user = await requireUser(c);
  if (user instanceof Response) return user;
  const name = decodeURIComponent(c.req.header("x-file-name") ?? "");
  const size = Number(c.req.header("content-length") ?? 0);
  if (!name || !c.req.raw.body) return c.json({ error: "没有收到文件" }, 400);
  const err = await checkUploadAllowed(user, name, size);
  if (err) return c.json({ error: err }, 400);
  const token = newToken();
  await s3.putStream(token, c.req.raw.body, size, c.req.header("x-file-type") || "application/octet-stream");
  const q = c.req.query();
  const maxRaw = Number(q["maxDownloads"] ?? 0);
  await db.orm.public.Share.create({
    token,
    filename: name,
    mime: c.req.header("x-file-type") || "application/octet-stream",
    size,
    password: q["password"] ? String(q["password"]) : null,
    owner: user.username,
    maxDownloads: maxRaw > 0 ? Math.floor(maxRaw) : null,
    expiresAt: expiryFromHours(q["expiresHours"]),
  });
  return c.json({ url: `/s/${token}`, token });
});

// ---------- file management ----------
async function loadManageable(c: any): Promise<{ user: UserRow; share: ShareRow } | Response> {
  const user = await requireUser(c);
  if (user instanceof Response) return user;
  const s = await findShare(c.req.param("token"));
  if (!s) return c.json({ error: "文件不存在" }, 404);
  if (!canManage(user, s)) return c.json({ error: "只能管理自己上传的文件" }, 403);
  return { user, share: s };
}

app.post("/api/delete/:token", async (c) => {
  const r = await loadManageable(c);
  if (r instanceof Response) return r;
  await s3.delete(r.share.token);
  try { await db.orm.public.Share.where({ token: r.share.token }).delete(); } catch {}
  return c.json({ ok: true });
});

app.post("/api/file-password/:token", async (c) => {
  const r = await loadManageable(c);
  if (r instanceof Response) return r;
  const { password = "" } = await c.req.json().catch(() => ({}));
  const pw = String(password);
  await db.orm.public.Share.where({ token: r.share.token }).update({ password: pw ? pw : null, passwordHash: null });
  return c.json({ ok: true });
});

app.post("/api/file-limits/:token", async (c) => {
  const r = await loadManageable(c);
  if (r instanceof Response) return r;
  const body = await c.req.json().catch(() => ({}));
  const patch: Record<string, unknown> = {};
  if ("expiresHours" in body) {
    const h = body.expiresHours;
    patch.expiresAt = h === null || h === "" ? null : expiryFromHours(h);
  }
  if ("maxDownloads" in body) {
    const n = body.maxDownloads;
    patch.maxDownloads = n === null || n === "" ? null : Math.max(1, Math.floor(Number(n) || 0));
  }
  if (Object.keys(patch).length > 0) await db.orm.public.Share.where({ token: r.share.token }).update(patch);
  return c.json({ ok: true });
});

app.post("/api/my-username", async (c) => {
  const user = await requireUser(c);
  if (user instanceof Response) return user;
  const { newUsername = "" } = await c.req.json().catch(() => ({}));
  const name = String(newUsername).trim();
  if (!/^[A-Za-z0-9_]{3,20}$/.test(name)) return c.json({ error: "账号名要用 3-20 位字母、数字或下划线" }, 400);
  if (name === user.username) return c.json({ error: "新账号名和现在的一样" }, 400);
  if (await findUser(name)) return c.json({ error: "这个账号名已经被占用了" }, 400);
  const old = user.username;
  await db.orm.public.AppUser.where({ username: old }).update({ username: name });
  // move owned files and watches to the new name
  for (const f of (await listShares(1000)).filter((x) => x.owner === old)) {
    await db.orm.public.Share.where({ token: f.token }).update({ owner: name }).catch(() => {});
  }
  for (const w of (await listWatches()).filter((x) => x.owner === old)) {
    await db.orm.public.WatchUrl.where({ id: w.id }).update({ owner: name }).catch(() => {});
  }
  const updated = await findUser(name);
  if (updated) c.header("set-cookie", sessionCookie(updated));
  return c.json({ ok: true });
});

app.post("/api/my-password", async (c) => {
  const user = await requireUser(c);
  if (user instanceof Response) return user;
  const { oldPassword = "", newPassword = "" } = await c.req.json().catch(() => ({}));
  if (String(oldPassword) !== user.password) return c.json({ error: "当前密码不正确" }, 403);
  if (String(newPassword).length < 4) return c.json({ error: "新密码至少 4 位" }, 400);
  await db.orm.public.AppUser.where({ username: user.username }).update({ password: String(newPassword) });
  const updated = await findUser(user.username);
  if (updated) c.header("set-cookie", sessionCookie(updated));
  return c.json({ ok: true });
});

// ---------- admin: user management ----------
async function requireAdmin(c: any): Promise<UserRow | Response> {
  const user = await requireUser(c);
  if (user instanceof Response) return user;
  if (!isAdmin(user)) return c.json({ error: "需要管理员权限" }, 403);
  return user;
}
async function targetUser(c: any): Promise<UserRow | Response> {
  const id = Number(c.req.param("id"));
  const all = await listUsers();
  const u = all.find((x) => x.id === id);
  if (!u) return c.json({ error: "用户不存在" }, 404);
  return u;
}

app.post("/api/users/:id/approve", async (c) => {
  const admin = await requireAdmin(c);
  if (admin instanceof Response) return admin;
  const u = await targetUser(c);
  if (u instanceof Response) return u;
  await db.orm.public.AppUser.where({ username: u.username }).update({ status: "approved" });
  return c.json({ ok: true });
});
app.post("/api/users/:id/reject", async (c) => {
  const admin = await requireAdmin(c);
  if (admin instanceof Response) return admin;
  const u = await targetUser(c);
  if (u instanceof Response) return u;
  await db.orm.public.AppUser.where({ username: u.username }).delete();
  return c.json({ ok: true });
});
app.post("/api/users/:id/password", async (c) => {
  const admin = await requireAdmin(c);
  if (admin instanceof Response) return admin;
  const u = await targetUser(c);
  if (u instanceof Response) return u;
  const { password = "" } = await c.req.json().catch(() => ({}));
  if (String(password).length < 4) return c.json({ error: "密码至少 4 位" }, 400);
  await db.orm.public.AppUser.where({ username: u.username }).update({ password: String(password) });
  return c.json({ ok: true });
});
app.post("/api/users/:id/limits", async (c) => {
  const admin = await requireAdmin(c);
  if (admin instanceof Response) return admin;
  const u = await targetUser(c);
  if (u instanceof Response) return u;
  const body = await c.req.json().catch(() => ({}));
  await db.orm.public.AppUser.where({ username: u.username }).update({
    quotaMB: Math.max(0, Math.floor(Number(body.quotaMB) || 0)),
    maxFileMB: Math.max(0, Math.floor(Number(body.maxFileMB) || 0)),
    allowedTypes: String(body.allowedTypes ?? "").trim(),
  });
  return c.json({ ok: true });
});
app.post("/api/users/:id/fetch-access", async (c) => {
  const admin = await requireAdmin(c);
  if (admin instanceof Response) return admin;
  const u = await targetUser(c);
  if (u instanceof Response) return u;
  const { access = "" } = await c.req.json().catch(() => ({}));
  if (access !== "approved" && access !== "none") return c.json({ error: "参数不对" }, 400);
  await db.orm.public.AppUser.where({ username: u.username }).update({ fetchAccess: access });
  return c.json({ ok: true });
});
app.post("/api/users/:id/delete", async (c) => {
  const admin = await requireAdmin(c);
  if (admin instanceof Response) return admin;
  const u = await targetUser(c);
  if (u instanceof Response) return u;
  if (u.role === "admin") return c.json({ error: "不能删除管理员账号" }, 400);
  const mine = (await listShares(1000)).filter((f) => f.owner === u.username);
  for (const f of mine) {
    await s3.delete(f.token).catch(() => {});
    try { await db.orm.public.Share.where({ token: f.token }).delete(); } catch {}
  }
  await db.orm.public.AppUser.where({ username: u.username }).delete();
  return c.json({ ok: true });
});

// ---------- share / download / preview ----------
app.post("/unlock/:token", async (c) => {
  const s = await findShare(c.req.param("token")).catch(() => null);
  if (!s) return c.text("链接不存在", 404);
  const isJson = (c.req.header("content-type") ?? "").includes("application/json");
  let pw = "";
  if (isJson) {
    const body = await c.req.json().catch(() => ({}));
    pw = String(body.password ?? "");
  } else {
    const body = await c.req.parseBody();
    pw = String(body["password"] ?? "");
  }
  if (!passwordMatches(pw, s)) {
    if (isJson) return c.json({ error: "密码不对" }, 401);
    return c.html(smallPage("需要密码 · 文件分享站", `
      <h1 style="font-size:22px">[LOCKED] ${esc(serveName(s))}</h1>
      <div class="tagline">// 密码不对，再试一次</div>
      <form method="post" action="/unlock/${s.token}">
        <div class="optgrid" style="grid-template-columns:1fr"><div><label>下载密码</label><input type="password" name="password" autofocus></div></div>
        <button class="btn primary" type="submit" style="width:100%;padding:11px">解锁</button>
      </form>`), 403);
  }
  c.header("set-cookie", `fs_unlock_${s.token}=${sha256(`${s.token}:${shareSecret(s)}`)}; Path=/; HttpOnly; Max-Age=86400; SameSite=Lax`);
  if (isJson) return c.json({ ok: true });
  return c.redirect(`/s/${s.token}`);
});

app.get("/s/:token", async (c) => {
  const s = await findShare(c.req.param("token")).catch(() => null);
  if (!s) return c.html(smallPage("文件分享站", `<h1 style="font-size:22px">[404]</h1><div class="tagline">// 链接不存在</div>`), 404);
  const user = await getSessionUser(c);
  const state = shareState(s);
  if (state !== "ok" && !isAdmin(user)) {
    return c.html(smallPage("文件分享站", `<h1 style="font-size:22px">[EXPIRED]</h1><div class="tagline">// 这个分享已${state === "expired" ? "过期" : "达到下载次数上限"}</div>`), 410);
  }
  if (!unlocked(c, s, user)) {
    return c.html(smallPage("需要密码 · 文件分享站", `
      <h1 style="font-size:22px">[LOCKED] ${esc(serveName(s))}</h1>
      <div class="tagline">// 这个文件有下载密码，输对了才能预览和下载</div>
      <form method="post" action="/unlock/${s.token}">
        <div class="optgrid" style="grid-template-columns:1fr"><div><label>下载密码</label><input type="password" name="password" autofocus></div></div>
        <button class="btn primary" type="submit" style="width:100%;padding:11px">解锁</button>
      </form>`));
  }
  const k = fileKind(s.filename);
  let previewHtml = "";
  if (canPreviewFile(s)) {
    const view = `/view/${s.token}`;
    if (k.tag === "IMG") previewHtml = `<div class="pvframe"><img src="${view}"></div>`;
    else if (k.tag === "VID") previewHtml = `<div class="pvframe"><video src="${view}" controls></video></div>`;
    else if (k.tag === "AUD") previewHtml = `<div class="pvframe"><audio src="${view}" controls></audio></div>`;
    else if (k.tag === "PDF") previewHtml = `<div class="pvframe"><iframe src="${view}"></iframe></div>`;
    else previewHtml = `<div class="pvframe"><pre id="txt">加载中…</pre></div><script>fetch('${view}').then(r=>r.text()).then(t=>{document.getElementById('txt').textContent=t.slice(0,100000)+(t.length>100000?'\\n…（太长，只显示前 100KB）':'')}).catch(()=>{document.getElementById('txt').textContent='[ERROR] 预览加载失败'})</script>`;
  }
  return c.html(smallPage(`${serveName(s)} · 文件分享站`, `
    <div class="sharebox">
      <h1 style="font-size:22px">[FILE] ${esc(serveName(s))}</h1>
      <div class="tagline">${fmtSize(s.size)} · 已下载 ${s.downloads} 次${s.maxDownloads != null ? ` / 上限 ${s.maxDownloads}` : ""} · 过期时间 ${s.expiresAt ? s.expiresAt.toLocaleString("zh-CN", { hour12: false }) : "不限"}${isAdmin(user) && state !== "ok" ? " · 管理员豁免中" : ""}</div>
      ${previewHtml}
      <a class="dl" href="/d/${s.token}">[↓] 下载文件</a>
    </div>`));
});

async function serveFile(c: any, inline: boolean) {
  const s = await findShare(c.req.param("token")).catch(() => null);
  if (!s) return c.text("链接不存在", 404);
  const user = await getSessionUser(c);
  if (shareState(s) !== "ok" && !isAdmin(user)) return c.text("分享已失效", 410);
  if (!unlocked(c, s, user)) return c.text("需要密码", 401);
  const range = c.req.header("range") ?? null;
  const res = await s3.get(s.token, range);
  if (!inline && !isAdmin(user)) {
    try { await db.orm.public.Share.where({ token: s.token }).update({ downloads: s.downloads + 1 }); } catch {}
  }
  const headers = new Headers();
  headers.set("content-type", s.mime);
  headers.set("content-disposition", `${inline ? "inline" : "attachment"}; filename*=UTF-8''${encodeURIComponent(serveName(s))}`);
  const len = res.headers.get("content-length");
  if (len) headers.set("content-length", len);
  const cr = res.headers.get("content-range");
  if (cr) headers.set("content-range", cr);
  headers.set("accept-ranges", "bytes");
  return new Response(res.body, { status: res.status, headers });
}
app.get("/d/:token", (c) => serveFile(c, false));
app.get("/view/:token", (c) => serveFile(c, true));

const rawPort = (process.env.PORT ?? "").trim();
const parsedPort = rawPort.length > 0 ? Number(rawPort) : Number.NaN;
const port = Number.isInteger(parsedPort) && parsedPort >= 0 && parsedPort <= 65535 ? parsedPort : 3000;
serve({ fetch: app.fetch, port });
console.log(`Server running at http://localhost:${port}`);
