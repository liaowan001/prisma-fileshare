import { connect as netConnect, type Socket } from "node:net";
import { connect as tlsConnect, type TLSSocket } from "node:tls";

// Minimal SMTP client (implicit TLS on 465, STARTTLS on 587), AUTH LOGIN.
// Used for registration verification codes and password resets.
export interface SmtpConfig {
  host: string;
  port: number;
  secure: boolean; // true = implicit TLS (465), false = plain + STARTTLS (587)
  user: string;
  pass: string;
}

class Conn {
  private buf = "";
  private lines: string[] = [];
  private waiters: ((line: string) => void)[] = [];
  constructor(private sock: Socket | TLSSocket) {
    sock.setEncoding("utf8");
    sock.on("data", (chunk: string) => {
      this.buf += chunk;
      let idx;
      while ((idx = this.buf.indexOf("\n")) >= 0) {
        const line = this.buf.slice(0, idx).replace(/\r$/, "");
        this.buf = this.buf.slice(idx + 1);
        const w = this.waiters.shift();
        if (w) w(line);
        else this.lines.push(line);
      }
    });
  }
  private line(): Promise<string> {
    if (this.lines.length > 0) return Promise.resolve(this.lines.shift()!);
    return new Promise((res) => this.waiters.push(res));
  }
  async reply(): Promise<{ code: number; text: string }> {
    let text = "";
    for (;;) {
      const line = await this.line();
      text += line + "\n";
      const m = /^(\d{3})([ -])/.exec(line);
      if (m && m[2] === " ") return { code: Number(m[1]), text };
      if (!m) return { code: 0, text };
    }
  }
  send(data: string) {
    this.sock.write(data + "\r\n");
  }
  async cmd(data: string, expect: number[]): Promise<{ code: number; text: string }> {
    this.send(data);
    const r = await this.reply();
    if (!expect.includes(r.code)) throw new Error(`SMTP 命令失败（${data.split(" ")[0]}）：${r.code} ${r.text.trim().slice(0, 160)}`);
    return r;
  }
  get socket() {
    return this.sock;
  }
}

function waitConnect(sock: Socket | TLSSocket): Promise<void> {
  return new Promise((resolve, reject) => {
    const event = "secureConnect" in sock && (sock as TLSSocket).encrypted ? "secureConnect" : "connect";
    (sock as any).once(event, resolve);
    sock.once("error", reject);
    setTimeout(() => reject(new Error("连接邮件服务器超时")), 20000);
  });
}

export async function sendMail(cfg: SmtpConfig, to: string, subject: string, text: string): Promise<void> {
  let sock: Socket | TLSSocket = cfg.secure
    ? tlsConnect({ host: cfg.host, port: cfg.port, servername: cfg.host })
    : netConnect({ host: cfg.host, port: cfg.port });
  sock.setTimeout(25000, () => sock.destroy(new Error("邮件发送超时")));
  await waitConnect(sock);
  let conn = new Conn(sock);
  const greeting = await conn.reply();
  if (greeting.code !== 220) throw new Error(`邮件服务器拒绝连接：${greeting.code}`);
  let ehlo = await conn.cmd("EHLO fileshare.local", [250]);
  if (!cfg.secure && /STARTTLS/i.test(ehlo.text)) {
    await conn.cmd("STARTTLS", [220]);
    sock = tlsConnect({ socket: sock as Socket, servername: cfg.host });
    await waitConnect(sock);
    conn = new Conn(sock);
    ehlo = await conn.cmd("EHLO fileshare.local", [250]);
  }
  await conn.cmd("AUTH LOGIN", [334]);
  await conn.cmd(Buffer.from(cfg.user).toString("base64"), [334]);
  await conn.cmd(Buffer.from(cfg.pass).toString("base64"), [235]);
  await conn.cmd(`MAIL FROM:<${cfg.user}>`, [250]);
  await conn.cmd(`RCPT TO:<${to}>`, [250, 251]);
  await conn.cmd("DATA", [354]);
  const subject64 = Buffer.from(subject, "utf8").toString("base64");
  const body = text.replace(/\r?\n/g, "\r\n").replace(/^\./gm, "..");
  conn.send(
    `From: <${cfg.user}>\r\nTo: <${to}>\r\nSubject: =?UTF-8?B?${subject64}?=\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n${body}\r\n.`,
  );
  const done = await conn.reply();
  if (done.code !== 250) throw new Error(`邮件发送失败：${done.code} ${done.text.trim().slice(0, 160)}`);
  try { conn.send("QUIT"); } catch {}
  sock.end();
}
