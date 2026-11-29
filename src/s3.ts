import { createHash, createHmac } from "node:crypto";

// Minimal S3 client with AWS SigV4 signing (path style), works in Node and Bun.
// Prisma bucket binding accepts any region string in the signature scope.
export interface S3Config {
  url: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
}

const REGION = "us-east-1";
const SERVICE = "s3";

const sha256hex = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex");
const hmac = (key: Uint8Array | string, data: string) => createHmac("sha256", key).update(data).digest();

function signingKey(secret: string, date: string): Uint8Array {
  const kDate = hmac("AWS4" + secret, date);
  const kRegion = hmac(kDate, REGION);
  const kService = hmac(kRegion, SERVICE);
  return hmac(kService, "aws4_request");
}

function amzDates(now = new Date()) {
  const iso = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return { amzDate: iso, date: iso.slice(0, 8) };
}

export class S3 {
  private endpoint: string;
  constructor(private cfg: S3Config) {
    this.endpoint = cfg.url.replace(/\/+$/, "");
  }

  private objectUrl(key: string) {
    return `${this.endpoint}/${this.cfg.bucket}/${encodeURIComponent(key)}`;
  }

  presignPut(key: string, contentType = "application/octet-stream", expiresInSec = 3600): string {
    const { amzDate, date } = amzDates();
    const credential = `${this.cfg.accessKeyId}/${date}/${REGION}/${SERVICE}/aws4_request`;
    const params = new URLSearchParams({
      "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
      "X-Amz-Credential": credential,
      "X-Amz-Date": amzDate,
      "X-Amz-Expires": String(expiresInSec),
      "X-Amz-SignedHeaders": "content-type;host",
    });
    const url = new URL(this.objectUrl(key));
    const canonicalUri = url.pathname;
    const canonicalQuery = [...params.entries()]
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
      .join("&");
    const canonicalRequest = ["PUT", canonicalUri, canonicalQuery, `content-type:${contentType}\nhost:${url.host}\n`, "content-type;host", "UNSIGNED-PAYLOAD"].join("\n");
    const stringToSign = ["AWS4-HMAC-SHA256", amzDate, `${date}/${REGION}/${SERVICE}/aws4_request`, sha256hex(canonicalRequest)].join("\n");
    const signature = createHmac("sha256", signingKey(this.cfg.secretAccessKey, date)).update(stringToSign).digest("hex");
    return `${this.objectUrl(key)}?${canonicalQuery}&X-Amz-Signature=${signature}`;
  }

  private async signedFetch(key: string, method: string, extraHeaders: Record<string, string> = {}, body?: any): Promise<Response> {
    const { amzDate, date } = amzDates();
    const url = new URL(this.objectUrl(key));
    const headers: Record<string, string> = {
      ...extraHeaders,
      host: url.host,
      "x-amz-date": amzDate,
      "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
    };
    const signedHeaders = Object.keys(headers).sort();
    const canonicalHeaders = signedHeaders.map((h) => `${h}:${headers[h]!.trim()}\n`).join("");
    const canonicalRequest = [method, url.pathname, "", canonicalHeaders, signedHeaders.join(";"), "UNSIGNED-PAYLOAD"].join("\n");
    const stringToSign = ["AWS4-HMAC-SHA256", amzDate, `${date}/${REGION}/${SERVICE}/aws4_request`, sha256hex(canonicalRequest)].join("\n");
    const signature = createHmac("sha256", signingKey(this.cfg.secretAccessKey, date)).update(stringToSign).digest("hex");
    headers["authorization"] =
      `AWS4-HMAC-SHA256 Credential=${this.cfg.accessKeyId}/${date}/${REGION}/${SERVICE}/aws4_request, SignedHeaders=${signedHeaders.join(";")}, Signature=${signature}`;
    return fetch(this.objectUrl(key), { method, headers, body, ...(body && typeof body === "object" && "pipeThrough" in Object(body) ? { duplex: "half" } : {}) } as any);
  }

  async head(key: string): Promise<{ size: number; type: string } | null> {
    const res = await this.signedFetch(key, "HEAD");
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`bucket HEAD failed: ${res.status}`);
    return { size: Number(res.headers.get("content-length") ?? 0), type: res.headers.get("content-type") ?? "application/octet-stream" };
  }

  async putStream(key: string, body: ReadableStream | Uint8Array, contentLength: number, contentType: string): Promise<void> {
    // Use a presigned PUT (same signing as the browser direct-upload path,
    // which the production gateway accepts). Header-signed PUTs break when
    // the body is a stream: undici then sends chunked encoding instead of
    // the signed content-length, and strict S3 gateways answer
    // SignatureDoesNotMatch.
    void contentLength;
    const url = this.presignPut(key, contentType);
    const isStream = body && typeof body === "object" && "pipeThrough" in Object(body);
    const res = await fetch(url, {
      method: "PUT",
      headers: { "content-type": contentType },
      body: body as any,
      ...(isStream ? { duplex: "half" } : {}),
    } as any);
    if (!res.ok) throw new Error(`bucket PUT failed: ${res.status} ${await res.text().catch(() => "")}`);
  }

  async get(key: string, range?: string | null): Promise<Response> {
    const headers: Record<string, string> = {};
    if (range) headers["range"] = range;
    const res = await this.signedFetch(key, "GET", headers);
    if (!res.ok && res.status !== 206) throw new Error(`bucket GET failed: ${res.status}`);
    return res;
  }

  async delete(key: string): Promise<void> {
    await this.signedFetch(key, "DELETE").catch(() => undefined);
  }
}
