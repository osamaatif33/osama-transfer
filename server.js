const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const {
  S3Client, ListObjectsV2Command, CreateMultipartUploadCommand, UploadPartCommand,
  CompleteMultipartUploadCommand, AbortMultipartUploadCommand, ListPartsCommand,
  GetObjectCommand, DeleteObjectCommand,
} = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');

const { B2_ENDPOINT, B2_REGION, B2_BUCKET, B2_KEY_ID, B2_APP_KEY, APP_PASSWORD, SESSION_SECRET } = process.env;
const PORT = process.env.PORT || 10000;
const s3 = new S3Client({
  region: B2_REGION, endpoint: B2_ENDPOINT, forcePathStyle: true,
  credentials: { accessKeyId: B2_KEY_ID, secretAccessKey: B2_APP_KEY },
  requestChecksumCalculation: 'WHEN_REQUIRED', responseChecksumValidation: 'WHEN_REQUIRED',
});

const sign = (v) => crypto.createHmac('sha256', SESSION_SECRET).update(v).digest('hex');
const makeCookie = () => { const exp = Date.now() + 7 * 864e5; return `${exp}.${sign(String(exp))}`; };
const okCookie = (req) => {
  const m = /(?:^|;\s*)sess=([^;]+)/.exec(req.headers.cookie || '');
  if (!m) return false;
  const [exp, sig] = m[1].split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const a = Buffer.from(sig), b = Buffer.from(sign(exp));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
const eq = (a, b) => { const x = crypto.createHash('sha256').update(a).digest(), y = crypto.createHash('sha256').update(b).digest(); return crypto.timingSafeEqual(x, y); };

let fails = {};
const body = (req) => new Promise((res, rej) => {
  let d = ''; req.on('data', (c) => { d += c; if (d.length > 1e6) req.destroy(); });
  req.on('end', () => { try { res(d ? JSON.parse(d) : {}); } catch (e) { rej(e); } });
});
const send = (res, code, obj, headers = {}) => {
  res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers });
  res.end(JSON.stringify(obj));
};
const safeName = (n) => String(n).replace(/[^\w.\- ()]+/g, '_').slice(0, 180);
const goodKey = (k) => typeof k === 'string' && /^(incoming|finals)\/[^/]+$/.test(k) && !k.includes('..');

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (req.method === 'GET' && url.pathname === '/healthz') return send(res, 200, { ok: true });
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(fs.readFileSync(path.join(__dirname, 'public', 'index.html')));
    }
    if (url.pathname === '/api/login' && req.method === 'POST') {
      const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
      const f = fails[ip] || { n: 0, t: 0 };
      if (f.n >= 8 && Date.now() - f.t < 15 * 60e3) return send(res, 429, { error: 'too many tries, wait 15 min' });
      const { password } = await body(req);
      if (typeof password === 'string' && APP_PASSWORD && eq(password, APP_PASSWORD)) {
        delete fails[ip];
        return send(res, 200, { ok: true }, { 'set-cookie': `sess=${makeCookie()}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800` });
      }
      fails[ip] = { n: f.n + 1, t: Date.now() };
      return send(res, 401, { error: 'wrong password' });
    }
    if (!url.pathname.startsWith('/api/')) return send(res, 404, { error: 'not found' });
    if (!okCookie(req)) return send(res, 401, { error: 'login' });

    if (url.pathname === '/api/files' && req.method === 'GET') {
      const out = [];
      for (const prefix of ['incoming/', 'finals/']) {
        const r = await s3.send(new ListObjectsV2Command({ Bucket: B2_BUCKET, Prefix: prefix }));
        for (const o of r.Contents || []) {
          if (o.Key === prefix) continue;
          const name = o.Key.slice(prefix.length);
          const dl = await getSignedUrl(s3, new GetObjectCommand({
            Bucket: B2_BUCKET, Key: o.Key,
            ResponseContentDisposition: `attachment; filename="${name.replace(/"/g, '')}"`,
          }), { expiresIn: 3600 });
          out.push({ key: o.Key, folder: prefix.replace('/', ''), name, size: o.Size, modified: o.LastModified, url: dl });
        }
      }
      return send(res, 200, { files: out });
    }
    if (url.pathname === '/api/mpu/create' && req.method === 'POST') {
      const { name, type } = await body(req);
      const key = `incoming/${safeName(name)}`;
      const r = await s3.send(new CreateMultipartUploadCommand({ Bucket: B2_BUCKET, Key: key, ContentType: type || 'application/octet-stream' }));
      return send(res, 200, { key, uploadId: r.UploadId });
    }
    if (url.pathname === '/api/mpu/part' && req.method === 'PUT') {
      const key = url.searchParams.get('key'), uploadId = url.searchParams.get('uploadId'), n = Number(url.searchParams.get('n'));
      const len = Number(req.headers['content-length']);
      if (!goodKey(key) || !uploadId || !(n >= 1 && n <= 10000) || !(len > 0)) return send(res, 400, { error: 'bad' });
      const u = new URL(await getSignedUrl(s3, new UploadPartCommand({ Bucket: B2_BUCKET, Key: key, UploadId: uploadId, PartNumber: n }), { expiresIn: 3600 }));
      const up = https.request(u, { method: 'PUT', headers: { 'content-length': len } }, (r) => {
        let d = ''; r.on('data', (c) => (d += c));
        r.on('end', () => (r.statusCode < 300 ? send(res, 200, { ok: true }) : send(res, 502, { error: 'storage ' + r.statusCode })));
      });
      up.on('error', (e) => { if (!res.headersSent) send(res, 502, { error: String(e.message) }); });
      req.pipe(up);
      return;
    }
    if (url.pathname === '/api/mpu/sign' && req.method === 'POST') {
      const { key, uploadId, partNumber } = await body(req);
      if (!goodKey(key) || !(partNumber >= 1 && partNumber <= 10000)) return send(res, 400, { error: 'bad' });
      const u = await getSignedUrl(s3, new UploadPartCommand({ Bucket: B2_BUCKET, Key: key, UploadId: uploadId, PartNumber: partNumber }), { expiresIn: 6 * 3600 });
      return send(res, 200, { url: u });
    }
    if (url.pathname === '/api/mpu/complete' && req.method === 'POST') {
      const { key, uploadId } = await body(req);
      if (!goodKey(key)) return send(res, 400, { error: 'bad' });
      const parts = []; let marker;
      do {
        const r = await s3.send(new ListPartsCommand({ Bucket: B2_BUCKET, Key: key, UploadId: uploadId, PartNumberMarker: marker }));
        for (const p of r.Parts || []) parts.push({ PartNumber: p.PartNumber, ETag: p.ETag });
        marker = r.IsTruncated ? r.NextPartNumberMarker : undefined;
      } while (marker);
      parts.sort((a, b) => a.PartNumber - b.PartNumber);
      await s3.send(new CompleteMultipartUploadCommand({ Bucket: B2_BUCKET, Key: key, UploadId: uploadId, MultipartUpload: { Parts: parts } }));
      return send(res, 200, { ok: true, parts: parts.length });
    }
    if (url.pathname === '/api/mpu/abort' && req.method === 'POST') {
      const { key, uploadId } = await body(req);
      if (!goodKey(key)) return send(res, 400, { error: 'bad' });
      await s3.send(new AbortMultipartUploadCommand({ Bucket: B2_BUCKET, Key: key, UploadId: uploadId }));
      return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/delete' && req.method === 'POST') {
      const { key } = await body(req);
      if (!goodKey(key)) return send(res, 400, { error: 'bad' });
      await s3.send(new DeleteObjectCommand({ Bucket: B2_BUCKET, Key: key }));
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: 'not found' });
  } catch (e) {
    console.error(e);
    return send(res, 500, { error: String(e.message || e) });
  }
}).listen(PORT, () => console.log('listening', PORT));
