const crypto = require('crypto');
const http = require('http');
const https = require('https');

const OID_AIA = '1.3.6.1.5.5.7.1.1';
const OID_OCSP = '1.3.6.1.5.5.7.48.1';
const OID_CA_ISSUERS = '1.3.6.1.5.5.7.48.2';
const OID_OCSP_BASIC = '1.3.6.1.5.5.7.48.1.1';
const OID_PKCS7_SIGNED = '1.2.840.113549.1.7.2';
const OID_CN = '2.5.4.3';
const OID_OU = '2.5.4.11';

const WWDR_FALLBACKS = {
  G1: 'https://www.apple.com/certificateauthority/AppleWWDRCA.cer',
  G2: 'https://www.apple.com/certificateauthority/AppleWWDRCAG2.cer',
  G3: 'https://www.apple.com/certificateauthority/AppleWWDRCAG3.cer',
  G4: 'https://www.apple.com/certificateauthority/AppleWWDRCAG4.cer',
  G5: 'https://www.apple.com/certificateauthority/AppleWWDRCAG5.cer',
  G6: 'https://www.apple.com/certificateauthority/AppleWWDRCAG6.cer',
  G7: 'https://www.apple.com/certificateauthority/AppleWWDRCAG7.cer',
  G8: 'https://www.apple.com/certificateauthority/AppleWWDRCAG8.cer'
};

const CRL_REASONS = [
  'unspecified',
  'keyCompromise',
  'cACompromise',
  'affiliationChanged',
  'superseded',
  'cessationOfOperation',
  'certificateHold',
  'unused',
  'removeFromCRL',
  'privilegeWithdrawn',
  'aACompromise'
];

const issuerCache = new Map();

function readDer(buf, offset = 0, depth = 0) {
  if (depth > 32) throw new Error('ASN.1 depth exceeded');
  if (offset >= buf.length) throw new Error('ASN.1 truncated');

  const first = buf[offset];
  const tagClass = (first >> 6) & 0x03;
  const constructed = (first & 0x20) !== 0;
  let tag = first & 0x1f;
  let pos = offset + 1;

  if (tag === 0x1f) {
    tag = 0;
    while (pos < buf.length) {
      const b = buf[pos++];
      tag = (tag << 7) | (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
  }

  if (pos >= buf.length) throw new Error('ASN.1 length truncated');
  const lenByte = buf[pos++];
  let len = 0;
  if ((lenByte & 0x80) === 0) {
    len = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || pos + numOctets > buf.length) {
      throw new Error('Unsupported ASN.1 length');
    }
    for (let i = 0; i < numOctets; i++) len = (len * 256) + buf[pos++];
  }

  const end = pos + len;
  if (end > buf.length) throw new Error('ASN.1 value out of bounds');

  const node = {
    tagClass,
    constructed,
    tag,
    start: offset,
    headerLen: pos - offset,
    contentStart: pos,
    len,
    end,
    raw: buf.subarray(offset, end),
    value: buf.subarray(pos, end),
    children: null
  };

  if (constructed) {
    const children = [];
    let p = pos;
    while (p < end) {
      const child = readDer(buf, p, depth + 1);
      children.push(child);
      p = child.end;
    }
    node.children = children;
  }
  return node;
}

function derLen(len) {
  if (len < 128) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag, value) {
  const val = Buffer.isBuffer(value) ? value : Buffer.concat(value);
  return Buffer.concat([Buffer.from([tag]), derLen(val.length), val]);
}

function decodeOid(buf) {
  if (!buf.length) return '';
  const out = [Math.floor(buf[0] / 40), buf[0] % 40];
  let acc = 0;
  for (let i = 1; i < buf.length; i++) {
    const b = buf[i];
    acc = (acc * 128) + (b & 0x7f);
    if ((b & 0x80) === 0) {
      out.push(acc);
      acc = 0;
    }
  }
  return out.join('.');
}

function parseAsn1Time(node) {
  const s = node.value.toString('ascii').trim();
  const isUtc = node.tagClass === 0 && node.tag === 0x17;
  const m = isUtc
    ? s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/)
    : s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?(Z|[+-]\d{4})?$/);
  if (!m) return null;
  let year = +m[1];
  if (isUtc) year += year >= 50 ? 1900 : 2000;
  const iso = `${String(year).padStart(4, '0')}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || '00'}`;
  const tz = m[7] && m[7] !== 'Z' ? `${m[7].slice(0, 3)}:${m[7].slice(3)}` : 'Z';
  const ts = Date.parse(iso + tz);
  return Number.isNaN(ts) ? null : new Date(ts).toISOString();
}

function parseNameAttrs(nameNode) {
  const attrs = {};
  if (!nameNode || !nameNode.children) return attrs;
  for (const rdn of nameNode.children) {
    for (const atv of rdn.children || []) {
      const ch = atv.children || [];
      if (ch.length < 2) continue;
      const oid = decodeOid(ch[0].value);
      const val = ch[1].value.toString('utf8');
      attrs[oid] = val;
    }
  }
  return attrs;
}

function parseX509(der) {
  const root = readDer(der);
  if (!root.children || root.children.length < 3) throw new Error('Invalid X.509 certificate');
  const tbs = root.children[0];
  if (!tbs.children) throw new Error('Invalid TBSCertificate');

  let idx = 0;
  if (tbs.children[0].tagClass === 2 && tbs.children[0].tag === 0) idx = 1;
  if (tbs.children.length < idx + 6) throw new Error('Incomplete TBSCertificate');

  const serialNode = tbs.children[idx];
  const issuerNode = tbs.children[idx + 2];
  const subjectNode = tbs.children[idx + 4];
  const spkiNode = tbs.children[idx + 5];

  if (!spkiNode.children || spkiNode.children.length < 2 || spkiNode.children[1].value.length < 2) {
    throw new Error('Invalid SubjectPublicKeyInfo');
  }
  // BIT STRING starts with 1 unused-bits byte; RFC 6960 hashes the key octets after it
  const spkiKeyOctets = spkiNode.children[1].value.subarray(1);

  let ocspUrl = '';
  let caIssuersUrl = '';
  const extWrapper = tbs.children.find(c => c.tagClass === 2 && c.tag === 3);
  if (extWrapper && extWrapper.children && extWrapper.children[0] && extWrapper.children[0].children) {
    for (const ext of extWrapper.children[0].children) {
      const ec = ext.children || [];
      if (ec.length < 2) continue;
      if (decodeOid(ec[0].value) !== OID_AIA) continue;
      const oct = ec[ec.length - 1];
      const aiaSeq = readDer(oct.value);
      for (const ad of aiaSeq.children || []) {
        const ac = ad.children || [];
        if (ac.length < 2) continue;
        const method = decodeOid(ac[0].value);
        const loc = ac[1];
        if (loc.tagClass === 2 && loc.tag === 6) {
          const uri = loc.value.toString('ascii').trim();
          if (method === OID_OCSP && !ocspUrl) ocspUrl = uri;
          if (method === OID_CA_ISSUERS && !caIssuersUrl) caIssuersUrl = uri;
        }
      }
    }
  }

  let serialHex = serialNode.value.toString('hex').toUpperCase();
  if (serialHex.length > 2 && serialHex.startsWith('00')) serialHex = serialHex.slice(2);

  return {
    serialBytes: serialNode.value,
    serialHex,
    issuerRaw: issuerNode.raw,
    issuerAttrs: parseNameAttrs(issuerNode),
    subjectRaw: subjectNode.raw,
    spkiKeyOctets,
    ocspUrl,
    caIssuersUrl
  };
}

function isAppleUrl(raw) {
  try {
    const u = new URL(raw);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    return /(^|\.)apple\.com$/i.test(u.hostname);
  } catch (e) {
    return false;
  }
}

function requestBytes(rawUrl, opts = {}, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (!isAppleUrl(rawUrl)) {
      reject(new Error('Disallowed URL host'));
      return;
    }
    const u = new URL(rawUrl);
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request(
      u,
      {
        method: opts.method || 'GET',
        headers: opts.headers || {},
        timeout: opts.timeout || 8000
      },
      res => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirects < 3) {
          const next = new URL(res.headers.location, u).toString();
          res.resume();
          requestBytes(next, opts, redirects + 1).then(resolve, reject);
          return;
        }
        const chunks = [];
        let total = 0;
        const limit = opts.maxBytes || 512 * 1024;
        res.on('data', d => {
          total += d.length;
          if (total > limit) {
            req.destroy(new Error('Response too large'));
            return;
          }
          chunks.push(d);
        });
        res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
      }
    );
    req.on('timeout', () => req.destroy(new Error('Request timeout')));
    req.on('error', reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

function extractCertsFromPkcs7(buf) {
  const certs = [];
  const root = readDer(buf);
  if (!root.children || root.children.length < 2) return certs;
  if (decodeOid(root.children[0].value) !== OID_PKCS7_SIGNED) return certs;
  const signedData = root.children[1].children && root.children[1].children[0];
  if (!signedData || !signedData.children) return certs;
  const certSet = signedData.children.find(c => c.tagClass === 2 && c.tag === 0);
  if (certSet && certSet.children) {
    for (const c of certSet.children) certs.push(c.raw);
  }
  return certs;
}

async function resolveIssuerCert(leaf, providedIssuers) {
  const issuerHashKey = crypto.createHash('sha1').update(leaf.issuerRaw).digest('hex');

  for (const der of providedIssuers) {
    try {
      const parsed = parseX509(der);
      if (Buffer.compare(parsed.subjectRaw, leaf.issuerRaw) === 0) return parsed;
    } catch (e) {}
  }

  if (issuerCache.has(issuerHashKey)) return issuerCache.get(issuerHashKey);

  const urls = [];
  if (leaf.caIssuersUrl && isAppleUrl(leaf.caIssuersUrl)) urls.push(leaf.caIssuersUrl);
  const issuerCn = leaf.issuerAttrs[OID_CN] || '';
  const issuerOu = leaf.issuerAttrs[OID_OU] || '';
  if (issuerCn.includes('Apple Worldwide Developer Relations')) {
    const fb = WWDR_FALLBACKS[issuerOu] || WWDR_FALLBACKS.G1;
    if (fb && !urls.includes(fb)) urls.push(fb);
  }

  for (const u of urls) {
    try {
      const res = await requestBytes(u, { timeout: 6000 });
      if (res.status !== 200 || !res.body.length) continue;
      const candidates = [res.body];
      try {
        for (const c of extractCertsFromPkcs7(res.body)) candidates.push(c);
      } catch (e) {}
      for (const c of candidates) {
        try {
          const parsed = parseX509(c);
          if (Buffer.compare(parsed.subjectRaw, leaf.issuerRaw) === 0) {
            issuerCache.set(issuerHashKey, parsed);
            return parsed;
          }
        } catch (e) {}
      }
    } catch (e) {}
  }

  return null;
}

function buildOcspRequest(issuerNameHash, issuerKeyHash, serialBytes) {
  const sha1Alg = derTlv(0x30, Buffer.from([0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00]));
  const certId = derTlv(0x30, [
    sha1Alg,
    derTlv(0x04, issuerNameHash),
    derTlv(0x04, issuerKeyHash),
    derTlv(0x02, serialBytes)
  ]);
  const req = derTlv(0x30, certId);
  const reqList = derTlv(0x30, req);
  const tbsReq = derTlv(0x30, reqList);
  return derTlv(0x30, tbsReq);
}

function parseOcspResponse(buf, expectedNameHash, expectedKeyHash, expectedSerial) {
  const root = readDer(buf);
  if (!root.children || !root.children.length) throw new Error('Empty OCSP response');
  const respStatus = root.children[0].value.length ? root.children[0].value[0] : -1;
  if (respStatus !== 0) {
    return { status: 'error', responseStatus: respStatus, message: `OCSP responder status ${respStatus}` };
  }

  const respBytesWrap = root.children.find(c => c.tagClass === 2 && c.tag === 0);
  const respBytes = respBytesWrap && respBytesWrap.children && respBytesWrap.children[0];
  if (!respBytes || !respBytes.children || respBytes.children.length < 2) {
    throw new Error('Missing OCSP ResponseBytes');
  }
  if (decodeOid(respBytes.children[0].value) !== OID_OCSP_BASIC) {
    throw new Error('Unsupported OCSP response type');
  }

  const basic = readDer(respBytes.children[1].value);
  const tbs = basic.children && basic.children[0];
  if (!tbs || !tbs.children) throw new Error('Invalid BasicOCSPResponse');

  let idx = 0;
  if (tbs.children[0].tagClass === 2 && tbs.children[0].tag === 0) idx = 1;
  // responderID (idx), producedAt (idx+1), responses (idx+2)
  const producedAt = parseAsn1Time(tbs.children[idx + 1]);
  const responsesSeq = tbs.children[idx + 2];
  if (!responsesSeq || !responsesSeq.children || !responsesSeq.children.length) {
    throw new Error('No SingleResponse in OCSP');
  }

  let matched = null;
  for (const single of responsesSeq.children) {
    const ch = single.children || [];
    if (ch.length < 3 || !ch[0].children || ch[0].children.length < 4) continue;
    const cid = ch[0].children;
    if (
      Buffer.compare(cid[1].value, expectedNameHash) === 0 &&
      Buffer.compare(cid[2].value, expectedKeyHash) === 0 &&
      Buffer.compare(cid[3].value, expectedSerial) === 0
    ) {
      matched = single;
      break;
    }
  }
  if (!matched) throw new Error('OCSP response did not match certificate');

  const ch = matched.children;
  const certStatus = ch[1];
  const thisUpdate = parseAsn1Time(ch[2]);
  const nextUpdateWrap = ch.find((c, i) => i > 2 && c.tagClass === 2 && c.tag === 0);
  const nextUpdate = nextUpdateWrap && nextUpdateWrap.children && nextUpdateWrap.children[0]
    ? parseAsn1Time(nextUpdateWrap.children[0])
    : null;

  if (certStatus.tagClass === 2 && certStatus.tag === 0) {
    return { status: 'good', producedAt, thisUpdate, nextUpdate };
  }
  if (certStatus.tagClass === 2 && certStatus.tag === 2) {
    return { status: 'unknown', producedAt, thisUpdate, nextUpdate };
  }
  if (certStatus.tagClass === 2 && certStatus.tag === 1) {
    let revTime = null;
    let reasonCode = null;
    let reason = 'unspecified';
    let sc = certStatus.children;
    if (!sc) {
      const inner = [];
      let p = 0;
      while (p < certStatus.value.length) {
        const node = readDer(certStatus.value, p);
        inner.push(node);
        p = node.end;
      }
      sc = inner;
    }
    if (sc[0]) revTime = parseAsn1Time(sc[0]);
    const reasonWrap = sc.find(c => c.tagClass === 2 && c.tag === 0);
    if (reasonWrap && reasonWrap.children && reasonWrap.children[0] && reasonWrap.children[0].value.length) {
      reasonCode = reasonWrap.children[0].value[0];
      reason = CRL_REASONS[reasonCode] || `code_${reasonCode}`;
    }
    return {
      status: 'revoked',
      revocationTime: revTime,
      revocationReason: reason,
      revocationReasonCode: reasonCode,
      producedAt,
      thisUpdate,
      nextUpdate
    };
  }

  throw new Error('Unexpected OCSP CertStatus');
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return req.body;
  if (typeof req.body === 'string') return JSON.parse(req.body);
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 256 * 1024) throw new Error('Payload too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'POST required' });
    return;
  }

  try {
    const body = await readJsonBody(req);
    const certB64 = typeof body.certDer === 'string' ? body.certDer : '';
    if (!certB64 || certB64.length > 32768) {
      res.status(400).json({ error: 'Invalid certDer' });
      return;
    }

    const leafDer = Buffer.from(certB64, 'base64');
    const leaf = parseX509(leafDer);

    if (!leaf.ocspUrl) {
      res.status(200).json({ status: 'no_ocsp', serial: leaf.serialHex });
      return;
    }
    if (!isAppleUrl(leaf.ocspUrl)) {
      res.status(200).json({
        status: 'non_apple_ocsp',
        serial: leaf.serialHex,
        ocspUrl: leaf.ocspUrl
      });
      return;
    }

    const providedIssuers = Array.isArray(body.issuersDer)
      ? body.issuersDer.slice(0, 8).filter(s => typeof s === 'string' && s.length < 32768).map(s => Buffer.from(s, 'base64'))
      : [];

    const issuer = await resolveIssuerCert(leaf, providedIssuers);
    if (!issuer) {
      res.status(200).json({
        status: 'issuer_unavailable',
        serial: leaf.serialHex,
        ocspUrl: leaf.ocspUrl,
        caIssuersUrl: leaf.caIssuersUrl
      });
      return;
    }

    const issuerNameHash = crypto.createHash('sha1').update(issuer.subjectRaw).digest();
    const issuerKeyHash = crypto.createHash('sha1').update(issuer.spkiKeyOctets).digest();
    const ocspReqDer = buildOcspRequest(issuerNameHash, issuerKeyHash, leaf.serialBytes);

    const ocspRes = await requestBytes(leaf.ocspUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/ocsp-request',
        'Accept': 'application/ocsp-response',
        'Content-Length': ocspReqDer.length
      },
      body: ocspReqDer,
      timeout: 8000
    });

    if (ocspRes.status !== 200 || !ocspRes.body.length) {
      res.status(200).json({
        status: 'error',
        serial: leaf.serialHex,
        ocspUrl: leaf.ocspUrl,
        message: `OCSP HTTP ${ocspRes.status}`
      });
      return;
    }

    const parsed = parseOcspResponse(ocspRes.body, issuerNameHash, issuerKeyHash, leaf.serialBytes);
    res.status(200).json({
      ...parsed,
      serial: leaf.serialHex,
      ocspUrl: leaf.ocspUrl,
      caIssuersUrl: leaf.caIssuersUrl
    });
  } catch (e) {
    res.status(200).json({
      status: 'error',
      message: e && e.message ? e.message : 'OCSP check failed'
    });
  }
};
